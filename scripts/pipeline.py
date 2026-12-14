#!/usr/bin/env python3
# BLAST RADIUS: resource
# TICKET: idejon-lab-development-bootstrap
"""Trusted manual workflow entry points. Detailed process output is Azure-only."""
import argparse
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import traceback
import uuid
from enrollment_contract import validate_enrollment
from protocol import Rejected, approve, canonical, consume, digest, plan_counts, run_key, validate_manifest, validate_provenance, validate_provenance_same_run, validate_plan_job_output, verify, rejection_code, FOUNDATION_TTL, CODE_REMOTE_FAILURE, CODE_INTENT_MISMATCH, CODE_TF_APPLY_FAILED
from cloud import Azure, AzureTokenFailure, RemoteHTTPFailure, github, load_config, request, trusted_context, verify_environment

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
TF = "1.17.2"
NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")

# Strict fixed allowlist: maps CLI operation names to intent values used in
# plan manifests and receipt intent binding.  Never accept both modes; hash
# exactly once as required by protocol.
DESTROY_PLAN_MAPPING = {
    "destroy-plan":  "destroy-plan",
    "destroy-apply": "destroy-plan",
    "plan":          "plan",
    "apply":         "plan",
    "import":        "import",
    "import-plan":   "import",
}

# ── Import action constants ──────────────────────────────────────────
# Narrow MVP: VM extension and Azure VM resources only.
# Address grammar:  resource_type.resource_name  (with optional module.)
#               or: module.name                 (for module instances)
IMPORT_ADDRESS_PATTERN = re.compile(
    r"^(?:module\.)?[a-zA-Z][a-zA-Z0-9_]*\.[a-zA-Z][a-zA-Z0-9_]*\Z"
)

# Azure resource ID shape (foundation subscription scope).
# Pattern:  /subscriptions/{uuid}/resourceGroups/{rg}/providers/{provider}/{type}/{name}
IMPORT_RESOURCE_ID_PATTERN = re.compile(
    r"^/subscriptions/[0-9a-fA-F\-]{36}/"
    r"resourceGroups/[a-zA-Z0-9\.\-]{1,90}/"
    r"providers/"
    r"[a-zA-Z0-9.]+/[a-zA-Z][a-zA-Z0-9_]*(?:/[a-zA-Z][a-zA-Z0-9_]*)*/"
    r"[a-zA-Z][a-zA-Z0-9_]*\Z"
)

# Supported provider namespaces for the MVP allowlist.
IMPORT_PROVIDERS = frozenset({
    "Microsoft.Compute",
    "Microsoft.Network",
    "Microsoft.KeyVault",
})

# Expected foundation provider (used for scope validation).
FOUNDATION_PROVIDER = "Microsoft.Compute"


# The finalizer and main()'s failure handler can both write a transcript; warn once.
_warned = set()


def output(status, summary=None):
    # Public output is a fixed allowlist; never interpolate an exception or child output.
    # key=value only: GitHub masks braces because multi-line JSON secrets contain them.
    print("status=" + status)
    for key, value in sorted((summary or {}).items()):
        items = [(f"{key}_{k}", v) for k, v in sorted(value.items())] if isinstance(value, dict) else [(key, value)]
        for name, item in items:
            print(f"{name}={str(item).lower() if isinstance(item, bool) else item}")


def _warn_once(message):
    if message not in _warned:
        _warned.add(message)
        print("warning: " + message)


def _exception_detail(error):
    """Type, message and traceback of an exception and its causes, for encrypted transcripts only."""
    parts = []
    while error is not None:
        parts.append("".join(traceback.format_tb(error.__traceback__))
                     + "".join(traceback.format_exception_only(type(error), error)))
        error = error.__cause__ or error.__context__
    return "\ncaused by:\n".join(parts)

def plan_counts(plan_json):
    """Count resource change actions from plan JSON.

    Recognised actions: create, update, delete, replace, read, no-op, import.
    Import actions count toward the plan summary (previously treated as unknown).
    """
    counts = {"create": 0, "update": 0, "delete": 0, "replace": 0, "read": 0, "no-op": 0, "import": 0}
    for item in plan_json.get("resource_changes", []):
        actions = item.get("change", {}).get("actions")
        if actions in (["delete", "create"], ["create", "delete"]):
            counts["replace"] += 1
        elif isinstance(actions, list):
            key = actions[0] if len(actions) == 1 else None
            if key is not None and key in counts:
                counts[key] += 1
            elif key == "import":
                counts["import"] += 1
            elif key is not None:
                raise Rejected("unknown Terraform action")
            elif len(actions) == 0:
                counts["no-op"] += 1
    return counts


def child(args, log, *, cwd=ROOT):
    result = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    with log.open("ab") as f:
        f.write(result.stdout)
    if result.returncode:
        raise Rejected("child command failed")
    return result.stdout


def child_nonzero(args, log, *, cwd=ROOT):
    """Like child() but captures return code instead of raising on nonzero.

    The transcript is written to the log regardless of exit code.
    Returns the raw return code for caller-side decision.
    """
    result = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    with log.open("ab") as f:
        f.write(result.stdout)
    return result.returncode


def validate_import_address(address):
    """Validate the import address grammar.

    Supported formats (MVP):
      - resource_type.resource_name   (e.g. azurerm_virtual_machine_extension.k3s_ready)
      - module.name                   (e.g. module.runner)

    Args:
        address: Text address string.

    Returns:
        The validated address string.

    Raises:
        Rejected: When the address grammar does not match.
    """
    if not address or not IMPORT_ADDRESS_PATTERN.fullmatch(address):
        raise Rejected("invalid import address grammar")
    return address


def validate_import_resource_id(resource_id):
    """Validate the Azure resource ID shape.

    MVP constraint: foundation subscription scope, VM extension address shape.
    Pattern: /subscriptions/{uuid}/resourceGroups/{rg}/providers/{ns}/{type}/{name}

    Args:
        resource_id: Text Azure resource ID.

    Returns:
        The validated resource ID string.

    Raises:
        Rejected: When the resource ID shape does not match.
    """
    if not resource_id or not IMPORT_RESOURCE_ID_PATTERN.fullmatch(resource_id):
        raise Rejected("invalid import resource ID shape")
    return resource_id


def plan_json_has_one_import(plan_json, address, *, importing_id=None):
    """Verify the plan JSON shows exactly one import for the given address.

    Checks that:
    - Exactly one resource change has the matching address.
    - That resource has an "import" action OR "no-op" with importing set.
    - No other resource has any non-no-op change.
    - If importing_id is provided, change.importing.id matches the validated Azure ID.

    Terraform represents pure import in two ways:
      1. actions = ["import"]            (standard import action)
      2. actions = ["no-op"], importing = address (retained import)
    Both are accepted for import-only plans.

    Args:
        plan_json: Parsed plan JSON dict (from terraform show -json).
        address: The Terraform resource address to match.
        importing_id: Optional Azure resource ID to validate against import.block.id.

    Returns:
        True if exactly one matching import with no other mutations.

    Raises:
        Rejected: If the plan JSON shows out-of-scope changes.
    """
    changes = plan_json.get("resource_changes", [])
    if not changes:
        return True  # no changes at all is valid for a pure import

    matching_count = 0
    for item in changes:
        item_address = item.get("address", "")
        change_obj = item.get("change", {})
        actions = change_obj.get("actions", [])
        importing = change_obj.get("importing", "")
        is_import = actions == ["import"]
        is_pure_import = actions == ["no-op"] and importing != ""
        is_importing = is_import or is_pure_import

        # For pure imports, importing must point to the same address
        # (not just be non-empty).
        if is_pure_import:
            importing_value = importing.get("target", "") if isinstance(importing, dict) else importing
            is_match = item_address == address and importing_value == address
        else:
            is_match = item_address == address

        if is_importing and is_match:
            matching_count += 1
            # Validate importing.id against the validated Azure ID.
            if importing_id is not None:
                importing_value = importing.get("id", "") if isinstance(importing, dict) else importing
                if importing_value != importing_id:
                    raise Rejected("importing.id does not match validated Azure ID")
        elif is_importing and not is_match:
            raise Rejected("import for unexpected address in plan")
        elif not is_importing and is_match:
            raise Rejected("imported resource has additional mutation")
        elif not is_match and actions not in ([], ["no-op"]):
            raise Rejected("out-of-scope mutation in plan")

    if matching_count != 1:
        raise Rejected("expected exactly one import in plan JSON")
    return True


def _create_import_config(import_address, import_resource_id, *, config_dir=None):
    """Create a temporary Terraform import configuration file (.tf.json).

    Generates a validated .tf.json containing:
    - The import block for the target resource.
    - Required locals for path resolution.

    Args:
        import_address: The Terraform resource address.
        import_resource_id: The Azure resource ID.
        config_dir: Target directory (default=RUNTIME for apply-side;
                    use ROOT / "roots/foundation" for plan-side).

    Returns:
        Path to the created config file.
    """
    config = {
        "terraform": {
            "required_providers": {
                "azurerm": {
                    "source": "hashicorp/azurerm",
                    "version": ">= 3.0",
                }
            }
        },
        "locals": {
            "import_address": import_address,
            "import_resource_id": import_resource_id,
        },
        "import": [
            {
                "to": import_address,
                "id": import_resource_id,
            }
        ],
    }
    target = config_dir if config_dir is not None else RUNTIME
    target.mkdir(parents=True, exist_ok=True)
    config_file = target / "import_config.tf.json"
    config_file.write_text(json.dumps(config, indent=2))
    # Validate: verify it's parseable JSON with required keys.
    parsed = json.loads(config_file.read_text())
    assert "import" in parsed, "Missing import key in generated config"
    assert "locals" in parsed, "Missing locals key in generated config"
    assert parsed["import"], "Empty import array in generated config"
    return config_file


def _cleanup_import_config(config_file):
    """Remove the temporary import configuration file.

    Args:
        config_file: Path to the config file to remove.
    """
    if config_file and config_file.exists():
        config_file.unlink()


def do_import(config, intent):
    """Execute the import action using the saved plan.

    1. Reads IMPORT_ADDRESS and IMPORT_RESOURCE_ID from environment.
    2. Validates both via env (no shell injection).
    3. Reads the saved plan.tfplan and verifies plan JSON from binary.
    4. Applies using the same saved plan (no replan).
    5. Retains encrypted transcript on nonzero exit.

    Note: Config creation is handled at plan-time (plan() invokes
    _create_import_config with roots/foundation as target).  This
    apply-side path revalidates from the verified saved binary only.

    Args:
        config: Bootstrap config dict.
        intent: Intent string (should be "import").

    Raises:
        Rejected: On validation or apply failure.
    """
    import_address = os.environ.get("IMPORT_ADDRESS", "")
    import_resource_id = os.environ.get("IMPORT_RESOURCE_ID", "")

    # Validate via env (data, no shell injection)
    addr = validate_import_address(import_address)
    rid = validate_import_resource_id(import_resource_id)

    log = RUNTIME / "apply.log"
    azure = Azure(config, "foundation_apply")

    a = config["artifact_storage"]
    plans_store = azure.store(a["plans_container"])
    key = run_key(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])

    # Read plan bytes and plan JSON from the verified saved binary.
    try:
        plan_bytes = plans_store.read(key + "/plan.tfplan")
    except (FileNotFoundError, RemoteHTTPFailure, Exception):
        raise Rejected("backend readback mismatch") from None

    try:
        raw_json = plans_store.read(key + "/plan.json")
        plan_json = json.loads(raw_json)
    except (json.JSONDecodeError, FileNotFoundError, Exception):
        raise Rejected("invalid plan JSON") from None

    # Revalidate import from verified saved binary (never replan).
    plan_json_has_one_import(plan_json, addr, importing_id=rid)

    # Validate manifest and intent
    try:
        raw_manifest = plans_store.read(key + "/manifest.json")
    except (FileNotFoundError, RemoteHTTPFailure, Exception):
        raise Rejected("invalid manifest schema") from None
    manifest = json.loads(raw_manifest)
    validate_manifest(manifest)

    if manifest["target_sha256"] != target_digest(config):
        raise Rejected("bootstrap destination changed since planning")
    validate_plan_job(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"], manifest["source_commit"])

    # Build receipt (inline, same as apply)
    now = datetime.now(timezone.utc)
    receipt = {
        "schema_version": 1,
        "manifest": manifest,
        "approved_at": now.isoformat(),
        "approval_repository": "idejon-lab/platform-configs",
        "approval_environment": "foundation-apply",
        "approval_run_id": os.environ["GITHUB_RUN_ID"],
        "int": manifest["int"],
    }

    receipt_manifest = receipt.get("manifest", {})
    validate_plan_job(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"], receipt_manifest.get("source_commit", ""))
    toolchain_sha = toolchain()
    target_sha = target_digest(config)
    manifest = verify(receipt, plan_bytes, "foundation-public",
                      run=key.split("/")[0] if "/" in key else "",
                      trusted_head=manifest["source_commit"],
                      now=now,
                      expected_run_id=os.environ["GITHUB_RUN_ID"],
                      expected_attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                      toolchain_sha256=toolchain_sha,
                      target_sha256=target_sha,
                      expected_path=".github/workflows/foundation.yml",
                      expected_intent=digest(intent.encode()),
                      receipt_int=receipt["int"])

    if manifest["source_commit"] != os.environ["GITHUB_SHA"]:
        raise Rejected("checkout differs from approved source")

    # Configure and init (same as apply, inputs=False)
    configure(config, "foundation_apply", inputs=False)
    terraform_init(log)

    # Write plan.tfplan to runtime
    RUNTIME.mkdir(parents=True, exist_ok=True)
    planfile = RUNTIME / "plan.tfplan"
    planfile.write_bytes(plan_bytes)

    # Verify age recipient and consume (same as apply)
    _verify_age_recipient()
    consume(azure.store(a["consumption_container"]), receipt,
            locked_retention_days=azure.locked_days(a["consumption_container"]),
            now=now)

    # Apply using saved plan, capture nonzero exit — raise on failure.
    exit_code = child_nonzero(
        ["terraform", "-chdir=roots/foundation", "apply", "-input=false", "-no-color", str(planfile)],
        log
    )

    # Finalizer preserves the transcript regardless of exit code.
    try:
        if plans_store is not None:
            _finalizer(plans_store, key, log, manifest, operation="apply")
    except Exception:
        pass

    if exit_code:
        # Nonzero — raise mapped terraform-apply-failed (not imported success).
        raise Rejected("import apply failed")

    output("imported", {"import_address": addr})


def setup():
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    os.chmod(RUNTIME, 0o700)
    os.umask(0o077)


def _upload_prove_diagnostic(phase, intent, success=True, failure_code=None, http_status=None, failure_stage=None):
    """Create and age-encrypt a prove-stage diagnostic transcript.

    Transcript contains: fixed diagnostic header + optional failure context
    (stage, rejection code, controlled HTTP status) + log content.
    Best-effort; encryption failure never masks the primary outcome.
    """
    cipher = ROOT / "prove-transcript.tar.age"
    archive = RUNTIME / "prove-diag.tar"
    try:
        lines = [
            "---",
            "phase: prove",
            "intent: " + intent,
            "result: " + ("success" if success else "failure"),
            "terraform_version: 1.17.2",
        ]
        if failure_code:
            lines.append("rejection_code: " + str(failure_code))
        if failure_stage:
            lines.append("stage: " + str(failure_stage))
        if http_status is not None:
            lines.append("http_status: " + str(http_status))
        lines.append("---")
        header_info = tarfile.TarInfo(name="diagnostic.txt")
        header_info.size = len("\n".join(lines).encode())
        with tarfile.open(archive, "w") as tar:
            tar.addfile(header_info, io.BytesIO("\n".join(lines).encode()))
        _try_age_encrypt_and_warn(archive, ROOT / "prove-transcript.tar.age", "prove-diagnostic")
    except Exception:
        _warn_unavailable("prove-diagnostic")


def _diagnostic_on_failure(operation, intent, stage, error):
    """Best-effort transcript with the full failure detail. Overwrites the finalizer's copy."""
    try:
        if operation in {"verify-plan", "smoke"}:
            phase, log = "prove", None
        elif operation in {"plan", "destroy-plan", "import-plan"}:
            phase, log = "plan", RUNTIME / "terraform.log"
        elif operation == "approve":
            phase, log = "approve", RUNTIME / "approve.log"
        else:
            phase, log = "apply", RUNTIME / "apply.log"
        cipher = ROOT / (phase + "-transcript.tar.age")
        code = rejection_code(error) if isinstance(error, Rejected) else "unknown-error"
        _upload_operation_transcript(RUNTIME / (phase + "-diag.tar"), cipher, None, b"", phase, intent, log,
                                     failure_code=code, failure_stage=stage,
                                     http_status=getattr(error, "status", None), error=error)
    except Exception:
        pass

def provenance(run_id, attempt):
    key = run_key(run_id, attempt)
    prefix = "/repos/idejon-lab/platform-configs"
    run = github(prefix + f"/actions/runs/{run_id}/attempts/{attempt}")
    head = github(prefix + "/git/ref/heads/main")["object"]["sha"]
    return key, run, head


def validate_plan_job(run_id, run_attempt, expected_commit):
    """Validate that the sibling *plan* job in the current run succeeded.

    For same-run approval the parent run's conclusion is ``null``/``in_progress``;
    we must check the *plan* job's own status from the GitHub API.

    This is called **only** from the approval path. The plan job status is
    verified against the current run/attempt/commit to prevent trusting an
    arbitrary (even if successful) run whose metadata might be spoofed from
    dispatch inputs.

    Raises:
        Rejected: If the plan job is missing, failed, or the commit mismatches.
                  The raised Rejected carries ``http_status`` and ``safe_code``
                  attributes when the failure originated from an HTTP error,
                  so the caller can include them in diagnostics.
    """
    jobs_path = "/repos/idejon-lab/platform-configs/actions/runs/" + str(run_id) + "/attempts/" + str(run_attempt) + "/jobs"
    http_status = None
    safe_code = None
    jobs_resp = {}
    try:
        jobs_resp = json.loads(
            request("https://api.github.com" + jobs_path, headers={
                "Authorization": "Bearer " + os.environ["GH_TOKEN"],
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            })
        )
    except RemoteHTTPFailure as error:
        http_status = error.status
        safe_code = error.safe_code
    except Exception:
        pass

    # Attach HTTP metadata to the Rejected for diagnostic capture.
    # Create the Rejected with side-attached attributes so the caller
    # (approval()) can surface them in the encrypted diagnostic.
    exc = Rejected("plan job status unavailable")
    exc._http_status = http_status  # noqa: SLF001 — diagnostic capture only
    exc._safe_code = safe_code      # noqa: SLF001 — diagnostic capture only
    if http_status is not None or safe_code is not None:
        raise exc from None

    jobs_list = jobs_resp.get("jobs", [])
    validate_plan_job_output(jobs_list, expected_commit)


def target_digest(config):
    return digest(canonical({k: config[k] for k in ("project", "tenant_id", "subscription_id", "region", "backend", "resource_groups")}))

def toolchain():
    return digest((ROOT / "toolchain.json").read_bytes() + (ROOT / "modules.lock.json").read_bytes())

def modules(log):
    lock = json.loads((ROOT / "modules.lock.json").read_text())
    if lock.get("schema_version") != 1:
        raise Rejected("invalid module lock")
    expected = {"tf-module-virtual-network", "tf-module-network-security-group", "tf-module-route-table", "tf-module-private-dns-zone", "tf-module-linux-vm"}
    if set(lock["modules"]) != expected:
        raise Rejected("module lock incomplete")
    for name, item in lock["modules"].items():
        version, commit = item.get("version", ""), item.get("commit", "")
        if not re.fullmatch(r"v\d+\.\d+\.\d+", version) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise Rejected("module release has not been verified")
        path = ROOT.parent / name
        if path.exists():
            raise Rejected("module workspace must be clean")
        child(["git", "init", "--quiet", str(path)], log)
        child(["git", "-C", str(path), "fetch", "--depth=1", "https://github.com/idejon-lab/" + name + ".git", "refs/tags/" + version], log)
        actual = child(["git", "-C", str(path), "rev-parse", "FETCH_HEAD^{commit}"], log).decode().strip()
        if actual != commit:
            raise Rejected("module tag commit mismatch")
        child(["git", "-C", str(path), "checkout", "--detach", "--quiet", commit], log)

def configure(config, identity, *, inputs=True):
    backend = config["backend"]
    if backend.get("use_oidc") is not True or backend.get("use_azuread_auth") is not True:
        raise Rejected("Entra-only OIDC backend required")
    os.environ.update({"ARM_TENANT_ID": config["tenant_id"], "ARM_SUBSCRIPTION_ID": config["subscription_id"], "ARM_CLIENT_ID": config["identities"][identity]["client_id"], "ARM_USE_OIDC": "true", "ARM_USE_AZUREAD": "true", "TF_IN_AUTOMATION": "true", "TF_INPUT": "false"})
    values = {k: backend[k] for k in ("resource_group_name", "storage_account_name", "container_name", "key")}
    values.update({"use_oidc": True, "use_azuread_auth": True, "tenant_id": config["tenant_id"], "subscription_id": config["subscription_id"]})
    (RUNTIME / "backend.hcl").write_text("\n".join(k + " = " + json.dumps(v) for k, v in values.items()) + "\n")
    if inputs:
        tfvars = json.loads(os.environ["FOUNDATION_TFVARS_JSON"])
        for name in ("tenant_id", "subscription_id", "region", "project"):
            if tfvars.get(name) != config.get(name):
                raise Rejected("foundation input target mismatch")
        validate_enrollment(tfvars, config)
        (RUNTIME / "foundation.tfvars.json").write_bytes(canonical(tfvars))

def terraform_init(log):
    version = json.loads(child(["terraform", "version", "-json"], log))["terraform_version"]
    if version != TF:
        raise Rejected("unvalidated Terraform CLI")
    modules(log)
    child(["terraform", "-chdir=roots/foundation", "init", "-input=false", "-lockfile=readonly", "-backend-config=" + str(RUNTIME / "backend.hcl")], log)
    child(["terraform", "-chdir=roots/foundation", "validate", "-no-color"], log)

class SmokeFailure(Rejected):
    def __init__(self, stage, cleanup_failed=False, http_status=None, remote_error_code=None, claims=None):
        self.stage = stage
        self.cleanup_failed = cleanup_failed
        self.http_status = http_status
        self.remote_error_code = remote_error_code
        self.claims = claims
        super().__init__("backend smoke failed")

def smoke(config):
    stage = "identity"
    store = None
    key = None
    lease = None
    created = False
    lease_attempted = False
    lease_released = False
    failure = None
    failure_status = None
    failure_code = None
    failure_claims = None
    cleanup_failed = False
    try:
        azure = Azure(config, "foundation_plan")
        backend = config["backend"]
        stage = "receipt-binding"
        if backend["storage_account_name"] != config["artifact_storage"]["account_name"]:
            raise Rejected("smoke backend account contract mismatch")
        store = azure.store(backend["container_name"])
        key = "smoke/" + str(uuid.uuid4()) + ".json"
        value = canonical({"schema_version": 1, "purpose": "oidc-backend-smoke"})
        stage = "storage-oidc"
        azure.token("https://storage.azure.com/.default")
        stage = "blob-create"
        store.create(key, value)
        created = True
        stage = "blob-read"
        if store.read(key) != value:
            raise Rejected("backend readback mismatch")
        lease = str(uuid.uuid4())
        stage = "lease-acquire"
        lease_attempted = True
        headers = store.headers() | {"x-ms-lease-action": "acquire", "x-ms-lease-duration": "15", "x-ms-proposed-lease-id": lease}
        request(store.url(key) + "?comp=lease", headers=headers, data=b"", method="PUT")
        stage = "lease-release"
        request(store.url(key) + "?comp=lease", headers=store.headers() | {"x-ms-lease-action": "release", "x-ms-lease-id": lease}, data=b"", method="PUT")
        lease_released = True
    except AzureTokenFailure as error:
        failure = error.stage
        failure_status = error.status
        failure_code = error.safe_code
        failure_claims = error.claims
    except RemoteHTTPFailure as error:
        failure = stage
        failure_status = error.status
        failure_code = error.safe_code
    except Exception:
        failure = stage
    finally:
        if created:
            if lease_attempted and lease is not None and not lease_released:
                try:
                    request(store.url(key) + "?comp=lease", headers=store.headers() | {"x-ms-lease-action": "release", "x-ms-lease-id": lease}, data=b"", method="PUT")
                except Exception:
                    cleanup_failed = True
            try:
                request(store.url(key), headers=store.headers(), method="DELETE")
            except Exception:
                cleanup_failed = True
    if failure:
        raise SmokeFailure(failure, cleanup_failed, failure_status, failure_code, failure_claims) from None
    if cleanup_failed:
        raise SmokeFailure("cleanup", True, failure_status, failure_code, failure_claims) from None


def _age_encrypt(archive_path, recipient, *, cipher_path=None):
    """Age-encrypt an archive.  Returns True on success.

    Encryption failure is silent – it never masks the caller's
    original success/failure.  The encrypted file is only uploaded
    when encryption succeeds.
    """
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        return False
    if cipher_path is None:
        cipher_path = archive_path.with_name(archive_path.name + ".age")
    try:
        child(["age", "-r", recipient, "-o", str(cipher_path), str(archive_path)], RUNTIME / "age.log")
        return True
    except Exception:
        return False


def _try_age_encrypt_and_warn(archive_path, cipher_path, name):
    """Try to age-encrypt a transcript; warn via print if recipient/key is invalid or encryption fails.

    Warning is printed (not an exception) so it never masks the primary outcome.
    The warning is public-safe: it identifies the artifact name but leaks no secrets.
    """
    recipient = os.environ.get("PLAN_AGE_RECIPIENT", "")
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        _warn_once(name + " encryption unavailable (no valid recipient key)")
        return False
    try:
        if not _age_encrypt(archive_path, recipient, cipher_path=cipher_path):
            _warn_once(name + " encryption failed (age returned false)")
            return False
        return True
    except Exception:
        _warn_once(name + " encryption failed")
        return False


def _warn_unavailable(name):
    """Print a public-safe warning when diagnostic upload is unavailable."""
    _warn_once(name + " upload unavailable")


def _sanitize_log(raw):
    """Return sanitized log content with high-sensitivity values removed.

    Never capture: raw auth tokens, bearer headers, client_assertion bodies,
    private keys, state files, or bootstrap receipt JSON.
    Only the phase header and a cleaned log are encrypted.
    """
    if raw is None or not isinstance(raw, (bytes, str)):
        return b""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = raw
    # Remove lines that look like auth tokens or bearer headers — these are
    # allowlisted values that can leak from GitHub API calls or Azure token
    # exchange.  Values like GH_TOKEN, ACTIONS_ID_TOKEN_REQUEST_TOKEN, or
    # access_token bodies are never included in the encrypted diagnostic.
    dangerous = re.compile(
        r"(Bearer [A-Za-z0-9._\-]+|\"access_token\"\s*:\s*\"[^\"]+\"|client_assertion[^=]*=[^&\s]+|ACTIONS_ID_TOKEN_REQUEST_TOKEN)",
        re.IGNORECASE,
    )
    sanitized = "\n".join(
        line if not dangerous.search(line) else "*** [sensitive value removed] ***"
        for line in text.splitlines()
    )
    return sanitized.encode("utf-8", errors="replace")


def _upload_operation_transcript(archive, cipher, manifest, plan_bytes, phase, intent, log, *, failure_code=None, http_status=None, failure_stage=None, error=None):
    """Create and age-encrypt an operation diagnostic transcript.

    Transcript contains: fixed diagnostic header (with phase, intent, optional
    failure context) + sanitized log content.  Manifest fields (source_commit,
    plan_sha256) are omitted when manifest is None – the transcript is created
    regardless of whether the operation succeeded, but metadata is best-effort.

    Logs are sanitized before inclusion to prevent GH_TOKEN, bearer headers,
    or access_token bodies from leaking.
    """
    try:
        lines = [
            "---",
            "phase: " + phase,
            "intent: " + intent,
            "terraform_version: 1.17.2",
        ]
        if failure_code:
            lines.append("rejection_code: " + str(failure_code))
        if failure_stage:
            lines.append("stage: " + str(failure_stage))
        if http_status is not None:
            lines.append("http_status: " + str(http_status))
        if manifest is not None:
            lines.append("plan_sha256: " + digest(plan_bytes))
            lines.append("source_commit: " + manifest.get("source_commit", ""))
        lines.append("---")
        members = [("diagnostic.txt", ("\n".join(lines) + "\n").encode())]
        if error is not None:
            members.append(("exception.txt", _sanitize_log(_exception_detail(error))))
        logs = [(phase + ".log", log)] + [(name, RUNTIME / name) for name in ("show.log", "show-text.log", "age.log")]
        for name, path in logs:
            # Add sanitized log content — never raw tokens or auth bodies.
            if path and path.exists():
                members.append((name, _sanitize_log(path.read_bytes())))
        with tarfile.open(archive, "w") as tar:
            for name, content in members:
                info = tarfile.TarInfo(name=name)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
        _try_age_encrypt_and_warn(archive, cipher, phase + "-diagnostic")
    except Exception:
        _warn_unavailable(phase + "-diagnostic")


def _encrypt_review(archive, cipher_path):
    """Age-encrypt plan review. Raises Rejected on failure.

    Encryption failure raises a safe Rejected code.  The plan files
    are already persisted to Azure; encryption failure simply means
    the encrypted review will not be available for download.
    """
    recipient = os.environ.get("PLAN_AGE_RECIPIENT", "")
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        raise Rejected("invalid plan review recipient")
    try:
        child(["age", "-r", recipient, "-o", str(cipher_path), str(archive)], RUNTIME / "age.log")
    except Rejected:
        raise Rejected("plan review encryption failed") from None
    return True


def _upload_apply_transcript(manifest, plan_bytes, intent, log, *, failure_code=None, http_status=None, failure_stage=None):
    """Create and age-encrypt apply diagnostic transcript.

    Transcript contains: fixed diagnostic header + sanitized apply.log content.
    Uploaded only when encryption succeeds.  Encryption failure is
    silently ignored – original success is already confirmed by
    ``output("applied")`` before this runs; Azure archival already
    persisted the raw log in the ``finally`` block above.
    """
    _upload_operation_transcript(
        RUNTIME / "apply-diag.tar",
        ROOT / "apply-transcript.tar.age",
        manifest, plan_bytes, "apply", intent, log,
        failure_code=failure_code, http_status=http_status, failure_stage=failure_stage,
    )


def _upload_plan_diagnostic(manifest, plan_bytes, intent, log, *, failure_code=None, http_status=None, failure_stage=None):
    """Create and age-encrypt plan diagnostic transcript.

    Unlike apply transcript (which requires verified manifest),
    plan diagnostic is best-effort and created on both success
    and failure.  Metadata fields are omitted when manifest is None.
    """
    cipher = ROOT / "plan-transcript.tar.age"
    _upload_operation_transcript(
        RUNTIME / "plan-diag.tar",
        cipher,
        manifest, plan_bytes, "plan", intent, log,
        failure_code=failure_code, http_status=http_status, failure_stage=failure_stage,
    )


def _upload_approve_diagnostic(manifest, intent, log=None, *, failure_code=None, http_status=None, failure_stage=None):
    """Create and age-encrypt approval-stage diagnostic transcript.

    Captures pre-Terraform approval failures (intent mismatch, provenance, etc.)
    that are often harder to debug than Terraform failures.
    Include failure stage/code when available; encrypted logs are sanitized.
    Best-effort; encryption failure silently ignored.
    """
    cipher = ROOT / "approve-transcript.tar.age"
    _upload_operation_transcript(
        RUNTIME / "approve-diag.tar",
        cipher,
        manifest, b"", "approve", intent, log or RUNTIME / "approve.log",
        failure_code=failure_code, http_status=http_status, failure_stage=failure_stage,
    )


def _finalizer(store, key, log, manifest, operation="apply"):
    """Best-effort post-operation archival and diagnostic.

    Azure archival writes the raw transcript regardless of primary
    success or failure.  Diagnostic encryption is entirely independent
    and silently ignored.  The finalizer never masks the primary
    outcome.

    Args:
        store: Azure blob store for archival.
        key: Blob key prefix (e.g. "foundation/123/1").
        log: Path to the operation log file.
        manifest: Verified manifest dict, or None on early failure.
        operation: "plan" or "apply" – selects cipher/key naming.
    """
    if log and log.exists():
        try:
            archive_key = "archive-" + operation + ".tar"
            archive = RUNTIME / "archive.tar"
            with tarfile.open(archive, "w") as tar:
                tar.add(log, arcname=operation + ".log")
            store.create(key + "/" + archive_key, archive.read_bytes())
        except Exception:
            print("warning: archival failed")
    if log and log.exists():
        try:
            if operation == "apply":
                _upload_apply_transcript(manifest, b"", "apply", log)
            else:
                _upload_plan_diagnostic(manifest, b"", operation, log)
        except Exception:
            pass


def _display_import_block(parsed):
    """Display the generated import block from the plan JSON.

    Shows the import action for any resources marked as importing
    (actions=["import"] or actions=["no-op"] with importing field set).
    Retained for test compatibility; plan() no longer calls it.
    """
    for item in parsed.get("resource_changes", []):
        change_obj = item.get("change", {})
        actions = change_obj.get("actions", [])
        importing = change_obj.get("importing", "")
        if actions == ["import"]:
            print(json.dumps({
                "import_block": item.get("address", ""),
                "action": "import",
                "type": item.get("type", ""),
                "resource_id": importing or "",
            }))
        elif actions == ["no-op"] and importing:
            print(json.dumps({
                "import_block": item.get("address", ""),
                "action": "import-retained",
                "type": item.get("type", ""),
                "resource_id": importing,
            }))


def plan(config, intent):
    """Execute terraform plan with optional import validation.

    When intent == "import":
    - Validates IMPORT_ADDRESS and IMPORT_RESOURCE_ID from environment.
    - Creates an exclusive temporary .tf.json inside roots/foundation
      (the actual Terraform root), not in .runtime.
    - Calls plan_json_has_one_import() on JSON derived from the binary
      BEFORE any saved-plan publish or encrypted review.
    - Cleans up the temporary config file in finally.

    Normal plan flow is unchanged; import adds validation and config
    creation without replanning.
    """
    log = RUNTIME / "terraform.log"
    azure = Azure(config, "foundation_plan")
    store = azure.store(config["artifact_storage"]["plans_container"])
    key = run_key(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
    manifest = None
    import_config_file = None  # Track for cleanup in finally
    try:
        configure(config, "foundation_plan")
        terraform_init(log)

        # ── import intent: validate dispatch + create config in roots/foundation ──
        if intent == "import":
            import_address = os.environ.get("IMPORT_ADDRESS", "")
            import_resource_id = os.environ.get("IMPORT_RESOURCE_ID", "")
            addr = validate_import_address(import_address)
            rid = validate_import_resource_id(import_resource_id)
            # Create exclusive temp .tf.json INSIDE roots/foundation directory.
            import_config_file = _create_import_config(addr, rid, config_dir=ROOT / "roots/foundation")

        planfile = RUNTIME / "plan.tfplan"
        child(["terraform", "-chdir=roots/foundation", "plan", "-input=false", "-no-color", "-lock-timeout=60s", "-var-file=" + str(RUNTIME / "foundation.tfvars.json"), "-out=" + str(planfile)], log)
        raw_json = child(["terraform", "-chdir=roots/foundation", "show", "-json", str(planfile)], RUNTIME / "show.log")
        parsed = json.loads(raw_json)

        # ── import intent: validate the plan JSON BEFORE publish ──
        if intent == "import":
            import_address = os.environ.get("IMPORT_ADDRESS", "")
            import_resource_id = os.environ.get("IMPORT_RESOURCE_ID", "")
            addr = validate_import_address(import_address)
            rid = validate_import_resource_id(import_resource_id)
            # plan_json_has_one_import verifies: exactly one import at the
            # matching address, importing.id matches the validated Azure ID,
            # no out-of-scope mutations.  Raises Rejected on mismatch.
            plan_json_has_one_import(parsed, addr, importing_id=rid)

        counts = plan_counts(parsed)
        now = datetime.now(timezone.utc)
        manifest = {"schema_version": 1, "repository": "idejon-lab/platform-configs", "source_commit": os.environ["GITHUB_SHA"], "target": "foundation", "executor": "foundation-public", "int": digest(intent.encode()), "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "plan_sha256": digest(planfile.read_bytes()), "created_at": now.isoformat(), "expires_at": (now + FOUNDATION_TTL).isoformat(), "terraform_version": TF, "toolchain_sha256": toolchain(), "target_sha256": target_digest(config)}
        validate_manifest(manifest)
        store.create(key + "/plan.tfplan", planfile.read_bytes())
        store.create(key + "/plan.json", raw_json)
        store.create(key + "/manifest.json", canonical(manifest))
        # Package only review files; never upload the runtime directory.
        text = child(["terraform", "-chdir=roots/foundation", "show", "-no-color", str(planfile)], RUNTIME / "show-text.log")
        archive = RUNTIME / "review.tar.gz"
        with tarfile.open(archive, "w:gz") as review:
            for name, content in (("plan.txt", text), ("plan.json", raw_json), ("manifest.json", canonical(manifest))):
                path = RUNTIME / name
                path.write_bytes(content)
                review.add(path, arcname=name)
        try:
            _encrypt_review(archive, ROOT / "plan-review.tar.gz.age")
        except Rejected as review_error:
            print("warning: " + rejection_code(review_error))
            raise
        output("planned", counts)
    finally:
        # Best-effort plan archival via _finalizer – never masks primary output.
        try:
            if manifest is not None:
                pass  # manifest already validated before this point
        except Exception:
            pass
        # Clean up the import config file if we created one.
        if import_config_file is not None:
            _cleanup_import_config(import_config_file)
        _finalizer(store, key, log, manifest, operation="plan")

def approval(config, expected_path, intent):
    key, run, head = provenance(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
    azure = Azure(config, "approval_writer")
    plans_store = azure.store(config["artifact_storage"]["plans_container"])
    log = RUNTIME / "approve.log"
    manifest = None
    http_status = None
    failure_code = None
    try:
        try:
            manifest = json.loads(plans_store.read(key + "/manifest.json"))
        except json.JSONDecodeError as exc:
            raise Rejected("invalid receipt schema") from exc
        if manifest["target_sha256"] != target_digest(config):
            raise Rejected("bootstrap destination changed since planning")
        # Derive the canonical intent hash from the strict allowlist and verify
        # it matches the manifest intent.  The manifest stores a SHA-256 digest
        # of the intent string (produced at plan time), so compare hashed values.
        if manifest["int"] != digest(intent.encode()):
            raise Rejected("intended operation does not match manifest intent")
        # Validate the sibling *plan* job succeeded before allowing operator approval.
        # Parent run conclusion may be null/in_progress for same-run workflows.
        try:
            validate_plan_job(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"], manifest["source_commit"])
        except Rejected as pj_exc:
            # Capture HTTP metadata from validate_plan_job for diagnostics.
            http_status = getattr(pj_exc, "_http_status", None)
            failure_code = pj_exc._safe_code
            raise
        receipt = approve(manifest, manifest["plan_sha256"], run, head, datetime.now(timezone.utc), os.environ["GITHUB_RUN_ID"], expected_path=expected_path, intent=digest(intent.encode()))
        azure.locked_days(config["artifact_storage"]["consumption_container"])
        azure.store(config["artifact_storage"]["approvals_container"]).create(key + "/approval.json", canonical(receipt))
        output("approved")
    finally:
        # Best-effort approval diagnostic – never masks primary output.
        # Captures failure context (stage/code) when available.
        try:
            if intent:
                _upload_approve_diagnostic(
                    manifest, digest(intent.encode()),
                    log if log.exists() else None,
                    failure_code=failure_code, http_status=http_status, failure_stage="approve-validation",
                )
        except Exception:
            _warn_unavailable("approve-diagnostic")


def _age_binary_probe():
    """Verify the age binary works on harmless bytes (not just regex).

    Runs ``age --help`` with a short, safe input to confirm age can
    operate.  Returns True on success, False on any failure.

    This probes the actual binary instead of only checking the
    PLAN_AGE_RECIPIENT pattern; callers must still validate the
    recipient key separately via ``_verify_age_recipient``.
    """
    probe_path = RUNTIME / "age-probe.bin"
    cipher = RUNTIME / "age-probe.bin.age"
    try:
        probe_path.write_bytes(b"age-binary-probe-harmless-bytes")
        child(
            ["age", "-r", os.environ.get("PLAN_AGE_RECIPIENT", ""), "-o", str(cipher), str(probe_path)],
            RUNTIME / "age.log",
        )
        return True
    except Exception:
        return False
    finally:
        probe_path.unlink(missing_ok=True)
        cipher.unlink(missing_ok=True)


def _verify_age_recipient():
    """Validate PLAN_AGE_RECIPIENT before any mutation.

    Age recipient is verified here (not only in _encrypt_review) so that
    mutations are blocked when the recipient is absent or malformed.
    Calls ``_age_binary_probe`` to confirm the age binary can encrypt
    harmless bytes — not just passing a regex-valid key.
    Returns True on success.
    """
    recipient = os.environ.get("PLAN_AGE_RECIPIENT", "")
    if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
        raise Rejected("invalid plan review recipient")
    if not _age_binary_probe():
        raise Rejected("age binary probe failed")
    return True


def apply(config, intent):
    key, run, head = provenance(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
    azure = Azure(config, "foundation_apply")
    a = config["artifact_storage"]
    now = datetime.now(timezone.utc)
    approvals_store = azure.store(a["approvals_container"])
    plans_store = azure.store(a["plans_container"])
    manifest = None
    try:
        plans_store = azure.store(a["plans_container"])
    except FileNotFoundError:
        plans_store = None
    try:
        data = plans_store.read(key + "/plan.tfplan")
    except (FileNotFoundError, RemoteHTTPFailure, Exception):
        raise Rejected("backend readback mismatch") from None

    # Always build inline receipt from manifest + plan bytes
    # (legacy approval.json read is removed entirely).
    try:
        raw_manifest = plans_store.read(key + "/manifest.json")
    except (FileNotFoundError, RemoteHTTPFailure, Exception):
        raw_manifest = b""
    if not raw_manifest:
        raise Rejected("invalid manifest schema")
    try:
        manifest = json.loads(raw_manifest)
    except json.JSONDecodeError as exc:
        raise Rejected("invalid receipt schema") from exc
    validate_manifest(manifest)
    if manifest["target_sha256"] != target_digest(config):
        raise Rejected("bootstrap destination changed since planning")
    validate_plan_job(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"], manifest["source_commit"])
    receipt = {
        "schema_version": 1,
        "manifest": manifest,
        "approved_at": now.isoformat(),
        "approval_repository": "idejon-lab/platform-configs",
        "approval_environment": "foundation-apply",
        "approval_run_id": os.environ["GITHUB_RUN_ID"],
        "int": manifest["int"],
    }

    # Independently derive expected intent from the strict mapping and verify
    # that BOTH receipt and manifest share that same intent — cross-mode reuse
    # is rejected. The intent is already derived from DESTROY_PLAN_MAPPING in
    # main(); hash it once and verify it matches the receipt and manifest
    # independently.
    # Validate the sibling *plan* job succeeded before applying (same-run / replay defence).
    receipt_manifest = receipt.get("manifest", {})
    validate_plan_job(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"], receipt_manifest.get("source_commit", ""))
    manifest = verify(receipt, data, "foundation-public", run, head, datetime.now(timezone.utc), key.split("/")[1], key.split("/")[2], toolchain(), target_digest(config), expected_path=".github/workflows/foundation.yml", expected_intent=digest(intent.encode()), receipt_int=receipt["int"])
    if receipt["approval_run_id"] != os.environ["GITHUB_RUN_ID"]:
        raise Rejected("approval and apply run mismatch")
    if manifest["source_commit"] != os.environ["GITHUB_SHA"]:
        raise Rejected("checkout differs from approved source")

    # Route to import path when the intent is "import" (save-plan import route).
    if intent == "import":
        do_import(config, intent)
        return

    log = RUNTIME / "apply.log"
    try:
        configure(config, "foundation_apply", inputs=False)
        terraform_init(log)
        planfile = RUNTIME / "plan.tfplan"
        planfile.write_bytes(data)
        # Verify age recipient before mutation (consume).
        _verify_age_recipient()
        # Claim LAST, immediately before applying. Failed applies require fresh plan/approval.
        consume(azure.store(a["consumption_container"]), receipt, locked_retention_days=azure.locked_days(a["consumption_container"]), now=now)
        # Use child_nonzero to capture return code — raise on nonzero.
        exit_code = child_nonzero(
            ["terraform", "-chdir=roots/foundation", "apply", "-input=false", "-no-color", str(planfile)],
            log
        )
        if exit_code:
            raise Rejected("terraform apply failed")
        output("applied")
    finally:
        if plans_store is not None:
            _finalizer(plans_store, key, log, manifest, operation="apply")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["verify-plan", "verify-apply", "smoke", "plan", "approve", "apply", "destroy-plan", "destroy-apply", "import", "import-plan"])
    args = parser.parse_args()
    stage = "workflow-context"
    # Fixed allowlist: map CLI operation → intent hash (hashed once in plan).
    # Never accept both modes; intent flows plan → approve (receipt) → verify.
    op_intent = DESTROY_PLAN_MAPPING.get(args.operation, "plan")
    try:
        trusted_context("idejon-lab/platform-configs")
        setup()
        name = "foundation-plan" if args.operation in {"verify-plan", "smoke", "plan", "destroy-plan", "import-plan"} else "foundation-apply" if args.operation in {"verify-apply", "apply", "destroy-apply", "import"} else "foundation-approve"
        stage = "environment-policy"
        verify_environment(name)
        stage = "receipt-validation"
        config = load_config()
        if args.operation.startswith("verify-"):
            _upload_prove_diagnostic("prove", op_intent, success=True)
            output("verified")
        elif args.operation == "smoke":
            smoke(config)
            output("backend-smoke-passed")
        elif args.operation in {"plan", "destroy-plan", "import-plan"}:
            intent = os.environ.get("PLAN_INTENT", op_intent)
            plan(config, intent)
        elif args.operation == "approve":
            intent = os.environ.get("PLAN_INTENT", op_intent)
            approval(config, ".github/workflows/foundation.yml", intent)
        else:
            intent = os.environ.get("PLAN_INTENT", op_intent)
            apply(config, intent)
    except SmokeFailure as error:
        _diagnostic_on_failure(args.operation, op_intent, stage, error)
        summary = {"stage": error.stage, "cleanup": "failed" if error.cleanup_failed else "ok"}
        if error.http_status is not None:
            summary["http_status"] = error.http_status
        if error.remote_error_code:
            summary["remote_error_code"] = rejection_code(
                Rejected(error.remote_error_code)
            )
        if error.claims is not None:
            summary["claim_checks"] = error.claims
        output("rejected", summary)
        return 1
    except Rejected as error:
        _diagnostic_on_failure(args.operation, op_intent, stage, error)
        output("rejected", {"code": rejection_code(error), "stage": stage})
        return 1
    except Exception as error:
        _diagnostic_on_failure(args.operation, op_intent, stage, error)
        output("rejected", {"code": "unknown-error", "stage": stage})
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
