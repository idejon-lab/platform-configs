#!/usr/bin/env python3
# BLAST RADIUS: resource
# TICKET: idejon-lab-development-bootstrap
"""Trusted manual workflow entry points: plan, apply, destroy and the backend smoke test.

This repository and its logs are public. Public output is fixed key=value lines and a
step summary of resource addresses and actions. Everything else goes into
age-encrypted artifacts or private blob storage.
"""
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
from protocol import (FOUNDATION_TTL, REASONS, REPOSITORY, TERRAFORM_VERSION, Rejected, canonical, consume, digest,
                      plan_counts, rejection_code, run_key, validate_manifest, validate_plan_job_output, verify_plan)
from cloud import Azure, AzureTokenFailure, RemoteHTTPFailure, github, load_config, request, trusted_context, verify_environment

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
RECIPIENT = re.compile(r"age1[a-z0-9]{58}\Z")
MODULES = {"tf-module-virtual-network", "tf-module-network-security-group", "tf-module-route-table", "tf-module-private-dns-zone", "tf-module-linux-vm"}
# command -> (phase, intent bound into the plan manifest)
COMMANDS = {"plan": ("plan", "plan"), "destroy-plan": ("plan", "destroy-plan"),
            "apply": ("apply", "plan"), "destroy-apply": ("apply", "destroy-plan"), "smoke": ("smoke", None)}
ENVIRONMENTS = {"plan": "foundation-plan", "apply": "foundation-apply", "smoke": "foundation-plan"}


# -- public output -----------------------------------------------------------

def output(status, fields=None):
    # key=value only: GitHub masks braces because multi-line JSON secrets contain them.
    print("status=" + status)
    for key, value in sorted((fields or {}).items()):
        items = [(f"{key}_{k}", v) for k, v in sorted(value.items())] if isinstance(value, dict) else [(key, value)]
        for name, item in items:
            print(f"{name}={str(item).lower() if isinstance(item, bool) else item}")


def summarize(*lines):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as summary:
            summary.write("\n".join(lines) + "\n")


def public_address(address):
    # Addresses come from this public source. Guard against a future for_each keyed on a private value.
    private = r"/|\d+\.\d+\.\d+\.\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-|[`|\n]"
    return "(redacted)" if re.search(private, address) else address


def plan_changes(plan_json):
    """(action, public address) for every resource the plan touches; never values or IDs."""
    changes = []
    for item in plan_json.get("resource_changes", []):
        change = item["change"]
        actions = change["actions"]
        action = "replace" if len(actions) == 2 else actions[0]
        if change.get("importing"):
            action = "import" if action == "no-op" else "import + " + action
        if action != "no-op":
            changes.append((action, public_address(item.get("address", ""))))
    return changes


def plan_summary(plan_json, intent):
    """Markdown lines: resource address and action only."""
    counts = " ".join(f"{k}={v}" for k, v in plan_counts(plan_json).items())  # also rejects unknown actions
    rows, destructive = [], 0
    for action, address in plan_changes(plan_json):
        if "replace" in action or "delete" in action:
            destructive += 1
            action = f":warning: **{action.upper()}**"
        rows.append(f"| `{address}` | {action} |")
    lines = ["## " + ("Destroy plan" if intent == "destroy-plan" else "Plan"), ""]
    if destructive:
        lines += [f":warning: **{destructive} resource(s) will be deleted or replaced.**", ""]
    lines += ["| Resource | Action |", "| --- | --- |", *rows, ""] if rows else ["No resource changes.", ""]
    return lines + [counts, "", "Full plan: download artifact `plan-review` (age-encrypted, kept 1 day)."]


# -- private detail ----------------------------------------------------------

def run(args, log, failure):
    """Run a child process. Its output only ever goes to a private log."""
    result = subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    with log.open("ab") as f:
        f.write(result.stdout)
    if result.returncode:
        raise Rejected(failure)
    return result.stdout


def terraform(log, failure, *args):
    return run(["terraform", "-chdir=roots/foundation", *args], log, failure)


def sanitize(raw):
    """Drop lines that look like tokens or auth bodies, even inside encrypted files."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    dangerous = re.compile(r"Bearer [A-Za-z0-9._\-]+|\"access_token\"\s*:\s*\"[^\"]+\"|client_assertion[^=]*=[^&\s]+|ACTIONS_ID_TOKEN_REQUEST_TOKEN", re.IGNORECASE)
    return "\n".join("*** [sensitive value removed] ***" if dangerous.search(line) else line for line in text.splitlines()).encode("utf-8", errors="replace")


def exception_detail(error):
    """Type, message and traceback of an exception and its causes, for encrypted transcripts only."""
    parts = []
    while error is not None:
        parts.append("".join(traceback.format_tb(error.__traceback__)) + "".join(traceback.format_exception_only(type(error), error)))
        error = error.__cause__ or error.__context__
    return "\ncaused by:\n".join(parts)


def age_encrypt(source, cipher, failure):
    recipient = os.environ.get("PLAN_AGE_RECIPIENT", "")
    if not RECIPIENT.match(recipient):
        raise Rejected("invalid plan review recipient")
    run(["age", "-r", recipient, "-o", str(cipher), str(source)], RUNTIME / "age.log", failure)


def write_transcript(phase, intent, stage, error):
    """Encrypt <phase>-transcript.tar.age. Best effort: never changes the outcome."""
    try:
        RUNTIME.mkdir(mode=0o700, exist_ok=True)
        header = ["phase: " + phase, "intent: " + intent, "stage: " + stage,
                  "result: " + ("success" if error is None else "failure"),
                  "terraform_version: " + TERRAFORM_VERSION, "source_commit: " + os.environ.get("GITHUB_SHA", "")]
        members = []
        if error is not None:
            header.append("rejection_code: " + rejection_code(error))
            if getattr(error, "status", None) is not None:
                header.append("http_status: " + str(error.status))
            members.append(("exception.txt", sanitize(exception_detail(error))))
        members.insert(0, ("diagnostic.txt", ("\n".join(header) + "\n").encode()))
        for name in (phase + ".log", "show.log", "show-text.log", "age.log"):
            if (RUNTIME / name).exists():
                members.append((name, sanitize((RUNTIME / name).read_bytes())))
        archive = RUNTIME / (phase + "-transcript.tar")
        with tarfile.open(archive, "w") as tar:
            for name, content in members:
                info = tarfile.TarInfo(name=name)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
        age_encrypt(archive, ROOT / (phase + "-transcript.tar.age"), "transcript encryption failed")
    except Exception:
        print("warning: " + phase + "-transcript unavailable")


def archive_log(store, key, log, phase):
    """Keep the raw log in private storage beyond the artifact retention. Best effort."""
    if not log.exists():
        return
    try:
        archive = RUNTIME / "archive.tar"
        with tarfile.open(archive, "w") as tar:
            tar.add(log, arcname=phase + ".log")
        store.create(f"{key}/archive-{phase}.tar", archive.read_bytes())
    except Exception:
        print("warning: archival failed")


# -- shared setup ------------------------------------------------------------

def setup():
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    os.chmod(RUNTIME, 0o700)
    os.umask(0o077)


def target_digest(config):
    return digest(canonical({k: config[k] for k in ("project", "tenant_id", "subscription_id", "region", "backend", "resource_groups")}))


def toolchain():
    return digest((ROOT / "toolchain.json").read_bytes() + (ROOT / "modules.lock.json").read_bytes())


def checkout_modules(log):
    lock = json.loads((ROOT / "modules.lock.json").read_text())
    if lock.get("schema_version") != 1:
        raise Rejected("invalid module lock")
    if set(lock["modules"]) != MODULES:
        raise Rejected("module lock incomplete")
    for name, item in lock["modules"].items():
        version, commit = item.get("version", ""), item.get("commit", "")
        if not re.fullmatch(r"v\d+\.\d+\.\d+", version) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise Rejected("module release has not been verified")
        path = ROOT.parent / name
        if path.exists():
            raise Rejected("module workspace must be clean")
        failure = "module checkout failed"
        run(["git", "init", "--quiet", str(path)], log, failure)
        run(["git", "-C", str(path), "fetch", "--depth=1", "https://github.com/idejon-lab/" + name + ".git", "refs/tags/" + version], log, failure)
        if run(["git", "-C", str(path), "rev-parse", "FETCH_HEAD^{commit}"], log, failure).decode().strip() != commit:
            raise Rejected("module tag commit mismatch")
        run(["git", "-C", str(path), "checkout", "--detach", "--quiet", commit], log, failure)


def configure(config, identity, *, inputs, azure=None):
    backend = config["backend"]
    if backend.get("use_oidc") is not True or backend.get("use_azuread_auth") is not True:
        raise Rejected("Entra-only OIDC backend required")
    os.environ.update({"ARM_TENANT_ID": config["tenant_id"], "ARM_SUBSCRIPTION_ID": config["subscription_id"],
                       "ARM_CLIENT_ID": config["identities"][identity]["client_id"], "ARM_USE_OIDC": "true",
                       "ARM_USE_AZUREAD": "true", "TF_IN_AUTOMATION": "true", "TF_INPUT": "false"})
    values = {k: backend[k] for k in ("resource_group_name", "storage_account_name", "container_name", "key")}
    values.update({"use_oidc": True, "use_azuread_auth": True, "tenant_id": config["tenant_id"], "subscription_id": config["subscription_id"]})
    (RUNTIME / "backend.hcl").write_text("\n".join(k + " = " + json.dumps(v) for k, v in values.items()) + "\n")
    if inputs:
        tfvars = json.loads(os.environ["FOUNDATION_TFVARS_JSON"])
        if any(tfvars.get(name) != config.get(name) for name in ("tenant_id", "subscription_id", "region", "project")):
            raise Rejected("foundation input target mismatch")
        validate_enrollment(tfvars, config)
        if azure is not None:
            # The WireGuard source address changes with the operator's network and is owned by
            # lab-control.py, so adopt the live rule instead of a stored copy. First deploy keeps tfvars.
            live = azure.live_operator_cidrs(tfvars["management_resource_group"]["name"], tfvars["project"])
            if live:
                tfvars["wireguard"]["operator_public_cidrs"] = live
            print("operator_source=" + ("live-nsg-rule" if live else "tfvars"))
        (RUNTIME / "foundation.tfvars.json").write_bytes(canonical(tfvars))


def terraform_init(log):
    version = json.loads(run(["terraform", "version", "-json"], log, "terraform init failed"))["terraform_version"]
    if version != TERRAFORM_VERSION:
        raise Rejected("unvalidated Terraform CLI")
    checkout_modules(log)
    terraform(log, "terraform init failed", "init", "-input=false", "-lockfile=readonly", "-backend-config=" + str(RUNTIME / "backend.hcl"))
    terraform(log, "terraform validate failed", "validate", "-no-color")


# -- plan and apply ----------------------------------------------------------

def create_plan(config, intent):
    log = RUNTIME / "plan.log"
    key = run_key(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
    azure = Azure(config, "foundation_plan")
    store = azure.store(config["artifact_storage"]["plans_container"])
    try:
        configure(config, "foundation_plan", inputs=True, azure=azure)
        terraform_init(log)
        planfile = RUNTIME / "plan.tfplan"
        destroy = ["-destroy"] if intent == "destroy-plan" else []
        terraform(log, "terraform plan failed", "plan", *destroy, "-input=false", "-no-color", "-lock-timeout=60s",
                  "-var-file=" + str(RUNTIME / "foundation.tfvars.json"), "-out=" + str(planfile))
        raw_json = terraform(RUNTIME / "show.log", "terraform show failed", "show", "-json", str(planfile))
        parsed = json.loads(raw_json)
        summary, counts = plan_summary(parsed, intent), plan_counts(parsed)  # unknown actions reject before publishing
        now = datetime.now(timezone.utc)
        manifest = validate_manifest({
            "schema_version": 1, "repository": REPOSITORY, "source_commit": os.environ["GITHUB_SHA"],
            "target": "foundation", "executor": "foundation-public", "int": digest(intent.encode()),
            "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
            "plan_sha256": digest(planfile.read_bytes()), "created_at": now.isoformat(),
            "expires_at": (now + FOUNDATION_TTL).isoformat(), "terraform_version": TERRAFORM_VERSION,
            "toolchain_sha256": toolchain(), "target_sha256": target_digest(config)})
        store.create(key + "/plan.tfplan", planfile.read_bytes())
        store.create(key + "/plan.json", raw_json)
        store.create(key + "/manifest.json", canonical(manifest))
        text = terraform(RUNTIME / "show-text.log", "terraform show failed", "show", "-no-color", str(planfile))
        # Package only review files; never upload the runtime directory.
        archive = RUNTIME / "review.tar.gz"
        with tarfile.open(archive, "w:gz") as review:
            for name, content in (("plan.txt", text), ("plan.json", raw_json), ("manifest.json", canonical(manifest))):
                (RUNTIME / name).write_bytes(content)
                review.add(RUNTIME / name, arcname=name)
        age_encrypt(archive, ROOT / "plan-review.tar.gz.age", "plan review encryption failed")
    finally:
        archive_log(store, key, log, "plan")
    summarize(*summary)
    output("planned", counts)
    for action, address in plan_changes(parsed):  # readable through the job log API, unlike the summary
        print(f"change={action} address={address}")


def verify_current_run(commit):
    """Ask GitHub, not the environment: right workflow, main unmoved, plan job green."""
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    prefix = "/repos/" + REPOSITORY
    path = f"{prefix}/actions/runs/{run_id}/attempts/{attempt}"
    info = github(path)
    expected = {"id": int(run_id), "run_attempt": int(attempt), "head_sha": commit, "head_branch": "main",
                "event": "workflow_dispatch", "path": ".github/workflows/foundation.yml"}
    if any(info.get(k) != v for k, v in expected.items()) or info.get("repository", {}).get("full_name") != REPOSITORY:
        raise Rejected("upstream provenance mismatch")
    if github(prefix + "/git/ref/heads/main")["object"]["sha"] != commit:
        raise Rejected("source is no longer the trusted main commit")
    validate_plan_job_output(github(path + "/jobs").get("jobs", []), commit)


def apply_plan(config, intent):
    """Apply the exact saved plan of this run, once. Never replans."""
    log = RUNTIME / "apply.log"
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    commit = os.environ["GITHUB_SHA"]
    key = run_key(run_id, attempt)
    azure = Azure(config, "foundation_apply")
    storage = config["artifact_storage"]
    plans = azure.store(storage["plans_container"])
    manifest = json.loads(plans.read(key + "/manifest.json"))
    plan_bytes = plans.read(key + "/plan.tfplan")
    verify_plan(manifest, plan_bytes, run_id=run_id, attempt=attempt, commit=commit, intent=intent,
                toolchain_sha256=toolchain(), target_sha256=target_digest(config), now=datetime.now(timezone.utc))
    verify_current_run(commit)
    try:
        configure(config, "foundation_apply", inputs=False)
        terraform_init(log)
        planfile = RUNTIME / "plan.tfplan"
        planfile.write_bytes(plan_bytes)
        # Prove the transcript can be encrypted before anything is mutated.
        probe = RUNTIME / "age-probe"
        probe.write_bytes(b"probe")
        age_encrypt(probe, RUNTIME / "age-probe.age", "invalid plan review recipient")
        # Claim LAST, immediately before applying. A failed apply needs a new plan and approval.
        days = azure.locked_days(storage["consumption_container"])
        try:
            consume(azure.store(storage["consumption_container"]), manifest, locked_days=days, now=datetime.now(timezone.utc))
        except RemoteHTTPFailure as error:
            if error.status in (409, 412):
                raise Rejected("plan already consumed") from error
            raise
        terraform(log, "terraform apply failed", "apply", "-input=false", "-no-color", str(planfile))
    finally:
        archive_log(plans, key, log, "apply")
    summarize("## Applied", "", "The reviewed saved plan was applied. Log: artifact `apply-transcript` (age-encrypted, kept 1 day).")
    output("applied")


# -- backend smoke -----------------------------------------------------------

class SmokeFailure(Rejected):
    def __init__(self, stage, cleanup_failed=False, http_status=None, remote_error_code=None, claims=None):
        self.stage = stage
        self.cleanup_failed = cleanup_failed
        self.http_status = http_status
        self.remote_error_code = remote_error_code
        self.claims = claims
        super().__init__("backend smoke failed")


def smoke(config):
    """Create, read, lease, release and delete a disposable probe blob beside the state."""
    stage, store, key, lease = "identity", None, None, None
    created = released = cleanup_failed = False
    failure, detail = None, (None, None, None)  # http status, AADSTS code, claim checks

    def lease_request(action, extra):
        headers = store.headers() | {"x-ms-lease-action": action} | extra
        request(store.url(key) + "?comp=lease", headers=headers, data=b"", method="PUT")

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
        stage, lease = "lease-acquire", str(uuid.uuid4())
        lease_request("acquire", {"x-ms-lease-duration": "15", "x-ms-proposed-lease-id": lease})
        stage = "lease-release"
        lease_request("release", {"x-ms-lease-id": lease})
        released = True
    except AzureTokenFailure as error:
        failure, detail = error.stage, (error.status, error.safe_code, error.claims)
    except RemoteHTTPFailure as error:
        failure, detail = stage, (error.status, error.safe_code, None)
    except Exception:
        failure = stage
    finally:
        if created:
            if lease is not None and not released:
                try:
                    lease_request("release", {"x-ms-lease-id": lease})
                except Exception:
                    cleanup_failed = True
            try:
                request(store.url(key), headers=store.headers(), method="DELETE")
            except Exception:
                cleanup_failed = True
    if failure or cleanup_failed:
        raise SmokeFailure(failure or "cleanup", cleanup_failed, *detail) from None


# -- entry point -------------------------------------------------------------

def report_rejection(phase, stage, error):
    if isinstance(error, SmokeFailure):
        code, reason = "smoke-failed", "The backend smoke test failed at the stage shown."
        fields = {"code": code, "stage": error.stage, "cleanup": "failed" if error.cleanup_failed else "ok"}
        if error.http_status is not None:
            fields["http_status"] = error.http_status
        if re.fullmatch(r"AADSTS\d+", error.remote_error_code or ""):
            fields["remote_error_code"] = error.remote_error_code
        if error.claims is not None:
            fields["claim_checks"] = error.claims
    else:
        code = rejection_code(error)
        reason = REASONS[code][0]
        fields = {"code": code, "stage": stage}
    lines = ["## Rejected", "", f"`{code}` at stage `{fields['stage']}`: {reason}"]
    if (ROOT / f"{phase}-transcript.tar.age").exists():
        lines += ["", f"Detail: download artifact `{phase}-transcript` (age-encrypted, kept 1 day)."]
    summarize(*lines)
    output("rejected", fields)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=sorted(COMMANDS))
    command = parser.parse_args().command
    phase, intent = COMMANDS[command]
    stage, error = "workflow-context", None
    try:
        trusted_context(REPOSITORY)
        setup()
        stage = "environment-policy"
        verify_environment(ENVIRONMENTS[phase])
        stage = "configuration"
        config = load_config()
        stage = command
        if phase == "plan":
            create_plan(config, intent)
        elif phase == "apply":
            apply_plan(config, intent)
        else:
            smoke(config)
            output("backend-smoke-passed")
    except Exception as caught:
        error = caught
    except BaseException as caught:  # cancel or job timeout: keep the transcript
        error = caught
        raise
    finally:
        if phase != "smoke":
            write_transcript(phase, intent, stage, error)
    if error is None:
        return 0
    report_rejection(phase, stage, error)
    return 1


if __name__ == "__main__":
    sys.exit(main())
