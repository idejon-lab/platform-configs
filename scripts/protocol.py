"""Exact-plan protocol. No cloud access; callers provide an authenticated store."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime, timezone, timedelta

class Rejected(ValueError):
    """The message stays private. Only rejection_code() of it is ever public."""

REPOSITORY = "idejon-lab/platform-configs"
TERRAFORM_VERSION = "1.17.2"
FOUNDATION_TTL = timedelta(hours=24)
HEX = re.compile(r"[0-9a-f]{64}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")

# public code -> (plain-language reason, private messages that map to it)
REASONS = {
    "untrusted-run": ("Only a first-attempt manual run of main with deployment enabled is accepted. Start a new run instead of re-running.", (
        "trusted manual main workflow required", "reruns require a new plan and approval", "deployment wiring has not been enabled")),
    "environment-policy": ("The GitHub environment or repository protection rules differ from the required policy.", (
        "public approval repository policy mismatch", "required environment reviewer not configured", "unexpected environment reviewer policy",
        "administrator environment bypass must be disabled", "environment must use explicit main branch policy",
        "environment branch policy must be main only", "unexpected GitHub API scope")),
    "invalid-configuration": ("The bootstrap receipt, module lock or enrollment input failed validation.", (
        "invalid bootstrap receipt", "bootstrap target is missing", "invalid storage account", "artifact containers must be distinct",
        "bootstrap GitHub binding mismatch", "invalid container", "invalid artifact key", "invalid module lock", "module lock incomplete",
        "module release has not been verified", "module workspace must be clean", "Entra-only OIDC backend required",
        "invalid non-null bootstrap contract", "config_json must be serialized JSON", "unsupported enrollment schema",
        "unapproved runner scope", "invalid namespace", "controller and jobs require separate namespaces",
        "runner bundle source commit missing", "controller version and digest required", "reviewed runner image digest required",
        "exact authenticated bootstrap artifact required", "unvalidated Terraform CLI", "invalid plan review recipient")),
    "target-mismatch": ("The deployment target differs from the bootstrap receipt or changed since planning.", (
        "bootstrap destination changed since planning", "foundation input target mismatch", "bootstrap artifact target mismatch",
        "enrollment identity target mismatch", "enrollment vault target mismatch", "exact enrollment secret version required",
        "smoke backend account contract mismatch", "invalid execution target")),
    "identity-token": ("An OIDC or Entra identity check failed.", (
        "identity not configured", "invalid OIDC endpoint", "Azure OIDC token request rejected", "real enrollment identity required",
        "azure-token-failure", "remote request rejected", "redirects are forbidden")),
    "github-oidc-token": ("GitHub did not issue an OIDC token.", ("github-oidc-token",)),
    "oidc-claims": ("The GitHub OIDC token claims do not match this repository and environment.", ("oidc-claims",)),
    "entra-token-exchange": ("Entra refused the OIDC token exchange.", ("entra-token-exchange",)),
    "remote-failure": ("A GitHub or Azure API request was refused.", ("remote HTTP request rejected",)),
    "cli-init-failure": ("Module checkout, terraform init or validate failed.", (
        "module checkout failed", "terraform init failed", "terraform validate failed")),
    "cli-plan-failure": ("Terraform plan failed.", ("terraform plan failed", "terraform show failed")),
    "terraform-apply-failed": ("Terraform apply failed. Resources may be partly changed; run a new plan.", ("terraform apply failed",)),
    "review-encryption-failed": ("The plan review could not be encrypted.", ("plan review encryption failed",)),
    "invalid-manifest": ("The saved plan manifest is malformed.", (
        "invalid manifest schema", "wrong source repository", "invalid digest", "invalid upstream run", "invalid intent digest",
        "invalid timestamp", "unvalidated Terraform version", "plan TTL exceeds policy", "unknown Terraform action")),
    "plan-run-mismatch": ("The saved plan belongs to a different run.", ("plan belongs to a different run",)),
    "stale-commit": ("Source moved: the plan, the checkout, main and the module tags must all match.", (
        "checkout differs from planned source", "source is no longer the trusted main commit", "plan job commit mismatch",
        "module tag commit mismatch")),
    "plan-job-not-successful": ("The plan job of this run did not succeed.", ("plan job not found in current run", "plan job did not succeed")),
    "provenance-mismatch": ("GitHub's record of this run does not match a manual main run of this workflow.", ("upstream provenance mismatch",)),
    "intent-mismatch": ("The saved plan was made for the other operation (apply versus destroy).", ("plan intent mismatch",)),
    "digest-mismatch": ("The saved plan bytes or the toolchain changed since planning.", (
        "saved plan digest mismatch", "toolchain changed since planning")),
    "plan-expired": ("The saved plan expired. Run a new plan.", ("plan expired or clock invalid",)),
    "plan-already-used": ("The saved plan was already claimed. Run a new plan.", ("plan already consumed",)),
    "retention-write": ("The immutable one-time claim container is not locked.", (
        "immutable replay protection not verified", "locked replay protection not deployed")),
    "unknown-error": ("Unexpected failure. See the encrypted transcript.", ()),
}
_CODES = {message: code for code, (_, messages) in REASONS.items() for message in messages}

def rejection_code(error):
    """Fixed public code for an exception; anything unrecognised stays unknown."""
    return _CODES.get(str(error), "unknown-error") if isinstance(error, Rejected) else "unknown-error"

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def timestamp(value):
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError()
        return result.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError) as exc:
        raise Rejected("invalid timestamp") from exc

def run_key(run_id, attempt):
    if not NUMBER.fullmatch(str(run_id)) or not NUMBER.fullmatch(str(attempt)):
        raise Rejected("invalid upstream run")
    return f"foundation/{run_id}/{attempt}"

MANIFEST_FIELDS = {"schema_version", "repository", "source_commit", "target", "executor", "int", "run_id", "run_attempt",
                   "plan_sha256", "created_at", "expires_at", "terraform_version", "toolchain_sha256", "target_sha256"}

def validate_manifest(value):
    if set(value) != MANIFEST_FIELDS or value["schema_version"] != 1:
        raise Rejected("invalid manifest schema")
    if value["repository"] != REPOSITORY:
        raise Rejected("wrong source repository")
    if not SHA.fullmatch(value["source_commit"]) or not all(HEX.fullmatch(value[k]) for k in ("plan_sha256", "toolchain_sha256", "target_sha256")):
        raise Rejected("invalid digest")
    run_key(value["run_id"], value["run_attempt"])
    if (value["target"], value["executor"]) != ("foundation", "foundation-public"):
        raise Rejected("invalid execution target")
    if not HEX.fullmatch(value["int"]):
        raise Rejected("invalid intent digest")
    if value["terraform_version"] != TERRAFORM_VERSION:
        raise Rejected("unvalidated Terraform version")
    if not timedelta(0) < timestamp(value["expires_at"]) - timestamp(value["created_at"]) <= FOUNDATION_TTL:
        raise Rejected("plan TTL exceeds policy")
    return value

def verify_plan(manifest, plan_bytes, *, run_id, attempt, commit, intent, toolchain_sha256, target_sha256, now):
    """Bind the saved plan to this run, source, operation, toolchain and destination."""
    validate_manifest(manifest)
    if (manifest["run_id"], manifest["run_attempt"]) != (run_id, attempt):
        raise Rejected("plan belongs to a different run")
    if manifest["source_commit"] != commit:
        raise Rejected("checkout differs from planned source")
    if manifest["int"] != digest(intent.encode()):
        raise Rejected("plan intent mismatch")
    if manifest["plan_sha256"] != digest(plan_bytes):
        raise Rejected("saved plan digest mismatch")
    if manifest["toolchain_sha256"] != toolchain_sha256:
        raise Rejected("toolchain changed since planning")
    if manifest["target_sha256"] != target_sha256:
        raise Rejected("bootstrap destination changed since planning")
    if not timestamp(manifest["created_at"]) <= now < timestamp(manifest["expires_at"]):
        raise Rejected("plan expired or clock invalid")

def validate_plan_job_output(jobs_list, expected_commit):
    """Validate the sibling plan job succeeded in the current run."""
    plan_job = next((job for job in jobs_list if job.get("name") == "plan"), None)
    if plan_job is None:
        raise Rejected("plan job not found in current run")
    if plan_job.get("conclusion") != "success":
        raise Rejected("plan job did not succeed")
    if plan_job.get("head_sha") not in (None, expected_commit):
        raise Rejected("plan job commit mismatch")

def consume(store, manifest, *, locked_days, now):
    # Store.create MUST be atomic If-None-Match:*, never exists()+write().
    # The independently verified locked retention prevents a writer deleting a claim.
    if locked_days < 1:
        raise Rejected("immutable replay protection not verified")
    if now >= timestamp(manifest["expires_at"]):
        raise Rejected("plan expired or clock invalid")
    store.create(run_key(manifest["run_id"], manifest["run_attempt"]) + "/consumed.json",
                 canonical({"manifest_sha256": digest(canonical(manifest)), "consumed_at": now.isoformat()}))

def plan_counts(plan_json):
    counts = {"create": 0, "update": 0, "delete": 0, "replace": 0, "read": 0, "no-op": 0, "import": 0}
    for item in plan_json.get("resource_changes", []):
        change = item.get("change", {})
        actions = change.get("actions")
        if actions in (["delete", "create"], ["create", "delete"]):
            key = "replace"
        elif isinstance(actions, list) and len(actions) == 1 and actions[0] in counts:
            key = actions[0]
        else:
            raise Rejected("unknown Terraform action")
        counts[key] += 1
        if change.get("importing"):
            counts["import"] += 1
    return counts
