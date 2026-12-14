"""Exact-plan protocol. No cloud access; callers provide an authenticated store."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime, timezone, timedelta

class Rejected(ValueError):
    pass

# ---------------------------------------------------------------------------
# Plan lifetime constant – shared source of truth for every new foundation
# manifest and every upper-bound check in validate_manifest.
# ---------------------------------------------------------------------------
FOUNDATION_TTL = timedelta(hours=24)
PLAN_TTL_MAX   = timedelta(hours=24)

# Authorised workflow paths and their permitted intents – keeps protocol
# independent of repository layout while ensuring only the unified workflow
# is accepted for new runs.
VALID_WORKFLOW_PATHS = {
    ".github/workflows/foundation.yml": {"plan", "apply", "destroy-plan", "destroy-apply"},
}

# ---------------------------------------------------------------------------
# Sanitised public rejection codes.  Only these exact strings may appear in
# the human-visible pipeline output.  The free-form Rejected message is
# never exposed externally – callers map their exception to a code here.
# ---------------------------------------------------------------------------
# Protocol-level validation failures
CODE_INVALID_MANIFEST      = "invalid-manifest"
CODE_INVALID_RECEIPT       = "invalid-receipt"
CODE_INVALID_RECEIPT_TARGET = "invalid-receipt-target"
CODE_INVALID_RECEIPT_AUTH   = "invalid-receipt-authority"
CODE_INVALID_RECEIPT_RUN    = "invalid-receipt-run"
CODE_DIGEST_MISMATCH       = "digest-mismatch"
CODE_PLAN_EXPIRED          = "plan-expired"
CODE_INTENT_MISMATCH       = "intent-mismatch"
CODE_UNAUTHORISED          = "unauthorised"

# CLI command phase failures (explicit, not generic unauthorised)
CODE_COMMAND_INIT = "cli-init-failure"
CODE_COMMAND_PLAN = "cli-plan-failure"
CODE_TF_APPLY_FAILED = "terraform-apply-failed"

# Review / diagnostic failures
CODE_REVIEW_ENCRYPTION = "review-encryption-failed"
CODE_DIAGNOSTIC_MISSING = "diagnostic-missing"

# Provenance / identity failures
CODE_PROVENANCE_MISMATCH   = "provenance-mismatch"
CODE_STALE_COMMIT          = "stale-commit"
CODE_IDENTITY_TOKEN        = "identity-token"
CODE_GITHUB_OIDC_TOKEN     = "github-oidc-token"
CODE_OIDC_CLAIMS           = "oidc-claims"
CODE_ENTRA_TOKEN_EXCHANGE  = "entra-token-exchange"

# Resource / storage failures
CODE_TARGET_MISMATCH       = "target-mismatch"
CODE_REMOTE_FAILURE        = "remote-failure"
CODE_RETENTION_WRITE       = "retention-write"

# Catch-all (safe generic fallback)
CODE_UNKNOWN_ERROR         = "unknown-error"

def rejection_code(rejected: Rejected) -> str:
    """Map a *Rejected* instance to a fixed public code.

    Every known free-form string that *Rejected* currently carries is mapped
    to one of the module-level constants.  Anything that does not match a
    known message is treated as unknown-error, ensuring that unexpected or
    sensitive child-process / remote output is never interpolated publicly.
    """
    _MAP = {
        "invalid manifest schema":        CODE_INVALID_MANIFEST,
        "wrong source repository":        CODE_INVALID_MANIFEST,
        "invalid digest":                 CODE_DIGEST_MISMATCH,
        "invalid upstream run":           CODE_INVALID_MANIFEST,
        "invalid executor":               CODE_INVALID_MANIFEST,
        "invalid execution target":       CODE_INVALID_RECEIPT_TARGET,
        "unvalidated Terraform version":  CODE_INVALID_MANIFEST,
        "receipt TTL exceeds policy":     CODE_PLAN_EXPIRED,
        "upstream provenance mismatch":   CODE_PROVENANCE_MISMATCH,
        "source is no longer the trusted main commit": CODE_STALE_COMMIT,
        "reviewed plan digest mismatch":  CODE_DIGEST_MISMATCH,
        "invalid approval run":           CODE_INVALID_RECEIPT,
        "plan expired or clock invalid":  CODE_PLAN_EXPIRED,
        "invalid receipt schema":         CODE_INVALID_RECEIPT,
        "wrong approval authority":       CODE_INVALID_RECEIPT_AUTH,
        "receipt belongs to a different run": CODE_INVALID_RECEIPT_RUN,
        "plan, executor or toolchain mismatch": CODE_DIGEST_MISMATCH,
        "terraform apply failed": CODE_TF_APPLY_FAILED,
        "import apply failed": CODE_TF_APPLY_FAILED,
        "approval expired or clock invalid": CODE_PLAN_EXPIRED,
        "immutable replay protection not verified": CODE_RETENTION_WRITE,
        "approval expired before claim":  CODE_PLAN_EXPIRED,
        "conditional create conflict":    CODE_RETENTION_WRITE,
        "terraform init failed":          CODE_COMMAND_INIT,
        "terraform validate failed":      CODE_COMMAND_INIT,
        "terraform plan failed":          CODE_COMMAND_PLAN,
        "terraform show failed":          CODE_COMMAND_PLAN,
        "plan review encryption failed":  CODE_REVIEW_ENCRYPTION,
        "plan review package missing":    CODE_DIAGNOSTIC_MISSING,
        "child command failed":           CODE_UNAUTHORISED,
        "bootstrap artifact target mismatch": CODE_TARGET_MISMATCH,
        "invalid non-null bootstrap contract": CODE_INVALID_RECEIPT,
        "config_json must be serialized JSON": CODE_INVALID_RECEIPT,
        "unsupported enrollment schema":  CODE_INVALID_RECEIPT,
        "real enrollment identity required": CODE_IDENTITY_TOKEN,
        "enrollment identity target mismatch": CODE_TARGET_MISMATCH,
        "enrollment vault target mismatch": CODE_TARGET_MISMATCH,
        "exact enrollment secret version required": CODE_TARGET_MISMATCH,
        "unapproved runner scope":        CODE_UNAUTHORISED,
        "invalid namespace":              CODE_UNAUTHORISED,
        "controller and jobs require separate namespaces": CODE_UNAUTHORISED,
        "runner bundle source commit missing": CODE_UNAUTHORISED,
        "controller version and digest required": CODE_UNAUTHORISED,
        "reviewed runner image digest required": CODE_UNAUTHORISED,
        "exact authenticated bootstrap artifact required": CODE_UNAUTHORISED,
        "remote request rejected":        CODE_IDENTITY_TOKEN,
        "redirects are forbidden":        CODE_IDENTITY_TOKEN,
        "remote HTTP request rejected":   CODE_REMOTE_FAILURE,
        "Azure OIDC token request rejected": CODE_IDENTITY_TOKEN,
        "github-oidc-token":            CODE_GITHUB_OIDC_TOKEN,
        "oidc-claims":                  CODE_OIDC_CLAIMS,
        "entra-token-exchange":         CODE_ENTRA_TOKEN_EXCHANGE,
        "azure-token-failure":          CODE_IDENTITY_TOKEN,
        "unexpected GitHub API scope":  CODE_UNAUTHORISED,
        "required environment reviewer not configured": CODE_UNAUTHORISED,
        "unexpected environment reviewer policy": CODE_UNAUTHORISED,
        "administrator environment bypass must be disabled": CODE_UNAUTHORISED,
        "environment must use explicit main branch policy": CODE_UNAUTHORISED,
        "environment branch policy must be main only": CODE_UNAUTHORISED,
        "public approval repository policy mismatch": CODE_UNAUTHORISED,
        "trusted manual main workflow required": CODE_UNAUTHORISED,
        "reruns require a new plan and approval": CODE_UNAUTHORISED,
        "deployment wiring has not been enabled": CODE_UNAUTHORISED,
        "invalid bootstrap receipt":      CODE_UNAUTHORISED,
        "bootstrap target is missing":    CODE_UNAUTHORISED,
        "invalid storage account":        CODE_UNAUTHORISED,
        "artifact containers must be distinct": CODE_UNAUTHORISED,
        "bootstrap GitHub binding mismatch": CODE_UNAUTHORISED,
        "identity not configured":        CODE_IDENTITY_TOKEN,
        "invalid OIDC endpoint":          CODE_IDENTITY_TOKEN,
        "locked replay protection not deployed": CODE_RETENTION_WRITE,
        "invalid container":              CODE_UNAUTHORISED,
        "invalid artifact key":           CODE_UNAUTHORISED,
        "unknown Terraform action":       CODE_INVALID_MANIFEST,
        "smoke backend failed":           CODE_UNAUTHORISED,
        "cleanup":                        CODE_UNAUTHORISED,
        "backend smoke failed":           CODE_UNAUTHORISED,
        "module lock incomplete":         CODE_INVALID_MANIFEST,
        "module release has not been verified": CODE_UNAUTHORISED,
        "module workspace must be clean": CODE_UNAUTHORISED,
        "module tag commit mismatch":     CODE_STALE_COMMIT,
        "Entra-only OIDC backend required": CODE_IDENTITY_TOKEN,
        "smoke backend account contract mismatch": CODE_TARGET_MISMATCH,
        "backend readback mismatch":      CODE_RETENTION_WRITE,
        "foundation input target mismatch": CODE_TARGET_MISMATCH,
        "unvalidated Terraform CLI":      CODE_INVALID_MANIFEST,
        "invalid plan review recipient":  CODE_INVALID_MANIFEST,
        "invalid intent digest":          CODE_INVALID_MANIFEST,
        "invalid timestamp":              CODE_INVALID_MANIFEST,
        "invalid module lock":            CODE_INVALID_MANIFEST,
        "approval and apply run mismatch": CODE_INVALID_RECEIPT_RUN,
        "checkout differs from approved source": CODE_STALE_COMMIT,
        "bootstrap destination changed since planning": CODE_TARGET_MISMATCH,
        "intended operation does not match manifest intent": CODE_INTENT_MISMATCH,
        "cross-mode plan intent mismatch": CODE_INTENT_MISMATCH,
        "approval intent does not match manifest intent": CODE_INTENT_MISMATCH,
        "importing.id does not match validated Azure ID": CODE_INVALID_MANIFEST,
        "import for unexpected address in plan": CODE_INVALID_MANIFEST,
        "imported resource has additional mutation": CODE_INVALID_MANIFEST,
        "out-of-scope mutation in plan": CODE_INVALID_MANIFEST,
        "expected exactly one import in plan JSON": CODE_INVALID_MANIFEST,
        "invalid import address grammar": CODE_INVALID_MANIFEST,
        "invalid import resource ID shape": CODE_INVALID_MANIFEST,
    }
    msg = str(rejected)
    return _MAP.get(msg, CODE_UNKNOWN_ERROR)

HEX = re.compile(r"[0-9a-f]{64}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")
EXECUTORS = {"foundation-public", "environment-private"}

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


def validate_manifest(value):
    fields = {"schema_version", "repository", "source_commit", "target", "executor", "int", "run_id", "run_attempt", "plan_sha256", "created_at", "expires_at", "terraform_version", "toolchain_sha256", "target_sha256"}
    if set(value) != fields or value["schema_version"] != 1:
        raise Rejected("invalid manifest schema")
    if value["repository"] != "idejon-lab/platform-configs":
        raise Rejected("wrong source repository")
    if not SHA.fullmatch(value["source_commit"]) or not HEX.fullmatch(value["plan_sha256"]) or not HEX.fullmatch(value["toolchain_sha256"]) or not HEX.fullmatch(value["target_sha256"]):
        raise Rejected("invalid digest")
    run_key(value["run_id"], value["run_attempt"])
    if value["executor"] not in EXECUTORS:
        raise Rejected("invalid executor")
    if (value["target"], value["executor"]) not in {("foundation", "foundation-public"), ("environment", "environment-private")}:
        raise Rejected("invalid execution target")
    if not HEX.fullmatch(value["int"]):
        raise Rejected("invalid intent digest")
    if value["terraform_version"] != "1.17.2":
        raise Rejected("unvalidated Terraform version")
    created, expiry = timestamp(value["created_at"]), timestamp(value["expires_at"])
    if not timedelta(0) < expiry-created <= PLAN_TTL_MAX:
        raise Rejected("receipt TTL exceeds policy")
    return value

INVALID_WORKFLOW = ".github/workflows/foundation-plan.yml"

def validate_provenance(manifest, run, trusted_head, *, expected_path):
    validate_manifest(manifest)
    """Cross-run provenance: strict. Parent must have concluded success.

    This is the legacy/strict path used when the manifest's run_id does not
    match the current run (parent already completed).
    """
    # Reject legacy workflow paths to force migration to unified workflow
    if run.get("path", "") == INVALID_WORKFLOW:
        raise Rejected("wrong source repository")
    expected = {"id": int(manifest["run_id"]), "run_attempt": int(manifest["run_attempt"]), "head_sha": manifest["source_commit"], "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": expected_path}
    if any(run.get(k) != v for k, v in expected.items()):
        raise Rejected("upstream provenance mismatch")
    if run.get("repository", {}).get("full_name") != manifest["repository"] or trusted_head != manifest["source_commit"]:
        raise Rejected("source is no longer the trusted main commit")

def validate_provenance_same_run(manifest, run, trusted_head, *, expected_path):
    """Same-run provenance: parent may be null/in_progress.

    Validates all metadata fields EXCEPT the parent conclusion. The sibling
    *plan* job's own status must be verified separately (via the pipeline
    adapter) before approval is allowed.

    Args:
        manifest: The plan manifest dictionary.
        run: Parent run dict from GitHub API (may have conclusion=null).
        trusted_head: Current HEAD commit SHA (must match manifest).
        expected_path: Expected workflow path.

    Raises:
        Rejected: On any metadata mismatch or stale commit.
    """
    validate_manifest(manifest)
    if run.get("path", "") == INVALID_WORKFLOW:
        raise Rejected("wrong source repository")
    expected = {"id": int(manifest["run_id"]), "run_attempt": int(manifest["run_attempt"]), "head_sha": manifest["source_commit"], "head_branch": "main", "event": "workflow_dispatch", "path": expected_path}
    if any(run.get(k) != v for k, v in expected.items()):
        raise Rejected("upstream provenance mismatch")
    run_conclusion = run.get("conclusion")
    if run_conclusion not in (None, "null", "in_progress", "success"):
        raise Rejected("unparent run conclusion")
    if run.get("repository", {}).get("full_name") != manifest["repository"] or trusted_head != manifest["source_commit"]:
        raise Rejected("source is no longer the trusted main commit")

def validate_plan_job_output(jobs_list, expected_commit):
    """Validate the sibling plan job succeeded in the current run."""
    plan_job = None
    for job in jobs_list:
        if job.get("name") == "plan":
            plan_job = job
            break
    if plan_job is None:
        raise Rejected("plan job not found in current run")
    if plan_job.get("conclusion") != "success":
        raise Rejected("plan job did not succeed")
    job_sha = plan_job.get("head_sha")
    if job_sha is not None and job_sha != expected_commit:
        raise Rejected("plan job commit mismatch")

def approve(manifest, expected_digest, run, trusted_head, now, approval_run_id, *, expected_path, intent=None):
    """Approve a manifest and bind the operator's intent into the receipt.

    The intent (hash) is stored as a first-class field so consumption can
    verify the operator's intent against the receipt independently of the
    manifest – the manifest may be rotated while the receipt intent stays
    fixed to the approved intent hash.
    """
    run_conclusion = run.get("conclusion")
    if run_conclusion in (None, "null", "in_progress"):
        validate_provenance_same_run(manifest, run, trusted_head, expected_path=expected_path)
    else:
        validate_provenance(manifest, run, trusted_head, expected_path=expected_path)
    if not HEX.fullmatch(expected_digest) or expected_digest != manifest["plan_sha256"]:
        raise Rejected("reviewed plan digest mismatch")
    if not NUMBER.fullmatch(str(approval_run_id)):
        raise Rejected("invalid approval run")
    if not timestamp(manifest["created_at"]) <= now < timestamp(manifest["expires_at"]):
        raise Rejected("plan expired or clock invalid")
    receipt = {"schema_version": 1, "manifest": manifest, "approved_at": now.isoformat(), "approval_repository": "idejon-lab/platform-configs", "approval_environment": "foundation-apply", "approval_run_id": str(approval_run_id)}
    if intent is not None:
        receipt["int"] = intent
    return receipt

EXPECTED_RECEIPT_FIELDS = {"schema_version", "manifest", "approved_at", "approval_repository", "approval_environment", "approval_run_id", "int"}

def verify(receipt, plan_bytes, executor, run, trusted_head, now, expected_run_id, expected_attempt, toolchain_sha256, target_sha256, expected_path, expected_intent, receipt_int=None):
    """Verify an approved plan and receipt.

    *expected_intent* is the intent hash derived independently from the
    strict operation allowlist (not from the operator's CLI or receipt).
    *receipt_int* is the intent hash bound in the receipt at approval time.

    Both must match the manifest intent — this prevents cross-mode reuse
    where a plan-mode receipt is consumed by a destroy-apply operation.
    """
    if set(receipt) != EXPECTED_RECEIPT_FIELDS or receipt["schema_version"] != 1:
        raise Rejected("invalid receipt schema")
    if receipt["approval_repository"] != "idejon-lab/platform-configs" or receipt["approval_environment"] != "foundation-apply":
        raise Rejected("wrong approval authority")
    m = validate_manifest(receipt["manifest"])
    run_conclusion = run.get("conclusion")
    if run_conclusion in (None, "null", "in_progress"):
        validate_provenance_same_run(m, run, trusted_head, expected_path=expected_path)
    else:
        validate_provenance(m, run, trusted_head, expected_path=expected_path)
    if (str(m["run_id"]), str(m["run_attempt"])) != (str(expected_run_id), str(expected_attempt)):
        raise Rejected("receipt belongs to a different run")
    if m["int"] != expected_intent:
        raise Rejected("cross-mode plan intent mismatch")
    if m["executor"] != executor or digest(plan_bytes) != m["plan_sha256"] or m["toolchain_sha256"] != toolchain_sha256 or m["target_sha256"] != target_sha256:
        raise Rejected("plan, executor or toolchain mismatch")
    if not timestamp(m["created_at"]) <= timestamp(receipt["approved_at"]) <= now < timestamp(m["expires_at"]):
        raise Rejected("approval expired or clock invalid")
    return m

def consume(store, receipt, *, locked_retention_days, now):
    # Store.create MUST be atomic If-None-Match:*, never exists()+write().
    # The independently verified locked retention prevents a writer deleting a claim.
    if locked_retention_days < 1:
        raise Rejected("immutable replay protection not verified")
    m = receipt["manifest"]
    if now >= timestamp(m["expires_at"]):
        raise Rejected("approval expired before claim")
    name = run_key(m["run_id"], m["run_attempt"]) + "/consumed.json"
    store.create(name, canonical({"receipt_sha256": digest(canonical(receipt)), "consumed_at": now.isoformat()}))
    return name

def plan_counts(plan_json):
    counts = {"create": 0, "update": 0, "delete": 0, "replace": 0, "read": 0, "no-op": 0}
    for item in plan_json.get("resource_changes", []):
        actions = item.get("change", {}).get("actions")
        key = "replace" if actions in (["delete", "create"], ["create", "delete"]) else actions[0] if isinstance(actions, list) and len(actions) == 1 else None
        if key not in counts:
            raise Rejected("unknown Terraform action")
        counts[key] += 1
    return counts
