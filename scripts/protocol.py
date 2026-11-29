"""Exact-plan protocol. No cloud access; callers provide an authenticated store."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime, timezone, timedelta

class Rejected(ValueError):
    pass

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
    fields = {"schema_version", "repository", "source_commit", "target", "executor", "run_id", "run_attempt", "plan_sha256", "created_at", "expires_at", "terraform_version", "toolchain_sha256", "target_sha256"}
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
    if value["terraform_version"] != "1.17.2":
        raise Rejected("unvalidated Terraform version")
    created, expiry = timestamp(value["created_at"]), timestamp(value["expires_at"])
    if not timedelta(0) < expiry-created <= timedelta(hours=1):
        raise Rejected("receipt TTL exceeds policy")
    return value

def validate_provenance(manifest, run, trusted_head):
    validate_manifest(manifest)
    expected = {"id": int(manifest["run_id"]), "run_attempt": int(manifest["run_attempt"]), "head_sha": manifest["source_commit"], "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": ".github/workflows/foundation-plan.yml"}
    if any(run.get(k) != v for k, v in expected.items()):
        raise Rejected("upstream provenance mismatch")
    if run.get("repository", {}).get("full_name") != manifest["repository"] or trusted_head != manifest["source_commit"]:
        raise Rejected("source is no longer the trusted main commit")

def approve(manifest, expected_digest, run, trusted_head, now, approval_run_id):
    validate_provenance(manifest, run, trusted_head)
    if not HEX.fullmatch(expected_digest) or expected_digest != manifest["plan_sha256"]:
        raise Rejected("reviewed plan digest mismatch")
    if not NUMBER.fullmatch(str(approval_run_id)):
        raise Rejected("invalid approval run")
    if not timestamp(manifest["created_at"]) <= now < timestamp(manifest["expires_at"]):
        raise Rejected("plan expired or clock invalid")
    return {"schema_version": 1, "manifest": manifest, "approved_at": now.isoformat(), "approval_repository": "idejon-lab/platform-configs", "approval_environment": "foundation-approve", "approval_run_id": str(approval_run_id)}

def verify(receipt, plan_bytes, executor, run, trusted_head, now, expected_run_id, expected_attempt, toolchain_sha256, target_sha256):
    if set(receipt) != {"schema_version", "manifest", "approved_at", "approval_repository", "approval_environment", "approval_run_id"} or receipt["schema_version"] != 1:
        raise Rejected("invalid receipt schema")
    if receipt["approval_repository"] != "idejon-lab/platform-configs" or receipt["approval_environment"] != "foundation-approve":
        raise Rejected("wrong approval authority")
    m = validate_manifest(receipt["manifest"])
    validate_provenance(m, run, trusted_head)
    if (str(m["run_id"]), str(m["run_attempt"])) != (str(expected_run_id), str(expected_attempt)):
        raise Rejected("receipt belongs to a different run")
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
