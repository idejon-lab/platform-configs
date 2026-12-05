#!/usr/bin/env python3
# BLAST RADIUS: resource
# TICKET: idejon-lab-development-bootstrap
"""Trusted manual workflow entry points. Detailed process output is Azure-only."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import uuid
from enrollment_contract import validate_enrollment
from protocol import Rejected, approve, canonical, consume, digest, plan_counts, run_key, validate_manifest, verify, rejection_code, FOUNDATION_TTL
from cloud import Azure, AzureTokenFailure, RemoteHTTPFailure, github, load_config, request, trusted_context, verify_environment

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
TF = "1.17.2"

def output(status, summary=None):
    # Public output is a fixed allowlist; never interpolate an exception or child output.
    print("status=" + status)
    if summary is not None:
        print(json.dumps(summary, sort_keys=True))

def child(args, log, *, cwd=ROOT):
    result = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    with log.open("ab") as f:
        f.write(result.stdout)
    if result.returncode:
        raise Rejected("child command failed")
    return result.stdout

def setup():
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    os.chmod(RUNTIME, 0o700)
    os.umask(0o077)

def provenance(run_id, attempt):
    key = run_key(run_id, attempt)
    prefix = "/repos/idejon-lab/platform-configs"
    run = github(prefix + f"/actions/runs/{run_id}/attempts/{attempt}")
    head = github(prefix + "/git/ref/heads/main")["object"]["sha"]
    return key, run, head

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

def plan(config):
    log = RUNTIME / "terraform.log"
    azure = Azure(config, "foundation_plan")
    store = azure.store(config["artifact_storage"]["plans_container"])
    key = run_key(os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"])
    try:
        configure(config, "foundation_plan")
        terraform_init(log)
        planfile = RUNTIME / "plan.tfplan"
        child(["terraform", "-chdir=roots/foundation", "plan", "-input=false", "-no-color", "-lock-timeout=60s", "-var-file=" + str(RUNTIME / "foundation.tfvars.json"), "-out=" + str(planfile)], log)
        raw_json = child(["terraform", "-chdir=roots/foundation", "show", "-json", str(planfile)], RUNTIME / "show.log")
        parsed = json.loads(raw_json)
        counts = plan_counts(parsed)
        now = datetime.now(timezone.utc)
        manifest = {"schema_version": 1, "repository": "idejon-lab/platform-configs", "source_commit": os.environ["GITHUB_SHA"], "target": "foundation", "executor": "foundation-public", "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"], "plan_sha256": digest(planfile.read_bytes()), "created_at": now.isoformat(), "expires_at": (now + FOUNDATION_TTL).isoformat(), "terraform_version": TF, "toolchain_sha256": toolchain(), "target_sha256": target_digest(config)}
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
        recipient = os.environ["PLAN_AGE_RECIPIENT"]
        if not re.fullmatch(r"age1[a-z0-9]{58}", recipient):
            raise Rejected("invalid plan review recipient")
        child(["age", "-r", recipient, "-o", str(ROOT / "plan-review.tar.gz.age"), str(archive)], RUNTIME / "age.log")
        output("planned", counts)
        for item in parsed.get("resource_changes", []):
            # type and name are static Terraform source labels. Addresses can include private instance keys.
            print(json.dumps({"type": item["type"], "label": item["name"], "actions": item["change"]["actions"]}))
    finally:
        if log.exists():
            store.create(key + "/terraform.log", log.read_bytes())

def approval(config, run_id, attempt, expected_digest):
    key, run, head = provenance(run_id, attempt)
    azure = Azure(config, "approval_writer")
    plans_store = azure.store(config["artifact_storage"]["plans_container"])
    try:
        manifest = json.loads(plans_store.read(key + "/manifest.json"))
    except json.JSONDecodeError as exc:
        raise Rejected("invalid receipt schema") from exc
    if manifest["target_sha256"] != target_digest(config):
        raise Rejected("bootstrap destination changed since planning")
    receipt = approve(manifest, expected_digest, run, head, datetime.now(timezone.utc), os.environ["GITHUB_RUN_ID"])
    azure.locked_days(config["artifact_storage"]["consumption_container"])
    azure.store(config["artifact_storage"]["approvals_container"]).create(key + "/approval.json", canonical(receipt))
    output("approved")

def apply(config, run_id, attempt):
    key, run, head = provenance(run_id, attempt)
    azure = Azure(config, "foundation_apply")
    a = config["artifact_storage"]
    approvals_store = azure.store(a["approvals_container"])
    plans_store = azure.store(a["plans_container"])
    try:
        receipt = json.loads(approvals_store.read(key + "/approval.json"))
    except json.JSONDecodeError as exc:
        raise Rejected("invalid receipt schema") from exc
    try:
        data = plans_store.read(key + "/plan.tfplan")
    except Exception:
        raise Rejected("backend readback mismatch") from None
    manifest = verify(receipt, data, "foundation-public", run, head, datetime.now(timezone.utc), run_id, attempt, toolchain(), target_digest(config))
    if receipt["approval_run_id"] != os.environ["GITHUB_RUN_ID"]:
        raise Rejected("approval and apply run mismatch")
    if manifest["source_commit"] != os.environ["GITHUB_SHA"]:
        raise Rejected("checkout differs from approved source")
    log = RUNTIME / "apply.log"
    try:
        configure(config, "foundation_apply", inputs=False)
        terraform_init(log)
        planfile = RUNTIME / "plan.tfplan"
        planfile.write_bytes(data)
        # Claim LAST, immediately before applying. Failed applies require fresh plan/approval.
        consume(azure.store(a["consumption_container"]), receipt, locked_retention_days=azure.locked_days(a["consumption_container"]), now=datetime.now(timezone.utc))
        child(["terraform", "-chdir=roots/foundation", "apply", "-input=false", "-no-color", str(planfile)], log)
        output("applied")
    finally:
        if log.exists():
            azure.store(a["plans_container"]).create(key + "/apply-" + os.environ["GITHUB_RUN_ID"] + ".log", log.read_bytes())

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=["verify-plan", "verify-approve", "verify-apply", "smoke", "plan", "approve", "apply"])
    parser.add_argument("--run-id")
    parser.add_argument("--attempt")
    parser.add_argument("--plan-sha256")
    args = parser.parse_args()
    stage = "workflow-context"
    try:
        trusted_context("idejon-lab/platform-configs")
        setup()
        name = "foundation-plan" if args.operation in {"verify-plan", "smoke", "plan"} else "foundation-approve" if args.operation in {"verify-approve", "approve"} else "foundation-apply"
        stage = "environment-policy"
        verify_environment(name)
        stage = "receipt-validation"
        config = load_config()
        if args.operation.startswith("verify-"):
            output("verified")
        elif args.operation == "smoke":
            smoke(config)
            output("backend-smoke-passed")
        elif args.operation == "plan":
            plan(config)
        elif args.operation == "approve":
            approval(config, args.run_id, args.attempt, args.plan_sha256)
        else:
            apply(config, args.run_id, args.attempt)
    except SmokeFailure as error:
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
        output("rejected", {"code": rejection_code(error)})
        return 1
    except Exception:
        if args.operation == "smoke":
            output("rejected", {"stage": stage})
        else:
            output("rejected")
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
