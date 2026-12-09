"""Debug test for apply() with absent approval.json."""
import io, contextlib, json, sys, os, traceback
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, "scripts")
import pipeline as pm
from protocol import Rejected


def test():
    pm.RUNTIME.mkdir(parents=True, exist_ok=True)

    mock_plan_store = MagicMock()
    mock_manifest = {
        "schema_version": 1,
        "repository": "idejon-lab/platform-configs",
        "source_commit": "a" * 40,
        "target": "foundation",
        "executor": "foundation-public",
        "int": pm.digest(b"plan"),
        "run_id": "789",
        "run_attempt": "1",
        "plan_sha256": pm.digest(b"plan-bytes"),
        "created_at": "2026-01-01T00:00:00+00:00",
        "expires_at": "2026-01-02T00:00:00+00:00",
        "terraform_version": "1.17.2",
        "toolchain_sha256": "b" * 64,
        "target_sha256": "f" * 64,
    }
    mock_plan_store.read.side_effect = lambda key: (
        json.dumps(mock_manifest).encode() if "manifest" in key else b"plan-bytes"
    )

    # Mock approval store: raises FileNotFoundError on read()
    mock_approval_store = MagicMock()
    mock_approval_store.read.side_effect = FileNotFoundError("approval.json missing")

    def mock_store_fn(container):
        if "approval" in container:
            return mock_approval_store
        return mock_plan_store

    class FakeAzure:
        def __init__(self):
            self.identity = "foundation_apply"

        def store(self, container):
            return mock_store_fn(container)

        def locked_days(self, container):
            return 7

    mock_azure = FakeAzure()

    consumed_key = [None]
    def mock_consume(store, receipt, *, locked_retention_days, now):
        consumed_key[0] = "foundation/789/1/consumed.json"
        return consumed_key[0]

    _child_stdout = b'{"terraform_version":"1.17.2"}'
    def mock_child_ok(args, log, *, cwd=pm.ROOT):
        if hasattr(log, "open"):
            with log.open("ab") as f:
                f.write(b"mock\n")
        return _child_stdout

    def _mock_modules(log):
        for i in range(5):
            pm.child(["git", "init", f"/tmp/mock_mod_i_{i}"], log)

    verify_called = [False]
    def mock_verify(receipt, plan_bytes, executor, run, trusted_head, now,
                    expected_run_id, expected_attempt, toolchain_sha256,
                    target_sha256, expected_path, expected_intent, receipt_int):
        verify_called[0] = True
        return mock_manifest

    runtime_mock = Path("/tmp/test_runtime_inline")
    runtime_mock.mkdir(parents=True, exist_ok=True)

    buf = io.StringIO()
    sys.argv = ["pipeline.py", "apply"]

    config = {
        "project": "t", "tenant_id": "t", "subscription_id": "s",
        "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
            "resource_group_name": "rg", "storage_account_name": "sa",
            "container_name": "cn", "key": "k"},
        "identities": {"foundation_apply": {"client_id": "c"}},
        "artifact_storage": {"plans_container": "plans",
                             "approvals_container": "approvals",
                             "consumption_container": "consumption",
                             "account_name": "sa"},
        "resource_groups": [],
    }

    with patch.dict("os.environ", {
        "GITHUB_RUN_ID": "789",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": "a" * 40,
        "PLAN_INTENT": "plan",
        "PLATFORM_DEPLOYMENT_ENABLED": "true",
        "GH_TOKEN": "fake",
    }, clear=True), \
         contextlib.redirect_stdout(buf), \
         patch.object(pm, "trusted_context"), \
         patch.object(pm, "load_config", return_value=config), \
         patch.object(pm, "verify_environment"), \
         patch.object(pm, "Azure", return_value=mock_azure), \
         patch.object(pm, "provenance", return_value=("foundation/789/1", {
             "id": 789, "run_attempt": 1, "head_sha": "a" * 40,
             "head_branch": "main", "event": "workflow_dispatch",
             "conclusion": "success",
             "path": ".github/workflows/foundation.yml",
             "repository": {"full_name": "idejon-lab/platform-configs"},
         }, "a" * 40)), \
         patch.object(pm, "verify", side_effect=mock_verify), \
         patch.object(pm, "consume", side_effect=mock_consume), \
         patch.object(pm, "child", side_effect=mock_child_ok), \
         patch.object(pm, "configure"), \
         patch.object(pm, "modules", side_effect=_mock_modules), \
         patch.object(pm, "validate_plan_job"), \
         patch.object(pm, "terraform_init"), \
         patch.object(pm, "_finalizer"), \
         patch.object(pm, "RUNTIME", runtime_mock):

        try:
            code = pm.main()
            print(f"  [main] code={code}", file=sys.stderr)
        except Rejected as e:
            print(f"  [main] Rejected: {e}", file=sys.stderr)
            code = 1
        except Exception as e:
            print(f"  [main] {type(e).__name__}: {e}", file=sys.stderr)
            traceback.print_exc(file=sys.stderr)
            code = 1

    return code, buf.getvalue(), verify_called[0], consumed_key[0]


if __name__ == "__main__":
    code, output, verify_called, consumed = test()
    print(f"code={code} verify={verify_called} consumed={consumed}")
    print(f"output: {output.strip()}")
    sys.exit(0 if code == 0 else 1)
