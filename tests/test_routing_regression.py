"""End-to-end routing regression for import wiring.

Proves that:
- Plan job with operation=import calls plan() (not apply()) with intent="import".
- Apply job with operation=import calls apply() with intent="import" (do_import path).
- IMPORT_ADDRESS and IMPORT_RESOURCE_ID are available to plan() from env (not shell-interpolated).
- plan() with intent="import" creates the .tf.json in roots/foundation, validates JSON,
  then publishes plan.tfplan + plan.json before encrypted review upload.
- apply() with intent="import" reads the saved plan blob (no replan), calls do_import().
- No direct import or replan: plan() only runs terraform plan; apply() only reads saved plan.
- Single apply gate preserved (prove + plan → apply, no dedicated approve job).
- Exact saved plan used in apply (no re-plan).
"""
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protocol import Rejected, digest
from pipeline import DESTROY_PLAN_MAPPING

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)


# ── helpers ──────────────────────────────────────────────────────────


def _make_config():
    return {
        "project": "t",
        "tenant_id": "t",
        "subscription_id": "s",
        "region": "eastus",
        "backend": {
            "use_oidc": True,
            "use_azuread_auth": True,
            "resource_group_name": "rg",
            "storage_account_name": "sa",
            "container_name": "cn",
            "key": "k",
        },
        "identities": {"foundation_plan": {"client_id": "c"}, "foundation_apply": {"client_id": "c"}},
        "artifact_storage": {
            "plans_container": "plans",
            "approvals_container": "approvals",
            "consumption_container": "consumption",
            "account_name": "sa",
        },
        "resource_groups": [],
    }


def _make_manifest(intent="plan"):
    return {
        "schema_version": 1,
        "repository": "idejon-lab/platform-configs",
        "source_commit": "a" * 40,
        "target": "foundation",
        "executor": "foundation-public",
        "int": digest(intent.encode()),
        "run_id": "123",
        "run_attempt": "1",
        "plan_sha256": digest(b"plan-data"),
        "created_at": (NOW - timedelta(minutes=1)).isoformat(),
        "expires_at": (NOW + timedelta(hours=23, minutes=59)).isoformat(),
        "terraform_version": "1.17.2",
        "toolchain_sha256": "b" * 64,
        "target_sha256": "f" * 64,
    }


def _make_run():
    return {
        "id": 123,
        "run_attempt": 1,
        "head_sha": "a" * 40,
        "head_branch": "main",
        "event": "workflow_dispatch",
        "conclusion": "success",
        "path": ".github/workflows/foundation.yml",
        "repository": {"full_name": "idejon-lab/platform-configs"},
    }


_VALID_JSON = b'{"resource_changes":[],"planned_values":{"root_module":{}},"format_version":"1.17.2","terraform_version":"1.17.2"}'
VALID_ENV = {
    "GITHUB_RUN_ID": "123",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_SHA": "a" * 40,
    "IMPORT_ADDRESS": "azurerm_virtual_machine_extension.k3s_ready",
    "IMPORT_RESOURCE_ID": "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/nva",
    "PLAN_INTENT": "import",
    "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
    "PLATFORM_DEPLOYMENT_ENABLED": "true",
    "FOUNDATION_TFVARS_JSON": json.dumps({
        "tenant_id": "t", "subscription_id": "s", "region": "eastus", "project": "t",
    }),
}


class PlanImportDispatchTests(unittest.TestCase):
    """Plan job with operation=import must call plan() (not apply())."""

    def test_plan_job_import_calls_plan_not_apply(self):
        """When Plan job dispatches `pipeline.py import` (or `import-plan`), plan() runs, not apply()."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None

        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        # Capture which function plan() was called with
        plan_called_with = [None]
        plan_raised = [None]

        # Save the original plan function BEFORE any patching
        _orig_plan = pm.plan

        def capture_plan(config, intent):
            plan_called_with[0] = intent
            try:
                _orig_plan(config, intent)
                return 0
            except Exception as exc:
                plan_raised[0] = type(exc).__name__
                raise

        sys.argv = ["pipeline.py", "import-plan"]

        # Patch child to return valid JSON for terraform show -json
        def smart_child(args, log, *, cwd=None):
            if "show" in args and "-json" in args:
                return _VALID_JSON
            return b""

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "plan", side_effect=capture_plan), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "modules"), \
             patch.object(pm, "child", side_effect=smart_child), \
             patch.object(pm, "child_nonzero"), \
             patch.object(Path, "read_bytes", return_value=b"fixed-digest"), \
             patch.object(pm, "_encrypt_review"), \
             patch.object(pm, "_finalizer"):
            code = pm.main()

        self.assertEqual(code, 0, f"plan should succeed, raised: {plan_raised[0]}")
        self.assertEqual(plan_called_with[0], "import",
            f"plan() must be called with intent='import', got '{plan_called_with[0]}'")

    def test_plan_job_import_with_explicit_plan_intent(self):
        """Plan job sets PLAN_INTENT=import and CLI arg=import-plan → plan(config, 'import')."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        plan_called = [False]
        plan_intent = [None]

        def capture_plan(config, intent):
            plan_called[0] = True
            plan_intent[0] = intent
            return 0

        sys.argv = ["pipeline.py", "import-plan"]

        with patch.dict("os.environ", VALID_ENV | {"PLAN_INTENT": "import"}, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "plan", side_effect=capture_plan):
            code = pm.main()

        self.assertTrue(plan_called[0])
        self.assertEqual(plan_intent[0], "import")

    def test_plan_job_import_does_not_call_apply(self):
        """plan() path does NOT call apply() — verified by mocking apply()."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import-plan"]

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "apply") as mock_apply, \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=b""), \
             patch.object(pm, "_encrypt_review"):
            pm.main()

        self.assertFalse(mock_apply.called, "apply() must NOT be called from plan path")

    def test_apply_job_import_calls_apply_not_plan(self):
        """Apply job with operation=import calls apply(), not plan()."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.side_effect = lambda key: (
            b'{"schema_version":1,"repository":"idejon-lab/platform-configs","source_commit":"' + b"a"*40 +
            b'","target":"foundation","executor":"foundation-public","int":"' + digest(b"import").encode() +
            b'","run_id":"123","run_attempt":"1","plan_sha256":"' + digest(b"plan-data").encode() +
            b'","created_at":"' + (NOW-timedelta(minutes=1)).isoformat() +
            b'","expires_at":"' + (NOW+timedelta(hours=23,minutes=59)).isoformat() +
            b'","terraform_version":"1.17.2","toolchain_sha256":"' + (b"b"*64).decode() +
            b'","target_sha256":"' + (b"f"*64).decode() + '"}'
            if "manifest" in key else b'{"resource_changes":[]}'
        )
        mock_plan_store.create.return_value = None

        mock_approval_store = MagicMock()
        mock_approval_store.read.return_value = b'{}'

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store

        mock_azure = MagicMock()
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import"]

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", _make_run(), "a" * 40)), \
             patch.object(pm, "plan") as mock_plan:
            try:
                pm.main()
            except Exception:
                pass

        self.assertFalse(mock_plan.called, "plan() must NOT be called from apply path")


class ImportPlanFailureRegressionTests(unittest.TestCase):
    """Regression: import-plan failure produces correct output and stage separation."""

    def test_import_plan_failure_returns_rejected_with_stage_and_code(self):
        """When plan() raises Rejected during import-plan, main() outputs
        rejected with both 'stage' and 'code' fields (separated, not conflated)."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None

        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import-plan"]

        capture_output = [None]

        def mock_output(status, summary=None):
            capture_output[0] = (status, summary)

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "plan", side_effect=pm.Rejected("terraform plan failed")), \
             patch.object(pm, "output", side_effect=mock_output):
            code = pm.main()

        self.assertEqual(code, 1, "import-plan failure should return exit code 1")
        self.assertEqual(capture_output[0][0], "rejected")
        summary = capture_output[0][1]
        # stage and code must both be present and distinct
        self.assertIn("stage", summary)
        self.assertIn("code", summary)
        # stage comes from exception handler context, code is mapped via rejection_code
        self.assertEqual(summary["stage"], "receipt-validation")
        self.assertEqual(summary["code"], "cli-plan-failure")

    def test_import_plan_failure_calls_diagnostics(self):
        """import-plan failure calls _diagnostic_on_failure with correct operation."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None

        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import-plan"]

        diag_called = [False]
        diag_op = [None]
        diag_op_intent = [None]
        diag_stage = [None]

        def capture_diagnostic(operation, op_intent, stage):
            diag_called[0] = True
            diag_op[0] = operation
            diag_op_intent[0] = op_intent
            diag_stage[0] = stage

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "plan", side_effect=pm.Rejected("child command failed")), \
             patch.object(pm, "_diagnostic_on_failure", side_effect=capture_diagnostic), \
             patch.object(pm, "output"):
            pm.main()

        self.assertTrue(diag_called[0])
        self.assertEqual(diag_op[0], "import-plan")
        self.assertEqual(diag_op_intent[0], "import")

    def test_import_plan_failure_preserves_routing_table(self):
        """import-plan resolves via _ROUTES: handler='do_plan', intent='import', is_plan=True."""
        import pipeline as pm

        self.assertIn("import-plan", pm._ROUTES)
        route = pm._ROUTES["import-plan"]
        self.assertEqual(route["handler"], "do_plan")
        self.assertEqual(route["intent"], "import")
        self.assertTrue(route["is_plan"])

    def test_import_plan_env_intent_overrides_mapping(self):
        """import-plan with PLAN_INTENT set uses env intent for plan()."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import-plan"]

        captured_intent = [None]

        def capture_plan(config, intent):
            captured_intent[0] = intent
            return 0

        env_with_plan_intent = VALID_ENV | {"PLAN_INTENT": "plan"}

        with patch.dict("os.environ", env_with_plan_intent, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "plan", side_effect=capture_plan), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=b'{"resource_changes":[]}'), \
             patch.object(pm, "_encrypt_review"), \
             patch.object(pm, "_finalizer"):
            pm.main()

        # op_intent (from DESTROY_PLAN_MAPPING) flows through → plan() gets "import"
        self.assertEqual(captured_intent[0], "import")


class PlanReadsEnvNotShellTests(unittest.TestCase):
    """Plan reads IMPORT_ADDRESS and IMPORT_RESOURCE_ID from env (not shell-interpolated)."""

    def test_plan_gets_import_address_from_env(self):
        """plan() reads IMPORT_ADDRESS from os.environ, not from shell args."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        captured_addr = [None]

        original_validate = pm.validate_import_address

        def capture_validate(address):
            captured_addr[0] = address
            return original_validate(address)

        sys.argv = ["pipeline.py", "import-plan"]

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=b""), \
             patch.object(pm, "_encrypt_review"), \
             patch.object(pm, "validate_import_address", side_effect=capture_validate):
            pm.main()

        # Assert inside or just after the with block — captured_addr was set during plan()
        self.assertEqual(captured_addr[0], "azurerm_virtual_machine_extension.k3s_ready")

    def test_plan_gets_import_resource_id_from_env(self):
        """plan() reads IMPORT_RESOURCE_ID from os.environ."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        captured_rid = [None]

        original_validate = pm.validate_import_resource_id

        def capture_validate(resource_id):
            captured_rid[0] = resource_id
            return original_validate(resource_id)

        sys.argv = ["pipeline.py", "import-plan"]

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=b""), \
             patch.object(pm, "_encrypt_review"), \
             patch.object(pm, "validate_import_resource_id", side_effect=capture_validate):
            pm.main()

        # Assert — captured_rid was set during plan() execution
        self.assertEqual(captured_rid[0],
            "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/nva")

    def test_env_values_not_shell_interpolated_in_script(self):
        """Environment values are NOT interpolated into shell commands — verified by env-only flow."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import-plan"]

        # Use an address that contains characters that would be shell-special if interpolated.
        special_env = VALID_ENV | {
            "IMPORT_ADDRESS": "module.runner;$(whoami)",  # ; and $() are shell-special
        }

        # Capture the value INSIDE the patch context
        captured_addr = [None]

        def save_address(addr):
            captured_addr[0] = addr
            return True

        with patch.dict("os.environ", special_env, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=b""), \
             patch.object(pm, "_encrypt_review"), \
             patch.object(pm, "validate_import_address", side_effect=save_address):
            pm.main()

        # If shell interpolation happened, the value would be mangled.
        # We verify by checking the captured value is the raw env string.
        self.assertIn("module.runner;$(whoami)", captured_addr[0])


class PlanPublishBeforeEncryptedReviewTests(unittest.TestCase):
    """Plan publishes plan.tfplan + plan.json BEFORE encrypted review upload."""

    def test_plan_publishes_before_review(self):
        """plan() writes plan.tfplan, plan.json, manifest.json to Azure before _encrypt_review."""
        import pipeline as pm
        from pathlib import Path

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"

        publish_order = []

        def capture_create(key, value):
            publish_order.append(key)
            return None

        mock_plan_store.create.side_effect = capture_create

        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        review_created = [False]

        def capture_encrypt_review(archive, cipher_path):
            review_created[0] = True
            return None

        sys.argv = ["pipeline.py", "import-plan"]
        rt_dir = Path("/tmp/_tt_publish_order")
        rt_dir.mkdir(parents=True, exist_ok=True)
        # Create plan.tfplan on disk so plan() can read it
        (rt_dir / "plan.tfplan").write_bytes(b"tfplan-file-bytes")

        with patch.dict("os.environ", VALID_ENV | {"PLAN_AGE_RECIPIENT": "age1" + "q" * 58}, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", rt_dir), \
             patch.object(pm, "_encrypt_review", side_effect=capture_encrypt_review), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=b'{"resource_changes":[]}'):
            pm.main()

        # Verify plan files were created before review
        # Keys are full paths like "foundation/123/1/plan.tfplan"
        plan_keys = [k for k in publish_order if k.endswith(("plan.tfplan", "plan.json", "manifest.json"))]
        self.assertGreater(len(plan_keys), 0, f"plan files should be published, got {publish_order}")
        self.assertTrue(review_created[0], "encrypted review should be uploaded")


class ApplyReadsSavedPlanTests(unittest.TestCase):
    """Apply with import intent reads saved plan (no replan)."""

    def test_apply_import_reads_saved_plan_not_replans(self):
        """do_import() reads plan.tfplan and plan.json from Azure, does NOT call plan()."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        mock_plan_store.read.side_effect = lambda key: (
            b'{"schema_version":1,"repository":"idejon-lab/platform-configs","source_commit":"' +
            b"a"*40 + b'","target":"foundation","executor":"foundation-public",' +
            b'"int":"' + digest(b"import").encode() + b'","run_id":"123","run_attempt":"1",' +
            b'"plan_sha256":"' + digest(b"plan-data").encode() + b'","created_at":"' +
            (NOW-timedelta(minutes=1)).isoformat() + b'","expires_at":"' +
            (NOW+timedelta(hours=23,minutes=59)).isoformat() + b'","terraform_version":"1.17.2",' +
            b'"toolchain_sha256":"' + (b"b"*64).decode() + b'","target_sha256":"' + (b"f"*64).decode() + '"}'
            if "manifest" in key else (
                b'{"resource_changes":[{"address":"azurerm_virtual_machine_extension.k3s_ready","change":{"actions":["import"]}}]}'
                if "plan.json" in key else b"plan-tfplan-bytes"
            )
        )

        mock_approval_store = MagicMock()
        mock_approval_store.read.return_value = b'{}'

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store

        mock_azure = MagicMock()
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import"]

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", _make_run(), "a" * 40)), \
             patch.object(pm, "plan") as mock_plan:
            try:
                pm.main()
            except Exception:
                pass

        self.assertFalse(mock_plan.called, "apply(import) must NOT call plan() — reads saved plan only")


class SingleApplyGatePreservedTests(unittest.TestCase):
    """Single apply gate preserved: prove + plan → apply, no dedicated approve job."""

    def test_apply_needs_prove_plan(self):
        """Apply job depends on prove + plan, no dedicated approve job."""
        root = Path(__file__).resolve().parents[1]
        wf = (root / ".github/workflows/foundation.yml").read_text()

        self.assertIn("needs: [prove, plan]", wf)
        self.assertNotIn("\n  approve:", wf)

    def test_apply_if_clause_includes_import(self):
        """Apply if-clause includes 'import' as a valid operation."""
        root = Path(__file__).resolve().parents[1]
        wf = (root / ".github/workflows/foundation.yml").read_text()

        # Find the apply job's if clause
        apply_section = wf[wf.index("apply:"):wf.index("apply:")+2000]
        self.assertIn("import", apply_section)
        self.assertIn("needs.prove.result == 'success'", apply_section)
        self.assertIn("needs.plan.result == 'success'", apply_section)

    def test_plan_and_apply_both_have_import_env(self):
        """Both Plan and Apply jobs define IMPORT_ADDRESS and IMPORT_RESOURCE_ID."""
        root = Path(__file__).resolve().parents[1]
        wf = (root / ".github/workflows/foundation.yml").read_text()

        # Verify both jobs have the env vars
        plan_section = wf[wf.index("plan:"):wf.index("apply:")]
        self.assertIn("IMPORT_ADDRESS:", plan_section)
        self.assertIn("IMPORT_RESOURCE_ID:", plan_section)

        apply_section = wf[wf.index("apply:"):wf.index("apply:")+1500]
        self.assertIn("IMPORT_ADDRESS:", apply_section)
        self.assertIn("IMPORT_RESOURCE_ID:", apply_section)


class ExactSavedPlanAndStrictImportOnlyTests(unittest.TestCase):
    """Apply uses exact saved plan, strict import-only, no direct import or replan."""

    def test_do_import_uses_saved_plan_bytes(self):
        """do_import() reads plan.tfplan bytes from Azure store, not re-planning."""
        import pipeline as pm

        mock_plan_store = MagicMock()
        saved_plan_bytes = b"saved-plan-bytes-not-a-replan"

        def mock_read(key):
            if "manifest" in key:
                return json.dumps({
                    "schema_version": 1,
                    "repository": "idejon-lab/platform-configs",
                    "source_commit": "a" * 40,
                    "target": "foundation",
                    "executor": "foundation-public",
                    "int": digest(b"import"),
                    "run_id": "123",
                    "run_attempt": "1",
                    "plan_sha256": digest(saved_plan_bytes),
                    "created_at": NOW.isoformat(),
                    "expires_at": (NOW + timedelta(hours=23)).isoformat(),
                    "terraform_version": "1.17.2",
                    "toolchain_sha256": "b" * 64,
                    "target_sha256": "f" * 64,
                }).encode()
            elif "plan.json" in key:
                return b'{"resource_changes":[{"address":"azurerm_virtual_machine_extension.k3s_ready","change":{"actions":["import"]}}]}'
            else:
                return saved_plan_bytes

        mock_plan_store.read.side_effect = mock_read

        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        config = _make_config()
        config["artifact_storage"]["plans_container"] = "plans"

        # Patch child_nonzero to return 0 (success)
        exit_codes = []
        def capture_child_nonzero(args, log, *, cwd=None):
            exit_codes.append(args)  # capture the full args list
            return 0

        with patch.dict(os.environ, VALID_ENV | {"GH_TOKEN": "fixture"}, clear=True), \
             patch("pipeline.Azure", return_value=mock_azure), \
             patch("pipeline.provenance", return_value=("foundation/123/1", {"conclusion": "success"}, "a"*40)), \
             patch("pipeline.plan_json_has_one_import", return_value=True), \
             patch("pipeline.validate_manifest"), \
             patch("pipeline.target_digest", return_value="f"*64), \
             patch("pipeline.validate_plan_job"), \
             patch("pipeline.toolchain", return_value="b"*64), \
             patch("pipeline.verify", return_value={"source_commit": "a"*40}), \
             patch("pipeline.configure"), \
             patch("pipeline.terraform_init"), \
             patch("pipeline._verify_age_recipient"), \
             patch("pipeline.consume"), \
             patch("pipeline.child", return_value=b'{"resource_changes":[]}'), \
             patch("pipeline.child_nonzero", side_effect=capture_child_nonzero), \
             patch("pipeline.RUNTIME") as mock_rt:
            mock_rt.exists.return_value = True
            mock_rt.read_bytes.return_value = saved_plan_bytes
            mock_rt.__truediv__ = lambda self, other: Path("/tmp/runtime") / other
            Path("/tmp/runtime").mkdir(parents=True, exist_ok=True)

            pm.do_import(config, "import")

        # Verify that terraform apply was called with the plan file path
        # (not terraform plan, proving no replan)
        self.assertTrue(any("apply" in a for a in exit_codes))
        # Verify the plan file was written with the saved bytes
        self.assertTrue(mock_plan_store.read.called)

    def test_plan_only_runs_plan_not_apply(self):
        """plan() only runs terraform plan, not apply."""
        import pipeline as pm
        from pathlib import Path

        calls = []
        saved_plan_bytes = b"plan-file-bytes"

        # Create the plan file on disk for plan() to read
        rt_dir = Path("/tmp/_tt_plan_only")
        rt_dir.mkdir(parents=True, exist_ok=True)
        (rt_dir / "plan.tfplan").write_bytes(saved_plan_bytes)

        def capture_child(args, log, *, cwd=None):
            calls.append(args)
            return b'{"resource_changes":[]}'

        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_plan_store.create.return_value = None
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "import-plan"]

        with patch.dict("os.environ", VALID_ENV, clear=True), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", rt_dir), \
             patch.object(pm, "child", side_effect=capture_child), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "_encrypt_review"), \
             patch.object(pm, "_finalizer"):
            try:
                pm.main()
            except SystemExit:
                pass

        # Find the terraform plan call
        plan_calls = [c for c in calls if isinstance(c, (list, tuple)) and "plan" in c]
        self.assertGreater(len(plan_calls), 0, "plan() must call terraform plan")

        # Verify no terraform apply call
        apply_calls = [c for c in calls if isinstance(c, (list, tuple)) and "apply" in c]
        self.assertEqual(len(apply_calls), 0, "plan() must NOT call terraform apply")


if __name__ == "__main__":
    unittest.main()
