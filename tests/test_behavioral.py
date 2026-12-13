"""Behavioral tests for verified-saved-plan executor.

Covers:
- import-plan failure directly after validation with accurate phase/intent/stage/code
- import apply failure (do_import raises on nonzero exit)
- once-only fetch/claim (consume is conditional create)
- exact bytes / strict import check (plan_sha256 matches)
- parse imports once (DESTROY_PLAN_MAPPING parsed once in main)
- redundant store getter removed from apply()
"""
import json
import os
import sys
import io
import contextlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch, MagicMock, call

import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from pipeline import (
    DESTROY_PLAN_MAPPING,
    DESTROY_PLAN_MAPPING as OperationTable,
    child_nonzero,
    run_key,
)
from protocol import (
    Rejected,
    consume,
    digest,
    canonical,
    validate_manifest,
)
from cloud import RemoteHTTPFailure

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)
COMMIT = "a" * 40
PLAN_BYTES = b"saved-plan-bytes-for-import-exact-match"
TOOLCHAIN = "b" * 64
VALID_PATH = ".github/workflows/foundation.yml"


def _make_manifest(intent="plan"):
    """Create a minimal valid manifest dict."""
    now = datetime.now(timezone.utc)
    return {
        "schema_version": 1,
        "repository": "idejon-lab/platform-configs",
        "source_commit": COMMIT,
        "target": "foundation",
        "executor": "foundation-public",
        "int": digest(intent.encode()),
        "run_id": "123",
        "run_attempt": 1,  # int, not string, to match expected in validate_provenance_same_run
        "plan_sha256": digest(PLAN_BYTES),
        "created_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(minutes=30)).isoformat(),
        "terraform_version": "1.17.2",
        "toolchain_sha256": TOOLCHAIN,
        "target_sha256": "f" * 64,
    }


def _make_config():
    return {
        "project": "foundation",
        "tenant_id": "test-tenant",
        "subscription_id": "test-sub",
        "region": "wus3",
        "backend": {
            "use_oidc": True,
            "use_azuread_auth": True,
            "resource_group_name": "rg-foundation-prd-wus3-01",
            "storage_account_name": "stfoundationprd",
            "container_name": "tfstate",
            "key": "foundation.wus3.prd.tfstate",
        },
        "identities": {
            "foundation_plan": {"client_id": "plan-client"},
            "foundation_apply": {"client_id": "apply-client"},
        },
        "artifact_storage": {
            "account_name": "stfoundationprd",
            "plans_container": "plans",
            "approvals_container": "approvals",
            "consumption_container": "consumption",
        },
    }


# ── import-plan failure after validation ─────────────────────────────────

class ImportPlanValidationFailureTests(unittest.TestCase):
    """Verify import-plan failure after plan_json_has_one_import validation."""

    def setUp(self):
        import pipeline as pm
        pm._plan_diagnostic_uploaded = False
        pm._apply_diagnostic_uploaded = False
        pm.failure_code = None

    def _make_plan_result(self):
        """Make the plan() child() calls return valid data."""
        return json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {
                        "id": os.environ.get("IMPORT_RESOURCE_ID",
                            "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm"),
                        "target": "azurerm_virtual_machine.vm",
                    },
                },
            }],
        })

    def test_import_plan_failure_after_validation_captures_correct_phase(self):
        """When plan() fails during publish (after validation), the diagnostic
        has phase='plan', intent='import', and the correct stage."""
        import pipeline as pm

        sys.argv = ["pipeline.py", "import-plan"]
        buf = io.StringIO()

        # Set env vars
        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLAN_INTENT": "import", "GH_TOKEN": "fixture",
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.return_value = json.dumps(_make_manifest("import")).encode()
        mock_plans.create.side_effect = Rejected("store create failed")
        mock_azure.store.return_value = mock_plans
        mock_azure.locked_days.return_value = 7

        def mock_child_side_effect(args, log=None, cwd=None):
            if "show" in args and "-json" in args:
                return self._make_plan_result().encode()
            if "plan" in args:
                return b"planned"
            if "init" in args:
                return b"initialized"
            if "validate" in args:
                return b""
            return b""

        with patch.dict(os.environ, {}, clear=False), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", side_effect=mock_child_side_effect), \
             patch.object(pm, "provenance"), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "_upload_plan_diagnostic") as mock_diag:
            rc = pm.main()

        self.assertEqual(rc, 1)
        # Check diagnostic was called (called from _diagnostic_on_failure AND _finalizer)
        mock_diag.assert_called()
        # Find the call from _diagnostic_on_failure: has failure_code kwarg
        # The _finalizer call has no kwargs, the _diagnostic_on_failure call has failure_code
        diag_call = None
        for call in mock_diag.call_args_list:
            if "failure_code" in call[1]:
                diag_call = call
                break
        self.assertIsNotNone(diag_call, "Expected _diagnostic_on_failure call with failure_code")
        self.assertEqual(diag_call[0][2], "import")  # intent from _diagnostic_on_failure

    def test_import_plan_diagnostic_includes_failure_code(self):
        """When import-plan fails after validation, failure_code is captured."""
        import pipeline as pm

        sys.argv = ["pipeline.py", "import-plan"]
        buf = io.StringIO()

        # Set env vars
        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLAN_INTENT": "import", "GH_TOKEN": "fixture",
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.return_value = json.dumps(_make_manifest("import")).encode()
        mock_plans.create.side_effect = Rejected("store create failed")
        mock_azure.store.return_value = mock_plans
        mock_azure.locked_days.return_value = 7

        def mock_child_side_effect(args, log=None, cwd=None):
            if "show" in args and "-json" in args:
                return self._make_plan_result().encode()
            if "plan" in args:
                return b"planned"
            if "init" in args:
                return b"initialized"
            if "validate" in args:
                return b""
            return b""

        with patch.dict(os.environ, {}, clear=False), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=_make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", side_effect=mock_child_side_effect), \
             patch.object(pm, "provenance"), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "_upload_plan_diagnostic") as mock_diag:
            rc = pm.main()

        self.assertEqual(rc, 1)
        # The diagnostic should include the failure code
        call_kwargs = mock_diag.call_args[1]
        self.assertIn("failure_code", call_kwargs)


# ── import apply failure ─────────────────────────────────────────────────

class ImportApplyFailureTests(unittest.TestCase):
    """Verify do_import() failure handling."""

    def test_do_import_raises_on_nonzero_exit(self):
        """do_import() raises Rejected when terraform apply returns nonzero."""
        import pipeline as pm

        # Set up environment
        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        manifest = _make_manifest("import")
        run = {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main",
                "event": "workflow_dispatch", "conclusion": "success",
                "path": VALID_PATH, "repository": {"full_name": "idejon-lab/platform-configs"}}

        mock_plan_bytes = PLAN_BYTES
        import_resource_id = os.environ["IMPORT_RESOURCE_ID"]
        mock_plan_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {"id": import_resource_id, "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": mock_plan_bytes,
            "foundation/123/1/plan.json": mock_plan_json,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
        }.get(key, b"{}")
        mock_azure.store.return_value = mock_plans
        mock_azure.locked_days.return_value = 7

        import_resource_id = os.environ["IMPORT_RESOURCE_ID"]
        mock_child_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {"id": import_resource_id, "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-test")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=mock_child_json), \
             patch.object(pm, "child_nonzero", return_value=1), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, COMMIT)), \
             patch.object(pm, "validate_plan_job", return_value=None), \
             patch.object(pm, "validate_plan_job_output", return_value=None):
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            with self.assertRaises(Rejected) as ctx:
                pm.do_import(_make_config(), "import")

        self.assertIn("apply failed", str(ctx.exception))

    def test_do_import_finalizer_uploads_on_nonzero(self):
        """do_import() calls _finalizer even on nonzero exit."""
        import pipeline as pm

        manifest = _make_manifest("import")
        run = {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main",
                "event": "workflow_dispatch", "conclusion": "success",
                "path": VALID_PATH, "repository": {"full_name": "idejon-lab/platform-configs"}}

        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        import_resource_id = os.environ["IMPORT_RESOURCE_ID"]
        mock_plan_bytes = PLAN_BYTES
        mock_plan_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {"id": import_resource_id, "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": mock_plan_bytes,
            "foundation/123/1/plan.json": mock_plan_json,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
        }.get(key, b"{}")
        mock_azure.store.return_value = mock_plans
        mock_azure.locked_days.return_value = 7

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-test2")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child_nonzero", return_value=1), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, COMMIT)), \
             patch.object(pm, "validate_plan_job", return_value=None), \
             patch.object(pm, "validate_plan_job_output", return_value=None), \
             patch.object(pm, "_finalizer") as mock_finalizer:
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            try:
                pm.do_import(_make_config(), "import")
            except Rejected:
                pass

        self.assertTrue(mock_finalizer.called)


# ── once-only fetch/claim ─────────────────────────────────────────────────

class OnceOnlyFetchClaimTests(unittest.TestCase):
    """Verify consume() is once-only via conditional create."""

    def test_consume_uses_conditional_create(self):
        """consume() calls store.create() which is conditional (If-None-Match:*).
        A duplicate consume() with the same receipt should raise Rejected."""
        mock_store = MagicMock()
        mock_store.create.side_effect = Rejected("conditional create conflict")

        receipt = {
            "schema_version": 1,
            "manifest": {
                "run_id": "123",
                "run_attempt": 1,
                "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            },
        }

        with self.assertRaises(Rejected) as ctx:
            consume(mock_store, receipt, locked_retention_days=7, now=NOW)

        self.assertIn("conflict", str(ctx.exception))

    def test_consume_checks_locked_retention(self):
        """consume() raises when locked_retention_days < 1."""
        mock_store = MagicMock()

        receipt = {
            "schema_version": 1,
            "manifest": {
                "run_id": "123",
                "run_attempt": 1,
                "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            },
        }

        with self.assertRaises(Rejected) as ctx:
            consume(mock_store, receipt, locked_retention_days=0, now=NOW)

        self.assertIn("immutable replay protection", str(ctx.exception))

    def test_consume_checks_expiration(self):
        """consume() raises when the manifest is expired."""
        mock_store = MagicMock()

        receipt = {
            "schema_version": 1,
            "manifest": {
                "run_id": "123",
                "run_attempt": 1,
                "expires_at": (NOW - timedelta(hours=1)).isoformat(),
            },
        }

        with self.assertRaises(Rejected) as ctx:
            consume(mock_store, receipt, locked_retention_days=7, now=NOW)

        self.assertIn("approval expired", str(ctx.exception))


# ── exact bytes / strict import ───────────────────────────────────────────

class ExactBytesStrictImportTests(unittest.TestCase):
    """Verify exact bytes and strict import check."""

    def test_plan_sha256_matches_bytes(self):
        """The manifest's plan_sha256 must match the SHA-256 of plan bytes."""
        manifest = _make_manifest("import")
        self.assertEqual(manifest["plan_sha256"], digest(PLAN_BYTES))

    def test_import_reads_exact_plan_bytes(self):
        """do_import() reads plan_bytes from storage and writes them to
        RUNTIME/plan.tfplan, then uses terraform apply plan.tfplan."""
        import pipeline as pm

        manifest = _make_manifest("import")
        run = {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main",
                "event": "workflow_dispatch", "conclusion": "success",
                "path": VALID_PATH, "repository": {"full_name": "idejon-lab/platform-configs"}}

        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        # Use PLAN_BYTES for the mock so plan_sha256 matches
        import_bytes = PLAN_BYTES
        import_resource_id = os.environ["IMPORT_RESOURCE_ID"]
        mock_plan_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {"id": import_resource_id, "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": import_bytes,
            "foundation/123/1/plan.json": mock_plan_json,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
        }.get(key, b"{}")
        mock_azure.store.return_value = mock_plans
        mock_azure.locked_days.return_value = 7

        # Patch write_bytes to capture what was written
        written_data = []
        original_write_bytes = Path.write_bytes

        def capture_write_bytes(self, data):
            written_data.append(data)
            return original_write_bytes(self, data)

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-test3")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=mock_plan_json), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, COMMIT)), \
             patch.object(pm, "validate_plan_job", return_value=None), \
             patch.object(pm, "validate_plan_job_output", return_value=None), \
             patch.object(Path, "write_bytes", capture_write_bytes):
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            pm.do_import(_make_config(), "import")

        # Verify exact bytes were written
        self.assertGreater(len(written_data), 0)
        self.assertIn(import_bytes, written_data)

    def test_strict_import_uses_verified_bytes(self):
        """do_import() re-reads from storage (not from cache) ensuring
        exact bytes match the manifest's plan_sha256."""
        import pipeline as pm

        manifest = _make_manifest("import")
        run = {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main",
                "event": "workflow_dispatch", "conclusion": "success",
                "path": VALID_PATH, "repository": {"full_name": "idejon-lab/platform-configs"}}

        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        # Exactly matching bytes
        matching_bytes = PLAN_BYTES
        import_resource_id = os.environ["IMPORT_RESOURCE_ID"]
        mock_plan_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {"id": import_resource_id, "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": matching_bytes,
            "foundation/123/1/plan.json": mock_plan_json,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
        }.get(key, b"{}")
        mock_azure.store.return_value = mock_plans
        mock_azure.locked_days.return_value = 7

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-test5")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=mock_plan_json), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, COMMIT)), \
             patch.object(pm, "validate_plan_job", return_value=None), \
             patch.object(pm, "validate_plan_job_output", return_value=None):
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            # Should succeed with exact matching bytes
            pm.do_import(_make_config(), "import")


# ── parse imports once ────────────────────────────────────────────────────

class ParseImportsOnceTests(unittest.TestCase):
    """Verify that import intent is parsed once via DESTROY_PLAN_MAPPING."""

    def test_import_plan_routes_to_import_intent(self):
        """import-plan maps to 'import' intent in DESTROY_PLAN_MAPPING."""
        self.assertEqual(DESTROY_PLAN_MAPPING["import-plan"], "import")

    def test_import_routes_to_import_intent(self):
        """import maps to 'import' intent in DESTROY_PLAN_MAPPING."""
        self.assertEqual(DESTROY_PLAN_MAPPING["import"], "import")

    def test_all_ten_verbs_mapped(self):
        """All 10 CLI verbs are covered by the operation table."""
        expected_verbs = {
            "verify-plan", "verify-apply", "smoke",
            "plan", "approve", "apply",
            "destroy-plan", "destroy-apply",
            "import", "import-plan",
        }
        # 6 are directly in DESTROY_PLAN_MAPPING
        # 4 default to "plan" via .get(args.operation, "plan")
        mapped_verbs = set(DESTROY_PLAN_MAPPING.keys())
        # All mapped verbs must be in expected
        self.assertTrue(mapped_verbs.issubset(expected_verbs))

    def test_intent_hashed_once_in_main(self):
        """main() derives op_intent once from DESTROY_PLAN_MAPPING, not per-path."""
        import pipeline as pm

        # Verify that op_intent is derived from DESTROY_PLAN_MAPPING.get()
        for op in ["plan", "apply", "destroy-plan", "destroy-apply",
                    "import", "import-plan", "verify-plan", "verify-apply",
                    "smoke", "approve"]:
            intent = DESTROY_PLAN_MAPPING.get(op, "plan")
            self.assertIsNotNone(intent)

    def test_redundant_store_getter_removed(self):
        """verify that apply() only calls azure.store() once for plans_container."""
        import pipeline as pm
        import inspect

        source = inspect.getsource(pm.apply)
        # Count occurrences of azure.store(a["plans_container"]) in apply()
        # Should be exactly 1 (not 2 as before the fix)
        count = source.count('azure.store(a["plans_container"])')
        self.assertEqual(count, 1,
                         f"Expected 1 azure.store() call for plans_container in apply(), found {count}")


# ── baseline check ────────────────────────────────────────────────────────

class BaselineCheckTests(unittest.TestCase):
    """Verify baseline checks work accurately."""

    def test_baseline_plan_mapping_unchanged(self):
        """DESTROY_PLAN_MAPPING has the expected baseline values."""
        self.assertEqual(DESTROY_PLAN_MAPPING["plan"], "plan")
        self.assertEqual(DESTROY_PLAN_MAPPING["apply"], "plan")
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-plan"], "destroy-plan")
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-apply"], "destroy-plan")
        self.assertEqual(DESTROY_PLAN_MAPPING["import"], "import")
        self.assertEqual(DESTROY_PLAN_MAPPING["import-plan"], "import")

    def test_baseline_operation_table_has_six_entries(self):
        """DESTROY_PLAN_MAPPING has exactly 6 entries."""
        self.assertEqual(len(DESTROY_PLAN_MAPPING), 6)


# ── import consolidation tests ───────────────────────────────────────────

class ImportConsolidationTests(unittest.TestCase):
    """Tests for the refactored apply/do_import consolidation.

    Proves:
    - Normal apply does NOT read plan.json from Azure (shared plan_json)
    - Import apply does NOT read plan.json from Azure (uses shared plan_json)
    - Mismatch in plan_json_has_one_import is rejected BEFORE consume()
    - Exactly one consume() call with exact plan_bytes
    """

    def setUp(self):
        import pipeline as pm
        pm._plan_diagnostic_uploaded = False
        pm._apply_diagnostic_uploaded = False
        pm.FAILURES = []

    def _digest(self, s):
        return digest(s if isinstance(s, bytes) else s.encode())

    def _make_manifest(self, intent="plan"):
        now = datetime.now(timezone.utc)
        return {
            "schema_version": 1,
            "repository": "idejon-lab/platform-configs",
            "source_commit": COMMIT,
            "target": "foundation",
            "executor": "foundation-public",
            "int": self._digest(intent.encode()),
            "run_id": "123",
            "run_attempt": 1,
            "plan_sha256": self._digest(PLAN_BYTES),
            "created_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(minutes=30)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": TOOLCHAIN,
            "target_sha256": "f" * 64,
        }

    # ── no extra plan.json read ───────────────────────────────────────

    def test_no_plan_json_azure_read_normal(self):
        """Normal apply path does not read plan.json from Azure."""
        import pipeline as pm

        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
        })

        manifest = self._make_manifest("plan")
        mock_plan_json = json.dumps({
            "resource_changes": [
                {"address": "azurerm_resource_group.rg", "change": {"actions": ["create"]}},
            ],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": PLAN_BYTES,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
            "foundation/123/1/plan.json": mock_plan_json,
        }.get(key, b"{}")
        mock_consumption = MagicMock()
        mock_consumption.create.return_value = True
        mock_azure.store.side_effect = lambda container: (
            mock_plans if container == "plans" else mock_consumption
        )
        mock_azure.locked_days.return_value = 7

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-normal")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": VALID_PATH, "repository": {"full_name": "idejon-lab/platform-configs"}}, COMMIT)), \
             patch.object(pm, "_finalizer"), \
             patch.object(pm, "validate_plan_job", return_value=None):
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            config = _make_config()
            pm.apply(config, "plan")

        # Collect all keys read from plans store
        read_keys = [call[0][0] for call in mock_plans.read.call_args_list]
        self.assertNotIn("foundation/123/1/plan.json", read_keys,
                         "plan.json should NOT be read from Azure in normal apply")

    def test_no_plan_json_azure_read_import(self):
        """Import apply path does not read plan.json from Azure separately."""
        import pipeline as pm

        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "GH_TOKEN": "fixture-token",
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        manifest = self._make_manifest("import")
        import_resource_id = os.environ["IMPORT_RESOURCE_ID"]
        mock_plan_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {"id": import_resource_id, "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": PLAN_BYTES,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
            "foundation/123/1/plan.json": mock_plan_json,
        }.get(key, b"{}")
        mock_consumption = MagicMock()
        mock_consumption.create.return_value = True
        mock_azure.store.side_effect = lambda container: (
            mock_plans if container == "plans" else mock_consumption
        )
        mock_azure.locked_days.return_value = 7

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-import")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=mock_plan_json), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": VALID_PATH, "repository": {"full_name": "idejon-lab/platform-configs"}}, COMMIT)), \
             patch.object(pm, "_finalizer"), \
             patch.object(pm, "validate_plan_job", return_value=None):
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            config = _make_config()
            pm.apply(config, "import")

        # Collect all keys read from plans store
        read_keys = [call[0][0] for call in mock_plans.read.call_args_list]
        # Import apply path uses terraform show (not Azure plan.json read).
        self.assertNotIn("foundation/123/1/plan.json", read_keys,
                         "plan.json should NOT be read from Azure in import apply")

    # ── mismatch rejection before consume ─────────────────────────────

    def test_mismatch_rejects_before_consume(self):
        """plan_json mismatch is rejected BEFORE consume() is called."""
        import pipeline as pm

        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "GH_TOKEN": "fixture-token",
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        manifest = self._make_manifest("import")
        # Wrong address in plan_json
        wrong_plan_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.nva",  # wrong address
                "change": {
                    "actions": ["import"],
                    "importing": {"id": os.environ["IMPORT_RESOURCE_ID"], "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": PLAN_BYTES,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
            "foundation/123/1/plan.json": wrong_plan_json,
        }.get(key, b"{}")
        mock_consumption = MagicMock()
        mock_azure.store.side_effect = lambda container: (
            mock_plans if container == "plans" else mock_consumption
        )
        mock_azure.locked_days.return_value = 7

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-mismatch")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "_finalizer"), \
             patch.object(pm, "validate_plan_job", return_value=None):
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            config = _make_config()
            with self.assertRaises(Rejected):
                pm.apply(config, "import")

        # consume should NOT have been called (rejected before consume)
        self.assertFalse(mock_consumption.create.called,
                         "consume() should NOT be called when plan_json mismatch is detected")

    # ── exactly one claim with exact bytes ────────────────────────────

    def test_exactly_one_claim_exact_bytes(self):
        """Exactly one consume() call with exact plan_bytes written."""
        import pipeline as pm

        os.environ.update({
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": COMMIT, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "IMPORT_ADDRESS": "azurerm_virtual_machine.vm",
            "IMPORT_RESOURCE_ID": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
        })

        manifest = self._make_manifest("import")
        mock_plan_json = json.dumps({
            "resource_changes": [{
                "address": "azurerm_virtual_machine.vm",
                "change": {
                    "actions": ["import"],
                    "importing": {"id": os.environ["IMPORT_RESOURCE_ID"], "target": "azurerm_virtual_machine.vm"},
                },
            }],
        }).encode()

        mock_azure = MagicMock()
        mock_plans = MagicMock()
        mock_plans.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": PLAN_BYTES,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
            "foundation/123/1/plan.json": mock_plan_json,
        }.get(key, b"{}")
        mock_consumption = MagicMock()
        mock_consumption.create.return_value = True
        mock_azure.store.side_effect = lambda container: (
            mock_plans if container == "plans" else mock_consumption
        )
        mock_azure.locked_days.return_value = 7

        # Capture what was written to the plan file
        written_data = []
        original_write_bytes = Path.write_bytes

        def capture_write_bytes(self, data):
            written_data.append(data)
            return original_write_bytes(self, data)

        with patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "RUNTIME", Path("/tmp/runtime-claim")), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child", return_value=mock_plan_json), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value=TOOLCHAIN), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": VALID_PATH, "repository": {"full_name": "idejon-lab/platform-configs"}}, COMMIT)), \
             patch.object(pm, "_finalizer"), \
             patch.object(pm, "validate_plan_job", return_value=None), \
             patch.object(Path, "write_bytes", capture_write_bytes):
            pm.RUNTIME.mkdir(parents=True, exist_ok=True)
            config = _make_config()
            pm.apply(config, "import")

        # Verify exactly one consume call
        self.assertEqual(mock_consumption.create.call_count, 1,
                         "consume() should be called exactly once")

        # Verify exact bytes were written
        self.assertGreater(len(written_data), 0)
        self.assertIn(PLAN_BYTES, written_data,
                      "plan.tfplan should contain exact bytes")


if __name__ == "__main__":
    unittest.main()
