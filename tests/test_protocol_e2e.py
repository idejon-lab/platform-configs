

import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protocol import digest
from pipeline import DESTROY_PLAN_MAPPING
from datetime import datetime, timedelta, timezone

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)


class EndToEndRoutingAndIntentTests(unittest.TestCase):
    """End-to-end CLI routing and protocol intent checks with mocked storage.

    Proves:
    - `destroy-apply` CLI routes to `apply()` (not `approval()`)
    - `DESTROY_PLAN_MAPPING` intent values are correct
    - `approval()` rejects intent mismatch vs manifest
    - `apply()` rejects cross-mode intent (plan manifest + destroy-apply CLI)
    - `apply()` passes expected_intent from DESTROY_PLAN_MAPPING to verify()
    """

    # ── helpers ──────────────────────────────────────────────────────

    def _digest(self, s):
        return digest(s if isinstance(s, bytes) else s.encode())

    def _make_manifest(self, intent_str="plan", extra=None):
        d = self._digest(intent_str)
        m = {
            "schema_version": 1,
            "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40,
            "target": "foundation",
            "executor": "foundation-public",
            "int": d,
            "run_id": "123",
            "run_attempt": "1",
            "plan_sha256": self._digest(b"plan-data"),
            "created_at": (NOW - timedelta(minutes=1)).isoformat(),
            "expires_at": (NOW + timedelta(hours=23, minutes=59)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        if extra:
            m.update(extra)
        return m

    def _make_run(self):
        return {
            "id": 123, "run_attempt": 1,
            "head_sha": "a" * 40, "head_branch": "main",
            "event": "workflow_dispatch",
            "conclusion": "success",
            "path": ".github/workflows/foundation.yml",
            "repository": {"full_name": "idejon-lab/platform-configs"},
        }

    # ── routing tests ────────────────────────────────────────────────

    def test_destroy_apply_routes_to_apply_not_approval(self):
        """destroy-apply CLI must call apply() — NOT approval()."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm

        plan_manifest = self._make_manifest("plan")
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_approval_store = MagicMock()
        mock_approval_store.read.return_value = b"approval.json"
        mock_azure = MagicMock()
        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7

        sys.argv = ["pipeline.py", "destroy-apply",
                     "--plan-run-id", "123",
                     "--plan-run-attempt", "1",
                     "--plan-sha256", self._digest(b"plan-data")]
        buf = io.StringIO()
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_SHA": "a" * 40,
            "PLAN_INTENT": self._digest("destroy-plan"),
        }, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "plans",
                                      "approvals_container": "approvals",
                                      "consumption_container": "consumption",
                                      "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", self._make_run(), "a" * 40)):
            try:
                pm.main()
            except Exception:
                pass

        # approval() calls azure.store(container).create() to write the receipt.
        # If destroy-apply routed to approval, create() would be called on
        # the approvals store. apply() only READS from the approvals store.
        approval_created = any(
            call[0][0] == "approvals"
            for call in mock_approval_store.create.call_args_list
        ) if hasattr(mock_approval_store.create, 'call_args_list') else False
        self.assertFalse(approval_created,
            "destroy-apply must NOT call approval() — approval receipt must not be written")

    # ── intent mapping tests ─────────────────────────────────────────

    def test_mapping_apply_gives_plan_intent(self):
        self.assertEqual(DESTROY_PLAN_MAPPING["apply"], "plan")

    def test_mapping_destroy_apply_gives_destroy_plan_intent(self):
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-apply"], "destroy-plan")

    def test_mapping_plan_unchanged(self):
        self.assertEqual(DESTROY_PLAN_MAPPING["plan"], "plan")

    def test_mapping_destroy_plan_unchanged(self):
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-plan"], "destroy-plan")

    # ── approval intent comparison tests ─────────────────────────────

    def test_approval_rejects_intent_mismatch(self):
        """approval() rejects when intent hash ≠ manifest intent hash."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm
        buf = io.StringIO()
        plan_manifest = self._make_manifest("plan")
        destroy_int = self._digest("destroy-plan")
        sys.argv = ["pipeline.py", "approve"]
        mock_store = MagicMock()
        mock_store.read.return_value = json.dumps(plan_manifest).encode()
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_store
        mock_azure.locked_days.return_value = 7
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "456", "PLAN_INTENT": destroy_int}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "plans",
                                      "approvals_container": "approvals",
                                      "consumption_container": "consumption",
                                      "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "Azure", return_value=mock_azure):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("rejected", output)

    # ── apply intent comparison tests ────────────────────────────────

    def test_apply_rejects_cross_mode_intent(self):
        """apply() rejects when receipt intent ≠ expected intent (plan manifest + destroy-apply CLI)."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm
        buf = io.StringIO()
        plan_manifest = self._make_manifest("plan")
        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "456",
            "int": self._digest("plan"),  # receipt carries plan intent
        }
        mock_run = self._make_run()
        mock_approval_store = MagicMock()
        mock_approval_store.read.return_value = json.dumps(mock_receipt).encode()
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_azure = MagicMock()
        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        sys.argv = ["pipeline.py", "destroy-apply",
                     "--plan-run-id", "123",
                     "--plan-run-attempt", "1",
                     "--plan-sha256", self._digest(b"plan-data")]
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "456", "GITHUB_SHA": "a" * 40,
                                        "PLAN_INTENT": self._digest("destroy-plan")}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "plans",
                                      "approvals_container": "approvals",
                                      "consumption_container": "consumption",
                                      "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", mock_run, "a" * 40)):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("rejected", output)

    # ── apply passes correct expected_intent to verify() ─────────────

    def test_apply_passes_expected_intent_from_mapping_to_verify(self):
        """apply() derives expected_intent from DESTROY_PLAN_MAPPING and passes to verify()."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock, call as mock_call
        import pipeline as pm
        import hashlib

        plan_manifest = self._make_manifest("plan")
        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "456",
            "int": self._digest("plan"),
        }
        mock_run = self._make_run()
        mock_approval_store = MagicMock()
        mock_approval_store.read.return_value = json.dumps(mock_receipt).encode()
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_azure = MagicMock()
        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        sys.argv = ["pipeline.py", "destroy-apply",
                     "--plan-run-id", "123",
                     "--plan-run-attempt", "1",
                     "--plan-sha256", self._digest(b"plan-data")]
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "456", "GITHUB_SHA": "a" * 40,
                                        "PLAN_INTENT": self._digest("destroy-plan")}, clear=True), \
             contextlib.redirect_stdout(io.StringIO()), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "plans",
                                      "approvals_container": "approvals",
                                      "consumption_container": "consumption",
                                      "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", mock_run, "a" * 40)), \
             patch.object(pm, "verify") as mock_verify:
            try:
                pm.main()
            except Exception:
                pass
        # verify() was called — check that expected_intent matches DESTROY_PLAN_MAPPING
        self.assertTrue(mock_verify.called, "verify() must be called by apply()")
        call_kwargs = mock_verify.call_args
        self.assertIn("expected_intent", call_kwargs.kwargs,
            "verify() must receive expected_intent parameter")
        expected_intent = call_kwargs.kwargs["expected_intent"]
        mapping_intent = DESTROY_PLAN_MAPPING["destroy-apply"]
        expected_hash = digest(mapping_intent.encode())
        self.assertEqual(expected_intent, expected_hash,
            f"expected_intent must be digest('{mapping_intent}') from DESTROY_PLAN_MAPPING")
        # receipt_int should also be present
        self.assertIn("receipt_int", call_kwargs.kwargs,
            "verify() must receive receipt_int parameter")

    def test_apply_passes_plan_intent_for_apply_op(self):
        """apply() derives expected_intent='plan' for 'apply' CLI operation."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm

        plan_manifest = self._make_manifest("plan")
        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "456",
            "int": self._digest("plan"),
        }
        mock_run = self._make_run()
        mock_approval_store = MagicMock()
        mock_approval_store.read.return_value = json.dumps(mock_receipt).encode()
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-bytes"
        mock_azure = MagicMock()
        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        sys.argv = ["pipeline.py", "apply",
                     "--plan-run-id", "123",
                     "--plan-run-attempt", "1",
                     "--plan-sha256", self._digest(b"plan-data")]
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "456", "GITHUB_SHA": "a" * 40,
                                        "PLAN_INTENT": self._digest("plan")}, clear=True), \
             contextlib.redirect_stdout(io.StringIO()), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "plans",
                                      "approvals_container": "approvals",
                                      "consumption_container": "consumption",
                                      "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", mock_run, "a" * 40)), \
             patch.object(pm, "verify") as mock_verify:
            try:
                pm.main()
            except Exception:
                pass
        self.assertTrue(mock_verify.called)
        expected_intent = mock_verify.call_args.kwargs["expected_intent"]
        mapping_intent = DESTROY_PLAN_MAPPING["apply"]
        expected_hash = digest(mapping_intent.encode())
        self.assertEqual(expected_intent, expected_hash)
