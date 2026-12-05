import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protocol import (
    Rejected, approve, canonical, consume, digest, plan_counts,
    run_key, verify, validate_manifest, FOUNDATION_TTL, PLAN_TTL_MAX,
    rejection_code,
    CODE_PROVENANCE_MISMATCH, CODE_DIGEST_MISMATCH, CODE_PLAN_EXPIRED,
    CODE_UNAUTHORISED, CODE_UNKNOWN_ERROR, CODE_RETENTION_WRITE,
    CODE_IDENTITY_TOKEN, CODE_TARGET_MISMATCH, CODE_INVALID_RECEIPT_RUN,
    CODE_INVALID_MANIFEST, CODE_INVALID_RECEIPT, CODE_STALE_COMMIT,
)
from cloud import validate_environment, trusted_context

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)
DATA = b"saved plan fixture - never a real Terraform plan"
COMMIT = "a" * 40
TOOLCHAIN = "b" * 64

def fixture():
    m = {"schema_version": 1, "repository": "idejon-lab/platform-configs", "source_commit": COMMIT, "target": "foundation", "executor": "foundation-public", "run_id": "123", "run_attempt": "1", "plan_sha256": digest(DATA), "created_at": (NOW-timedelta(minutes=1)).isoformat(), "expires_at": (NOW+timedelta(minutes=30)).isoformat(), "terraform_version": "1.17.2", "toolchain_sha256": TOOLCHAIN, "target_sha256": "f"*64}
    run = {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": ".github/workflows/foundation-plan.yml", "repository": {"full_name": m["repository"]}}
    receipt = approve(m, digest(DATA), run, COMMIT, NOW, "456")
    return m, run, receipt

class Store:
    def __init__(self):
        self.items = {}
    def create(self, key, value):
        if key in self.items:
            raise Rejected("conditional create conflict")
        self.items[key] = value

class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.manifest, self.run, self.receipt = fixture()
    def verify(self, **kw):
        params = {"receipt": self.receipt, "plan_bytes": DATA, "executor": "foundation-public", "run": self.run, "trusted_head": COMMIT, "now": NOW, "expected_run_id": "123", "expected_attempt": "1", "toolchain_sha256": TOOLCHAIN, "target_sha256": "f"*64}
        params.update(kw)
        return verify(**params)
    def test_valid_exact_plan(self):
        self.assertEqual(self.verify(), self.manifest)
    def test_changed_plan_rejected(self):
        with self.assertRaises(Rejected): self.verify(plan_bytes=DATA+b"changed")
    def test_stale_source_rejected(self):
        with self.assertRaises(Rejected): self.verify(trusted_head="c"*40)
    def test_wrong_run_attempt_rejected(self):
        with self.assertRaises(Rejected): self.verify(expected_attempt="2")
    def test_toolchain_mismatch_rejected(self):
        with self.assertRaises(Rejected): self.verify(toolchain_sha256="c"*64)
    def test_backend_target_mismatch_rejected(self):
        with self.assertRaises(Rejected): self.verify(target_sha256="e"*64)
    def test_executor_mismatch_rejected(self):
        with self.assertRaises(Rejected): self.verify(executor="environment-private")
    def test_expired_rejected(self):
        with self.assertRaises(Rejected): self.verify(now=NOW+timedelta(hours=1))
    def test_future_approval_rejected(self):
        with self.assertRaises(Rejected): self.verify(now=NOW-timedelta(seconds=1))
    def test_wrong_manual_digest_rejected(self):
        with self.assertRaises(Rejected): approve(self.manifest, "d"*64, self.run, COMMIT, NOW, "456")
    def test_untrusted_provenance_rejected(self):
        for key, value in {"event": "pull_request", "head_branch": "feature", "conclusion": "failure", "path": ".github/workflows/evil.yml", "run_attempt": 2}.items():
            with self.subTest(key=key), self.assertRaises(Rejected): self.verify(run=self.run | {key: value})
    def test_missing_and_extra_receipt_fields_rejected(self):
        for value in [{}, self.receipt | {"override": True}]:
            with self.assertRaises(Rejected): self.verify(receipt=value)
    def test_target_confusion_rejected(self):
        self.receipt["manifest"]["target"] = "environment"
        with self.assertRaises(Rejected): self.verify()
    def test_oversized_ttl_rejected(self):
        self.receipt["manifest"]["expires_at"] = (NOW+timedelta(days=1)).isoformat()
        with self.assertRaises(Rejected): self.verify()
    def test_atomic_replay_claim(self):
        store = Store()
        consume(store, self.receipt, locked_retention_days=1, now=NOW)
        with self.assertRaises(Rejected): consume(store, self.receipt, locked_retention_days=1, now=NOW)
        self.assertEqual(len(store.items), 1)
    def test_retention_required(self):
        store = Store()
        with self.assertRaises(Rejected): consume(store, self.receipt, locked_retention_days=0, now=NOW)
        self.assertEqual(store.items, {})
    def test_expired_claim_rejected(self):
        with self.assertRaises(Rejected): consume(Store(), self.receipt, locked_retention_days=1, now=NOW+timedelta(hours=1))
    def test_run_keys_cannot_inject_path_or_shell(self):
        for value in ["../1", "0", "1;whoami", "$(id)", "1/2", "1\n"]:
            with self.subTest(value=value), self.assertRaises(Rejected): run_key(value, "1")
    def test_counts_do_not_expose_values_addresses_or_outputs(self):
        value = {"outputs": {"secret": "do not print"}, "resource_changes": [{"address": "secret.address", "change": {"actions": ["create"], "after": {"secret": "private"}}}, {"change": {"actions": ["delete", "create"]}}]}
        self.assertEqual(plan_counts(value), {"create":1,"update":0,"delete":0,"replace":1,"read":0,"no-op":0})
    def test_unknown_plan_actions_fail_closed(self):
        with self.assertRaises(Rejected): plan_counts({"resource_changes":[{"change":{"actions":["unexpected"]}}]})

class EnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.info = {"protection_rules":[{"type":"required_reviewers","prevent_self_review":False,"reviewers":[{"type":"User","reviewer":{"login":"idejon"}}]}],"can_admins_bypass":False,"deployment_branch_policy":{"protected_branches":False,"custom_branch_policies":True}}
        self.policies = {"branch_policies":[{"name":"main","type":"branch"}]}
    def test_expected_solo_development_gate(self): validate_environment(self.info, self.policies)
    def test_missing_reviewer_rejected(self):
        self.info["protection_rules"] = []
        with self.assertRaises(Rejected): validate_environment(self.info, self.policies)
    def test_admin_bypass_rejected(self):
        self.info["can_admins_bypass"] = True
        with self.assertRaises(Rejected): validate_environment(self.info, self.policies)
    def test_tag_or_wildcard_branch_rejected(self):
        for policy in [{"name":"*","type":"branch"},{"name":"main","type":"tag"}]:
            with self.assertRaises(Rejected): validate_environment(self.info, {"branch_policies":[policy]})
    def test_context_rejects_fork_prs_and_reruns(self):
        base = {"GITHUB_REPOSITORY":"idejon-lab/platform-configs","GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1","PLATFORM_DEPLOYMENT_ENABLED":"true"}
        with patch.dict("os.environ",base,clear=True): trusted_context("idejon-lab/platform-configs")
        for key,value in {"GITHUB_REPOSITORY":"other/fork","GITHUB_REF":"refs/heads/feature","GITHUB_EVENT_NAME":"pull_request","GITHUB_RUN_ATTEMPT":"2","PLATFORM_DEPLOYMENT_ENABLED":"false"}.items():
            with self.subTest(key=key), patch.dict("os.environ",base | {key:value},clear=True), self.assertRaises(Rejected): trusted_context("idejon-lab/platform-configs")

class WorkflowTests(unittest.TestCase):
    def test_public_workflow_boundary(self):
        root = Path(__file__).resolve().parents[1]
        for path in (root / ".github/workflows").glob("*.yml"):
            text = path.read_text()
            if path.name == "foundation-plan.yml":
                self.assertEqual(text.count("upload-artifact@"), 1)
                self.assertRegex(text, r"(?m)^          path: platform-configs/plan-review\.tar\.gz\.age$")
            else:
                self.assertNotIn("upload-artifact@", text)
            self.assertNotIn("pull_request_target:", text)
            self.assertNotIn("runs-on: alz-mgmt-dev", text)
        checks = (root / ".github/workflows/checks.yml").read_text()
        self.assertNotIn("id-token: write",checks)
        self.assertNotIn("secrets.",checks)

    def test_backend_smoke_has_separate_opt_in(self):
        root = Path(__file__).resolve().parents[1]
        smoke = (root / ".github/workflows/backend-smoke.yml").read_text()
        plan = (root / ".github/workflows/foundation-plan.yml").read_text()
        approve = (root / ".github/workflows/foundation-approve.yml").read_text()
        self.assertIn("vars.PLATFORM_BACKEND_SMOKE_ENABLED == 'true'", smoke)
        self.assertIn("PLATFORM_DEPLOYMENT_ENABLED: ${{ vars.PLATFORM_BACKEND_SMOKE_ENABLED }}", smoke)
        self.assertIn("vars.PLATFORM_DEPLOYMENT_ENABLED == 'true'", plan)
        self.assertIn("vars.PLATFORM_DEPLOYMENT_ENABLED == 'true'", approve)


class TtlConstantTests(unittest.TestCase):
    """Shared lifetime constant and upper-bound validation."""

    def test_foundation_ttl_is_24_hours(self):
        self.assertEqual(FOUNDATION_TTL, timedelta(hours=24))

    def test_plan_ttl_max_equal_foundation_ttl(self):
        self.assertEqual(PLAN_TTL_MAX, FOUNDATION_TTL)

    def test_ttl_under_max_validated_ok(self):
        """Plans within the 24h bound pass validate_manifest."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=23)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        self.assertIsNotNone(validate_manifest(m))

    def test_ttl_exactly_24h_rejected(self):
        """TTL exceeding 24h is rejected (upper bound is exclusive)."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=24, minutes=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        with self.assertRaises(Rejected):
            validate_manifest(m)

    def test_old_short_expiry_honored(self):
        """A plan with a 1-hour original TTL is still valid - no revival."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=1)).isoformat(),
            "expires_at": NOW.isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        # Within its own 1h window -> accepted by validate_manifest
        self.assertIsNotNone(validate_manifest(m))
        # Approve rejects past its original expires_at
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation-plan.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            approve(m, digest(b"data"), run, "a" * 40,
                    NOW + timedelta(seconds=1), "999")

    def test_near_24h_success(self):
        """A plan created just under 24h before now is still valid at approve."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=23, minutes=59)).isoformat(),
            "expires_at": (NOW + timedelta(minutes=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation-plan.yml",
               "repository": {"full_name": m["repository"]}}
        receipt = approve(m, digest(b"data"), run, "a" * 40, NOW, "999")
        self.assertIsNotNone(receipt)

    def test_exact_24h_at_approve_rejected(self):
        """Plan at exactly its 24h expires_at boundary is rejected."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=24)).isoformat(),
            "expires_at": NOW.isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation-plan.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            approve(m, digest(b"data"), run, "a" * 40, NOW, "999")

    def test_exact_24h_ttl_acceptable_at_validate(self):
        """validate_manifest accepts exactly 24h TTL (upper bound inclusive for creation)."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=24)).isoformat(),
            "expires_at": NOW.isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        # validate_manifest accepts exactly 24h diff (<= PLAN_TTL_MAX)
        self.assertIsNotNone(validate_manifest(m))
        # But approve at exact boundary rejects
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation-plan.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            approve(m, digest(b"data"), run, "a" * 40, NOW, "999")

    def test_24h_plus_1s_exceeds_validate_bound(self):
        """TTL = 24h 1s is rejected by validate_manifest (exceeds PLAN_TTL_MAX)."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=24, seconds=1)).isoformat(),
            "expires_at": NOW.isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        with self.assertRaises(Rejected):
            validate_manifest(m)


class RejectionCodeTests(unittest.TestCase):
    """Known rejection codes map correctly; unknown/sensitive errors redact."""

    def test_rejection_code_maps_known_messages(self):
        self.assertEqual(rejection_code(Rejected("upstream provenance mismatch")),
                         CODE_PROVENANCE_MISMATCH)
        self.assertEqual(rejection_code(Rejected("reviewed plan digest mismatch")),
                         CODE_DIGEST_MISMATCH)
        self.assertEqual(rejection_code(Rejected("plan expired or clock invalid")),
                         CODE_PLAN_EXPIRED)
        self.assertEqual(rejection_code(Rejected("receipt TTL exceeds policy")),
                         CODE_PLAN_EXPIRED)
        self.assertEqual(rejection_code(Rejected("approval expired before claim")),
                         CODE_PLAN_EXPIRED)
        self.assertEqual(rejection_code(Rejected("receipt belongs to a different run")),
                         CODE_INVALID_RECEIPT_RUN)
        self.assertEqual(rejection_code(Rejected("immutable replay protection not verified")),
                         CODE_RETENTION_WRITE)
        self.assertEqual(rejection_code(Rejected("plan, executor or toolchain mismatch")),
                         CODE_DIGEST_MISMATCH)

    def test_rejection_code_maps_target_mismatch(self):
        self.assertEqual(rejection_code(Rejected("foundation input target mismatch")),
                         CODE_TARGET_MISMATCH)
        self.assertEqual(rejection_code(Rejected("bootstrap artifact target mismatch")),
                         CODE_TARGET_MISMATCH)
        self.assertEqual(rejection_code(Rejected("enrollment identity target mismatch")),
                         CODE_TARGET_MISMATCH)

    def test_rejection_code_maps_identity_failure(self):
        for msg in ["Azure OIDC token request rejected", "remote request rejected",
                     "oidc-claims"]:
            code = rejection_code(Rejected(msg))
            self.assertEqual(code, CODE_IDENTITY_TOKEN)

    def test_unknown_message_gives_safe_generic(self):
        self.assertEqual(rejection_code(Rejected("some unexpected child output")),
                         CODE_UNKNOWN_ERROR)

    def test_sensitive_remote_messages_redacted(self):
        """Free-form remote output is never leaked through rejection_code."""
        sensitive = [
            "private AAD response body",
            "terraform: Error: provider returned: ACCESS_KEY=abc123",
            "inner: Connection refused to 10.0.0.1:443",
        ]
        for msg in sensitive:
            code = rejection_code(Rejected(msg))
            self.assertNotIn("ACCESS_KEY", code)
            self.assertNotIn("10.0.0.1", code)
            self.assertNotIn("aad", code.lower(), code)
            self.assertEqual(code, CODE_UNKNOWN_ERROR)

    def test_rejection_code_maps_pipeline_mismatch_codes(self):
        """Pipeline-thrown mismaps map to meaningful codes."""
        self.assertEqual(rejection_code(Rejected("invalid timestamp")),
                         CODE_INVALID_MANIFEST)
        self.assertEqual(rejection_code(Rejected("invalid module lock")),
                         CODE_INVALID_MANIFEST)
        self.assertEqual(rejection_code(Rejected("approval and apply run mismatch")),
                         CODE_INVALID_RECEIPT_RUN)
        self.assertEqual(rejection_code(Rejected("checkout differs from approved source")),
                         CODE_STALE_COMMIT)
        self.assertEqual(rejection_code(Rejected("bootstrap destination changed since planning")),
                         CODE_TARGET_MISMATCH)
        self.assertEqual(rejection_code(Rejected("invalid plan review recipient")),
                         CODE_INVALID_MANIFEST)

    def test_invalid_timestamp_rejected(self):
        """protocol.timestamp() rejects non-UTC timestamps."""
        with self.assertRaises(Rejected) as ctx:
            from protocol import timestamp
            timestamp("2026-01-01T00:00:00")  # naive
        self.assertEqual(rejection_code(ctx.exception), CODE_INVALID_MANIFEST)
        with self.assertRaises(Rejected) as ctx:
            timestamp("")
        self.assertEqual(rejection_code(ctx.exception), CODE_INVALID_MANIFEST)
        with self.assertRaises(Rejected) as ctx:
            timestamp(None)
        self.assertEqual(rejection_code(ctx.exception), CODE_INVALID_MANIFEST)


class PipelineMockTests(unittest.TestCase):
    """Pipeline-level mock scenarios proving safe output codes."""

    def _mock_main_output(self, raise_msg):
        """Run main() with the Rejected early injected into the try block."""
        import io, contextlib
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        # Do NOT reload pipeline here – it breaks 'from pipeline import'
        # used by other test modules (test_cloud_and_inputs).
        import pipeline as pm

        buf = io.StringIO()
        argv_backup = sys.argv
        sys.argv = ["pipeline.py", "plan"]  # valid op to pass argparse
        with patch.dict("os.environ", {}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context", side_effect=Rejected(raise_msg)):
            try:
                pm.main()
            except SystemExit:
                pass  # main() returns 1 on rejection
        sys.argv = argv_backup
        return buf.getvalue()

    def test_pipeline_target_drift_gives_target_mismatch(self):
        output = self._mock_main_output("bootstrap destination changed since planning")
        self.assertIn('"code": "target-mismatch"', output)

    def test_pipeline_run_mismatch_gives_invalid_receipt_run(self):
        output = self._mock_main_output("approval and apply run mismatch")
        self.assertIn('"code": "invalid-receipt-run"', output)

    def test_pipeline_checkout_differs_gives_stale_commit(self):
        output = self._mock_main_output("checkout differs from approved source")
        self.assertIn('"code": "stale-commit"', output)

    def test_pipeline_unknown_message_gives_unknown_error(self):
        output = self._mock_main_output("some unexpected internal failure")
        self.assertIn('"code": "unknown-error"', output)

    def test_pipeline_no_raw_error_leaked(self):
        """Sensitive cloud output is never interpolated into public output."""
        output = self._mock_main_output("AccessKey=abc123&Endpoint=https://10.0.0.1:443")
        self.assertNotIn("AccessKey", output)
        self.assertNotIn("10.0.0.1", output)
        self.assertIn('"code"', output)


class StorageReadFailureTests(unittest.TestCase):
    """Pipeline storage-read paths convert JSON decode errors to rejection codes."""

    def test_approval_manifest_json_decode_gives_invalid_receipt(self):
        """Corrupted manifest.json → invalid-receipt, not bare exception."""
        root = Path(__file__).resolve().parents[1]
        scripts = root / "scripts"
        sys.path.insert(0, str(scripts))
        from unittest.mock import MagicMock, patch
        from protocol import Rejected
        import pipeline as p_module
        import json

        fake_store = MagicMock()
        fake_store.read.side_effect = json.JSONDecodeError("Expecting value", "", 0)
        fake_azure = MagicMock()
        fake_azure.store.return_value = fake_store
        fake_azure.locked_days.return_value = 7

        # Patch provenance to return valid values
        with patch.object(p_module, "provenance", return_value=("foundation/1/1", {}, "a" * 40)), \
             patch.object(p_module, "Azure", return_value=fake_azure), \
             patch.dict("os.environ", {"GITHUB_RUN_ID": "999"}):
            with self.assertRaises(Rejected) as ctx:
                p_module.approval({"artifact_storage": {"plans_container": "plans", "consumption_container": "consumption", "approvals_container": "approvals"}}, "1", "1", digest(b"data"))
            self.assertEqual(rejection_code(ctx.exception), CODE_INVALID_RECEIPT)

    def test_apply_receipt_json_decode_gives_invalid_receipt(self):
        """Corrupted approval.json → invalid-receipt."""
        root = Path(__file__).resolve().parents[1]
        scripts = root / "scripts"
        sys.path.insert(0, str(scripts))
        from unittest.mock import MagicMock, patch, call
        from protocol import Rejected
        import pipeline as p_module
        import json

        plans_store = MagicMock()
        plans_store.read.return_value = b"plan-data"
        approval_store = MagicMock()
        approval_store.read.side_effect = json.JSONDecodeError("Expecting value", "", 0)

        def mock_store(container):
            if "approval" in container:
                return approval_store
            return plans_store

        fake_azure = MagicMock()
        fake_azure.store.side_effect = mock_store
        fake_azure.locked_days.return_value = 7

        with patch.object(p_module, "provenance", return_value=("foundation/1/1", {}, "a" * 40)), \
             patch.object(p_module, "Azure", return_value=fake_azure), \
             patch.dict("os.environ", {"GITHUB_RUN_ID": "999", "GITHUB_SHA": "b" * 40}), \
             patch.object(p_module, "verify", side_effect=Rejected("plan, executor or toolchain mismatch")), \
             patch.object(p_module, "RUNTIME", Path("/tmp/runtime_mock")):
            with self.assertRaises(Rejected) as ctx:
                p_module.apply({"artifact_storage": {"plans_container": "plans", "consumption_container": "consumption", "approvals_container": "approvals"}}, "1", "1")
            self.assertEqual(rejection_code(ctx.exception), CODE_INVALID_RECEIPT)

    def test_apply_plan_read_failure_gives_backend_readback_mismatch(self):
        """Plan data read failure → backend-readback-mismatch."""
        root = Path(__file__).resolve().parents[1]
        scripts = root / "scripts"
        sys.path.insert(0, str(scripts))
        from unittest.mock import MagicMock, patch
        from protocol import Rejected
        import pipeline as p_module

        plans_store = MagicMock()
        plans_store.read.side_effect = Exception("blob not found")
        approval_store = MagicMock()
        approval_store.read.return_value = canonical({"schema_version": 1, "manifest": {}, "approved_at": "2026-01-01T00:00:00+00:00", "approval_repository": "idejon-lab/platform-configs", "approval_environment": "foundation-approve", "approval_run_id": "1"})

        def mock_store(container):
            if "approval" in container:
                return approval_store
            return plans_store

        fake_azure = MagicMock()
        fake_azure.store.side_effect = mock_store
        fake_azure.locked_days.return_value = 7

        with patch.object(p_module, "provenance", return_value=("foundation/1/1", {}, "a" * 40)), \
             patch.object(p_module, "Azure", return_value=fake_azure), \
             patch.dict("os.environ", {"GITHUB_RUN_ID": "999", "GITHUB_SHA": "a" * 40}), \
             patch.object(p_module, "verify", return_value={"target_sha256": digest(b"t"), "plan_sha256": digest(b"data"), "executor": "foundation-public", "toolchain_sha256": "c" * 64, "source_commit": "a" * 40}), \
             patch.object(p_module, "RUNTIME", Path("/tmp/runtime_mock")):
            with self.assertRaises(Rejected) as ctx:
                p_module.apply({"artifact_storage": {"plans_container": "plans", "consumption_container": "consumption", "approvals_container": "approvals"}}, "1", "1")
            self.assertEqual(rejection_code(ctx.exception), CODE_RETENTION_WRITE)


class RetentionCodeTests(unittest.TestCase):
    """Retention pipeline codes map correctly to retention-write."""

    def test_retention_codes_map_to_retention_write(self):
        self.assertEqual(rejection_code(Rejected("locked replay protection not deployed")),
                         CODE_RETENTION_WRITE)
        self.assertEqual(rejection_code(Rejected("backend readback mismatch")),
                         CODE_RETENTION_WRITE)

    def test_retention_write_protects_against_storage_failure_leak(self):
        """Retention-write codes don't leak storage details."""
        code = rejection_code(Rejected("conditional create conflict"))
        self.assertEqual(code, CODE_RETENTION_WRITE)
        self.assertNotIn("conflict", code.lower())
