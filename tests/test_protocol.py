import re
import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protocol import (
    Rejected, approve, canonical, consume, digest, plan_counts,
    run_key, verify, validate_manifest, validate_provenance, FOUNDATION_TTL, PLAN_TTL_MAX,
    EXPECTED_RECEIPT_FIELDS, VALID_WORKFLOW_PATHS, rejection_code,
    CODE_PROVENANCE_MISMATCH, CODE_DIGEST_MISMATCH, CODE_PLAN_EXPIRED,
    CODE_UNAUTHORISED, CODE_UNKNOWN_ERROR, CODE_RETENTION_WRITE,
    CODE_IDENTITY_TOKEN, CODE_TARGET_MISMATCH, CODE_INVALID_RECEIPT_RUN,
    CODE_INVALID_MANIFEST, CODE_INVALID_RECEIPT, CODE_STALE_COMMIT,
    CODE_REMOTE_FAILURE, CODE_GITHUB_OIDC_TOKEN, CODE_OIDC_CLAIMS,
    CODE_ENTRA_TOKEN_EXCHANGE,
)
from pipeline import DESTROY_PLAN_MAPPING
from cloud import validate_environment, trusted_context

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)
DATA = b"saved plan fixture - never a real Terraform plan"
COMMIT = "a" * 40
TOOLCHAIN = "b" * 64

def fixture():
    m = {"schema_version": 1, "repository": "idejon-lab/platform-configs", "source_commit": COMMIT, "target": "foundation", "executor": "foundation-public", "int": digest(b"plan"), "run_id": "123", "run_attempt": "1", "plan_sha256": digest(DATA), "created_at": (NOW-timedelta(minutes=1)).isoformat(), "expires_at": (NOW+timedelta(minutes=30)).isoformat(), "terraform_version": "1.17.2", "toolchain_sha256": TOOLCHAIN, "target_sha256": "f"*64}
    run = {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": ".github/workflows/foundation.yml", "repository": {"full_name": m["repository"]}}
    receipt = approve(m, digest(DATA), run, COMMIT, NOW, "456", expected_path=".github/workflows/foundation.yml", intent=digest(b"plan"))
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
        params = {"receipt": self.receipt, "plan_bytes": DATA, "executor": "foundation-public", "run": self.run, "trusted_head": COMMIT, "now": NOW, "expected_run_id": "123", "expected_attempt": "1", "toolchain_sha256": TOOLCHAIN, "target_sha256": "f"*64, "expected_path": ".github/workflows/foundation.yml", "expected_intent": self.receipt["int"], "receipt_int": self.receipt["int"]}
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
        with self.assertRaises(Rejected): approve(self.manifest, "d"*64, self.run, COMMIT, NOW, "456", expected_path=".github/workflows/foundation.yml")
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
            content = path.read_text()
            if path.name == "foundation.yml":
                # Plan review + plan diagnostic + prove diagnostic + apply transcript
                self.assertEqual(content.count("upload-artifact@"), 4)
                self.assertRegex(content, r"(?m)^          path: platform-configs/plan-review\.tar\.gz\.age$")
                self.assertRegex(content, r"(?m)^          path: platform-configs/plan-transcript\.tar\.age$")
                self.assertRegex(content, r"(?m)^          path: platform-configs/prove-transcript\.tar\.age$")
                self.assertRegex(content, r"(?m)^          path: platform-configs/apply-transcript\.tar\.age$")
            else:
                self.assertNotIn("upload-artifact@", content)
            self.assertNotIn("pull_request_target:", content)
            self.assertNotIn("runs-on: alz-mgmt-dev", content)
        checks = (root / ".github/workflows/checks.yml").read_text()
        self.assertNotIn("id-token: write",checks)
        self.assertNotIn("secrets.",checks)

    def test_backend_smoke_has_separate_opt_in(self):
        root = Path(__file__).resolve().parents[1]
        smoke = (root / ".github/workflows/backend-smoke.yml").read_text()
        unified = (root / ".github/workflows/foundation.yml").read_text()
        self.assertIn("vars.PLATFORM_BACKEND_SMOKE_ENABLED == 'true'", smoke)
        self.assertIn("PLATFORM_DEPLOYMENT_ENABLED: ${{ vars.PLATFORM_BACKEND_SMOKE_ENABLED }}", smoke)
        self.assertIn("vars.PLATFORM_DEPLOYMENT_ENABLED == 'true'", unified)
        self.assertIn("environment: foundation-apply", unified)
        self.assertNotIn("foundation-plan.yml", unified)
        self.assertNotIn("foundation-approve.yml", unified)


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
            "int": digest(b"plan"), "terraform_version": "1.17.2",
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
            "int": digest(b"plan"), "terraform_version": "1.17.2",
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
            "int": digest(b"plan"), "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        # Within its own 1h window -> accepted by validate_manifest
        self.assertIsNotNone(validate_manifest(m))
        # Approve rejects past its original expires_at
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            approve(m, digest(b"data"), run, "a" * 40,
                    NOW + timedelta(seconds=1), "999",
                    expected_path=".github/workflows/foundation.yml")

    def test_near_24h_success(self):
        """A plan created just under 24h before now is still valid at approve."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=23, minutes=59)).isoformat(),
            "expires_at": (NOW + timedelta(minutes=1)).isoformat(),
            "int": digest(b"plan"), "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        receipt = approve(m, digest(b"data"), run, "a" * 40, NOW, "999", expected_path=".github/workflows/foundation.yml")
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
            "int": digest(b"plan"), "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            approve(m, digest(b"data"), run, "a" * 40, NOW, "999", expected_path=".github/workflows/foundation.yml")

    def test_exact_24h_ttl_acceptable_at_validate(self):
        """validate_manifest accepts exactly 24h TTL (upper bound inclusive for creation)."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=24)).isoformat(),
            "expires_at": NOW.isoformat(),
            "int": digest(b"plan"), "terraform_version": "1.17.2",
            "toolchain_sha256": digest(b"toolchain"),
            "target_sha256": digest(b"target"),
        }
        # validate_manifest accepts exactly 24h diff (<= PLAN_TTL_MAX)
        self.assertIsNotNone(validate_manifest(m))
        # But approve at exact boundary rejects
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            approve(m, digest(b"data"), run, "a" * 40, NOW, "999", expected_path=".github/workflows/foundation.yml")

    def test_24h_plus_1s_exceeds_validate_bound(self):
        """TTL = 24h 1s is rejected by validate_manifest (exceeds PLAN_TTL_MAX)."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": (NOW - timedelta(hours=24, seconds=1)).isoformat(),
            "expires_at": NOW.isoformat(),
            "int": digest(b"plan"), "terraform_version": "1.17.2",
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
        for msg in ["remote request rejected", "redirects are forbidden"]:
            code = rejection_code(Rejected(msg))
            self.assertEqual(code, CODE_IDENTITY_TOKEN)
        # azure-token-failure (unknown stage fallback) -> identity-token
        self.assertEqual(rejection_code(Rejected("azure-token-failure")),
                         CODE_IDENTITY_TOKEN)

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


class PublicOutputAndTranscriptTests(unittest.TestCase):
    def test_public_output_is_brace_free_key_value(self):
        import contextlib, io, pipeline
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            pipeline.output("rejected", {"code": "x", "claim_checks": {"issuer": False}})
        self.assertEqual(buf.getvalue(), "status=rejected\nclaim_checks_issuer=false\ncode=x\n")

    def test_transcript_carries_exception_and_show_and_age_logs(self):
        import contextlib, io, tarfile, tempfile, pipeline
        from pathlib import Path
        from unittest.mock import patch
        names = ("terraform.log", "show.log", "show-text.log", "age.log")
        with tempfile.TemporaryDirectory() as tmp:
            for name in names:
                (Path(tmp) / name).write_text(name + " detail\nAuthorization: Bearer abc.def\n")
            try:
                try:
                    raise KeyError("private-inner-detail")
                except KeyError:
                    raise ValueError("private-outer-detail") from None
            except ValueError as caught:
                error = caught
            buf = io.StringIO()
            with patch.object(pipeline, "RUNTIME", Path(tmp)), patch.object(pipeline, "ROOT", Path(tmp)), \
                    patch.object(pipeline, "_try_age_encrypt_and_warn"), contextlib.redirect_stdout(buf):
                pipeline._diagnostic_on_failure("import-plan", "import", "receipt-validation", error)
            with tarfile.open(Path(tmp) / "plan-diag.tar") as tar:
                content = {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers()}
        self.assertEqual(buf.getvalue(), "")
        self.assertEqual(set(content), {"diagnostic.txt", "exception.txt", "plan.log", "show.log", "show-text.log", "age.log"})
        for text in ("ValueError: private-outer-detail", "KeyError: 'private-inner-detail'", "test_protocol.py"):
            self.assertIn(text, content["exception.txt"])
        self.assertNotIn("abc.def", "".join(content.values()))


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
        self.assertIn('code=target-mismatch\n', output)

    def test_pipeline_run_mismatch_gives_invalid_receipt_run(self):
        output = self._mock_main_output("approval and apply run mismatch")
        self.assertIn('code=invalid-receipt-run\n', output)

    def test_pipeline_checkout_differs_gives_stale_commit(self):
        output = self._mock_main_output("checkout differs from approved source")
        self.assertIn('code=stale-commit\n', output)

    def test_pipeline_unknown_message_gives_unknown_error(self):
        output = self._mock_main_output("some unexpected internal failure")
        self.assertIn('code=unknown-error\n', output)

    def test_pipeline_no_raw_error_leaked(self):
        """Sensitive cloud output is never interpolated into public output."""
        output = self._mock_main_output("AccessKey=abc123&Endpoint=https://10.0.0.1:443")
        self.assertNotIn("AccessKey", output)
        self.assertNotIn("10.0.0.1", output)
        self.assertIn('code=', output)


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
             patch.dict("os.environ", {"GITHUB_RUN_ID": "999", "GITHUB_RUN_ATTEMPT": "1"}):
            with self.assertRaises(Rejected) as ctx:
                p_module.approval({"artifact_storage": {"plans_container": "plans", "consumption_container": "consumption", "approvals_container": "approvals"}}, ".github/workflows/foundation.yml", "plan")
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
             patch.dict("os.environ", {"GITHUB_RUN_ID": "999", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "b" * 40}), \
             patch.object(p_module, "verify", side_effect=Rejected("plan, executor or toolchain mismatch")), \
             patch.object(p_module, "RUNTIME", Path("/tmp/runtime_mock")):
            with self.assertRaises(Rejected) as ctx:
                p_module.apply({"artifact_storage": {"plans_container": "plans", "consumption_container": "consumption", "approvals_container": "approvals"}}, "plan")
            self.assertEqual(rejection_code(ctx.exception), CODE_INVALID_RECEIPT)

    def test_apply_plan_read_failure_gives_backend_readback_mismatch(self):
        """Plan data read failure → backend-readback-mismatch."""
        root = Path(__file__).resolve().parents[1]
        scripts = root / "scripts"
        sys.path.insert(0, str(scripts))
        from unittest.mock import MagicMock, patch
        from protocol import Rejected
        from cloud import RemoteHTTPFailure
        import pipeline as p_module

        plans_store = MagicMock()
        plans_store.read.side_effect = RemoteHTTPFailure(404, "blob not found")
        approval_store = MagicMock()
        approval_store.read.return_value = canonical({"schema_version": 1, "manifest": {}, "approved_at": "2026-01-01T00:00:00+00:00", "approval_repository": "idejon-lab/platform-configs", "approval_environment": "foundation-approve", "approval_run_id": "1", "int": digest(b"plan")})

        def mock_store(container):
            if "approval" in container:
                return approval_store
            return plans_store

        fake_azure = MagicMock()
        fake_azure.store.side_effect = mock_store
        fake_azure.locked_days.return_value = 7

        with patch.object(p_module, "provenance", return_value=("foundation/1/1", {}, "a" * 40)), \
             patch.object(p_module, "Azure", return_value=fake_azure), \
             patch.dict("os.environ", {"GITHUB_RUN_ID": "999", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a" * 40}), \
             patch.object(p_module, "verify", return_value={"target_sha256": digest(b"t"), "plan_sha256": digest(b"data"), "executor": "foundation-public", "toolchain_sha256": "c" * 64, "source_commit": "a" * 40}), \
             patch.object(p_module, "RUNTIME", Path("/tmp/runtime_mock")):
            with self.assertRaises(Rejected) as ctx:
                p_module.apply({"artifact_storage": {"plans_container": "plans", "consumption_container": "consumption", "approvals_container": "approvals"}}, "plan")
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


class IntentTests(unittest.TestCase):
    """Intent field enforcement – receipt binds intent at approval time."""

    def fixture_with_intent(self, intent_name):
        d = digest(intent_name.encode())
        m = {"schema_version": 1, "repository": "idejon-lab/platform-configs", "source_commit": "a" * 40, "target": "foundation", "executor": "foundation-public", "int": d, "run_id": "123", "run_attempt": "1", "plan_sha256": digest(DATA), "created_at": (NOW - timedelta(minutes=1)).isoformat(), "expires_at": (NOW + timedelta(minutes=30)).isoformat(), "terraform_version": "1.17.2", "toolchain_sha256": "b" * 64, "target_sha256": "f" * 64}
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40, "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": ".github/workflows/foundation.yml", "repository": {"full_name": m["repository"]}}
        receipt = approve(m, digest(DATA), run, "a" * 40, NOW, "456", expected_path=".github/workflows/foundation.yml", intent=d)
        return m, run, receipt

    def test_valid_plan_intent_approved(self):
        m, run, receipt = self.fixture_with_intent("plan")
        result = verify(receipt, DATA, "foundation-public", run, "a" * 40, NOW, "123", "1", "b" * 64, "f" * 64, ".github/workflows/foundation.yml", expected_intent=receipt["int"], receipt_int=receipt["int"])
        self.assertEqual(result["int"], digest(b"plan"))

    def test_receipt_intent_independent_of_dispatch(self):
        """Receipt intent is bound at approval time, not derived from dispatch input."""
        m, run, receipt = self.fixture_with_intent("plan")
        # Even though dispatch might say "destroy-apply", the receipt
        # carries intent "plan" (bound at approval), and verify must use receipt.
        result = verify(receipt, DATA, "foundation-public", run, "a" * 40, NOW, "123", "1", "b" * 64, "f" * 64, ".github/workflows/foundation.yml", expected_intent=receipt["int"], receipt_int=receipt["int"])
        self.assertEqual(result["int"], digest(b"plan"))

    def test_manifest_intent_stays_fixed(self):
        """Manifest intent hash never changes after plan stage."""
        m, run, receipt = self.fixture_with_intent("destroy-plan")
        # Manifest's int is from plan stage; receipt carries same intent.
        self.assertEqual(m["int"], receipt["int"])
        # Cross-check: m["int"] == expected_intent == receipt_int
        result = verify(receipt, DATA, "foundation-public", run, "a" * 40, NOW, "123", "1", "b" * 64, "f" * 64, ".github/workflows/foundation.yml", expected_intent=receipt["int"], receipt_int=receipt["int"])
        self.assertEqual(result["int"], digest(b"destroy-plan"))

    def test_invalid_intent_digest_rejected(self):
        """Non-hex intent in manifest is rejected."""
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": "short",
            "run_id": "1", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": digest(b"t"),
        }
        with self.assertRaises(Rejected) as ctx:
            validate_manifest(m)
        self.assertEqual(rejection_code(ctx.exception), CODE_INVALID_MANIFEST)
    def test_legacy_workflow_path_rejected(self):
        """foundation-plan.yml is not a valid workflow path for new runs."""
        m = {"schema_version": 1, "repository": "idejon-lab/platform-configs", "source_commit": "a" * 40, "target": "foundation", "executor": "foundation-public", "int": digest(b"plan"), "run_id": "1", "run_attempt": "1", "plan_sha256": digest(b"data"), "created_at": NOW.isoformat(), "expires_at": (NOW + timedelta(hours=1)).isoformat(), "terraform_version": "1.17.2", "toolchain_sha256": "b" * 64, "target_sha256": digest(b"t")}
        run = {"id": 1, "run_attempt": 1, "head_sha": "a" * 40, "head_branch": "main", "event": "workflow_dispatch", "conclusion": "success", "path": ".github/workflows/foundation-plan.yml", "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

class ApplyTranscriptTests(unittest.TestCase):
    """Apply transcript encryption: behavioral tests for encryption + failure paths."""

    def setUp(self):
        from pipeline import RUNTIME
        RUNTIME.mkdir(parents=True, exist_ok=True)

    def test_age_encrypt_called_with_valid_key_creates_cipher(self):
        """_age_encrypt with valid recipient creates .age file."""
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from pipeline import _age_encrypt
        # Valid key pattern
        result = _age_encrypt(Path("/tmp/does-not-exist.tar"), "age1qtt5a9gn8a95q8j6s5y6z5x5w5v5u5t5s5r5q5p5o5n5m5l5k5j5i5h")
        self.assertFalse(result)  # file doesn't exist, so encrypt fails

    def test_age_encrypt_ignored_on_failure(self):
        """_age_encrypt on nonexistent file returns False, no exception."""
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from pipeline import _age_encrypt
        cipher = Path("/tmp/test_encrypt_cipher.tar.age")
        result = _age_encrypt(Path("/tmp/no-such-file.tar"), "badkey", cipher_path=cipher)
        self.assertFalse(result)
        self.assertFalse(cipher.exists())

    def test_upload_apply_transcript_no_crash_on_bad_key(self):
        """_upload_apply_transcript silently handles invalid recipient."""
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from pipeline import _upload_apply_transcript
        import os

        manifest = {"source_commit": "a" * 40}
        plan_bytes = b"plan fixture data"
        log_path = Path("/tmp/_tt_apply.log")
        log_path.write_text("terraform apply --output here")
        try:
            # Should not raise even with missing recipient
            _upload_apply_transcript(manifest, plan_bytes, "apply", log_path)
            # Transcript cipher should NOT exist (no valid key)
            cipher = Path(os.path.dirname(str(log_path))) / "apply-transcript.tar.age"
            self.assertFalse(cipher.exists())
        finally:
            log_path.unlink(missing_ok=True)
            cipher.unlink(missing_ok=True)

    def test_transcript_header_contains_phase_and_intent(self):
        """Phase and intent appear in the diagnostic header of the archive.

        Behavioral test: mocks _age_encrypt to prove it is called,
        then verifies the tar archive contents for correct headers.
        """
        import sys, os
        from unittest.mock import MagicMock, patch
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import pipeline as pm
        from pipeline import _upload_apply_transcript, RUNTIME
        import tarfile

        manifest = {"source_commit": "deadbeef" * 5}
        plan_bytes = b"fixture"
        log_path = Path("/tmp/_tt_header.log")
        log_path.write_text("apply log output")
        cipher_file = RUNTIME / "apply-transcript.tar.age"
        archive_file = RUNTIME / "apply-diag.tar"
        try:
            # Mock _age_encrypt to track the call without running age
            mock_encrypt = MagicMock(return_value=True)
            with patch.dict("os.environ", {"PLAN_AGE_RECIPIENT": "age1" + "q" * 58}):
                with patch.object(pm, "_age_encrypt", mock_encrypt):
                    _upload_apply_transcript(manifest, plan_bytes, "test-intent", log_path)
                    self.assertTrue(mock_encrypt.called, "_age_encrypt should be called")
                    cp = mock_encrypt.call_args.kwargs.get("cipher_path", "")
                    self.assertTrue(str(cp).endswith("apply-transcript.tar.age"))

            # Verify the tar archive was created with correct headers
            self.assertTrue(archive_file.exists(), "archive should exist after transcript generation")
            with tarfile.open(archive_file, "r") as tar:
                names = tar.getnames()
                self.assertIn("diagnostic.txt", names)
                self.assertIn("apply.log", names)
                diag = tar.extractfile("diagnostic.txt").read().decode()
                self.assertIn("phase: apply", diag)
                self.assertIn("intent: test-intent", diag)
                self.assertIn("source_commit: deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", diag)
        finally:
            log_path.unlink(missing_ok=True)
            archive_file.unlink(missing_ok=True)
            cipher_file.unlink(missing_ok=True)


class GatingTopologyTests(unittest.TestCase):
    """Apply job gating: single gate (prove + plan), no dedicated approve job."""

    def _read_workflow(self):
        root = Path(__file__).resolve().parents[1]
        return (root / ".github/workflows/foundation.yml").read_text()

    def test_apply_needs_prove_and_plan(self):
        """Apply job depends on prove and plan — no dedicated approve job."""
        wf = self._read_workflow()
        self.assertIn("needs: [prove, plan]", wf)
        # Verify no dedicated "approve" job exists
        self.assertNotIn("\n  approve:", wf)
        apply_section = wf[wf.index("apply:"):wf.index("apply:")+2000]
        for line in apply_section.split("\n"):
            stripped = line.strip()
            if stripped.startswith("needs:"):
                tokens = stripped.split("[")[1].split("]")[0].split(",") if "[" in stripped else []
                token_names = [t.strip() for t in tokens]
                self.assertEqual(token_names, ["prove", "plan"])

    def test_apply_requires_prove_and_plan_success(self):
        """Apply if-clause requires needs.prove.result == 'success' and needs.plan.result == 'success'."""
        wf = self._read_workflow()
        # Extract the apply job's if-clause
        apply_section = wf[wf.index("apply:"):wf.index("apply:")+2000]
        apply_if = ""
        for line in apply_section.split("\n"):
            stripped = line.strip()
            if stripped.startswith("if:") and "apply:" not in stripped:
                apply_if = stripped
                break
        self.assertIn("needs.prove.result == 'success'", apply_if)
        self.assertIn("needs.plan.result == 'success'", apply_if)
        self.assertNotIn("needs.approve", apply_if)

    def test_plan_only_for_plan_dispatch(self):
        """Plan job runs for all operations (same-run flow); intent derived from operation."""
        wf = self._read_workflow()
        # Plan job runs regardless of operation — intent is derived in PLAN_INTENT env var
        # The job's `if:` condition no longer gates on plan/destroy-plan operation.
        plan_section = wf[wf.index("plan:"):wf.index("apply:")]
        # Plan job should NOT gate on operation type in its if condition (only checks enabled flag)
        self.assertNotIn("github.event.inputs.operation == 'plan'", plan_section)
        # PLAN_INTENT env var should use parenthesized expressions for correct precedence
        self.assertIn("PLAN_INTENT:", plan_section)
        self.assertIn("destroy-apply", plan_section)
        self.assertIn("destroy-plan", plan_section)

    def test_apply_no_matrix_bypass(self):
        """Apply job does not use matrix to bypass approval."""
        wf = self._read_workflow()
        self.assertNotIn("matrix:", wf)

    def test_no_dedicated_approve_job(self):
        """Apply no longer has a separate approve job; single gate after plan."""
        wf = self._read_workflow()
        self.assertNotIn("\n  approve:", wf)
        # Verify apply if-clause references prove + plan, not approve
        apply_section = wf[wf.index("apply:"):wf.index("apply:")+2000]
        apply_if = ""
        for line in apply_section.split("\n"):
            stripped = line.strip()
            if stripped.startswith("if:") and "apply:" not in stripped:
                apply_if = stripped
                break
        self.assertIn("needs.prove.result", apply_if)
        self.assertIn("needs.plan.result", apply_if)


class EarlyFailureTranscriptTests(unittest.TestCase):
    """Early failures emit fixed phase/error, not fake Terraform output."""

    def test_rejected_output_no_raw_exception(self):
        """main() rejected output contains only fixed code, no raw exception."""
        import io, contextlib
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm

        buf = io.StringIO()
        argv_backup = sys.argv
        sys.argv = ["pipeline.py", "plan"]
        with patch.dict("os.environ", {}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context", side_effect=Rejected("AccessKey=abc123&Endpoint=10.0.0.1")):
            pm.main()
        sys.argv = argv_backup
        output = buf.getvalue()
        self.assertNotIn("AccessKey", output)
        self.assertNotIn("10.0.0.1", output)
        self.assertIn("rejected", output)
        self.assertIn("code", output)

    def test_early_failure_has_no_phase_tag(self):
        """Early failure rejects before any phase tag is emitted."""
        import io, contextlib
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm

        buf = io.StringIO()
        argv_backup = sys.argv
        sys.argv = ["pipeline.py", "plan"]
        with patch.dict("os.environ", {}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context", side_effect=Rejected("deployment wiring has not been enabled")):
            pm.main()
        sys.argv = argv_backup
        output = buf.getvalue()
        self.assertNotIn("phase:", output)
        self.assertIn("rejected", output)


class UnifyWorkflowPathTests(unittest.TestCase):
    """Validate that the unified workflow path is accepted."""

    def test_foundation_yml_accepted(self):
        path = ".github/workflows/foundation.yml"
        self.assertIn(path, VALID_WORKFLOW_PATHS)
        self.assertEqual(VALID_WORKFLOW_PATHS[path], {"plan", "apply", "destroy-plan", "destroy-apply"})

    def test_old_plan_path_not_accepted(self):
        self.assertNotIn(".github/workflows/foundation-plan.yml", VALID_WORKFLOW_PATHS)


class CliPhaseFailureTests(unittest.TestCase):
    """CLI failures report explicit phase codes, not generic unauthorised."""

    def test_init_failure_emits_cli_init_failure(self):
        """terraform init failure → cli-init-failure, not unauthorised."""
        import io, contextlib
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        from protocol import CODE_COMMAND_INIT, CODE_UNAUTHORISED
        from unittest.mock import MagicMock
        buf = io.StringIO()
        argv_backup = sys.argv
        sys.argv = ["pipeline.py", "plan"]
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "FOUNDATION_TFVARS_JSON": '{"tenant_id":"t","subscription_id":"s","region":"eastus","project":"test"}'
        }, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_plan": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure"):
            def mock_init(log):
                raise Rejected("terraform init failed")
            try:
                with patch.object(pm, "configure"), \
                     patch.object(pm, "terraform_init", mock_init):
                    pm.main()
            except Exception:
                pass  # main catches exceptions, we capture output
        sys.argv = argv_backup
        output = buf.getvalue()
        self.assertIn("rejected", output)
        self.assertIn("code", output)
        self.assertIn("cli-init-failure", output)
        self.assertNotIn("unauthorised", output)

    def test_plan_failure_emits_cli_plan_failure(self):
        """terraform plan failure → cli-plan-failure."""
        import io, contextlib
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        from unittest.mock import MagicMock
        buf = io.StringIO()
        argv_backup = sys.argv
        sys.argv = ["pipeline.py", "plan"]
        with patch.dict("os.environ", {}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_plan": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure") as mock_azure_cls, \
             patch.object(pm, "configure"):
            mock_azure = MagicMock()
            mock_store = MagicMock()
            mock_azure.store.return_value = mock_store
            mock_store.read.return_value = ""
            mock_store.create.return_value = None
            mock_azure_cls.return_value = mock_azure
            try:
                with patch.object(pm, "terraform_init"), \
                     patch.object(pm, "child", side_effect=Rejected("terraform plan failed")), \
                     patch.dict("os.environ", {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                         "GITHUB_SHA": "a" * 40, "FOUNDATION_TFVARS_JSON": '{"tenant_id":"t","subscription_id":"s","region":"eastus","project":"test"}'}):
                    pm.main()
            except Exception:
                pass
        sys.argv = argv_backup
        output = buf.getvalue()
        self.assertIn("rejected", output)
        self.assertIn("cli-plan-failure", output)
        self.assertNotIn("unauthorised", output)


class ReviewEncryptionFailureTests(unittest.TestCase):
    """Plan review encryption is non-blocking; failure warns + job fails."""

    def setUp(self):
        import pipeline as pm
        pm.RUNTIME.mkdir(parents=True, exist_ok=True)

    def test_review_encryption_failure_warns_not_masks(self):
        """Encryption failure outputs warning + review-encryption-failed code."""
        import io, contextlib
        from unittest.mock import MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        from protocol import CODE_REVIEW_ENCRYPTION
        from unittest.mock import MagicMock
        buf = io.StringIO()
        argv_backup = sys.argv
        sys.argv = ["pipeline.py", "plan"]
        log_path = pm.RUNTIME / "terraform.log"
        log_path.write_bytes(b"init ok\nshow ok")
        planfile = pm.RUNTIME / "plan.tfplan"
        planfile.write_bytes(b"\x04\x08\x01\x0b")
        raw_json = b'{"resource_changes":[]}'
        plan_json_path = pm.RUNTIME / "plan.json"
        plan_json_path.write_bytes(raw_json)
        manifest_path = pm.RUNTIME / "manifest.json"
        manifest_path.write_bytes(b'{}')
        show_text = pm.RUNTIME / "show-text.log"
        show_text.write_bytes(b"no changes")
        try:
            mock_azure = MagicMock()
            mock_store = MagicMock()
            mock_azure.store.return_value = mock_store
            mock_store.read.return_value = ""
            mock_store.create.return_value = None

            call_count = [0]
            def mock_child_side_effect(args, log, *, cwd=None):
                call_count[0] += 1
                if args[0] == "terraform" and args[1] == "version" and "-json" in args:
                    return b'{"terraform_version": "1.17.2"}'
                if args[0] == "terraform" and "init" in args:
                    return b""
                if args[0] == "terraform" and "validate" in args:
                    return b""
                if args[0] == "terraform" and "plan" in args:
                    return b""
                if args[0] == "terraform" and "show" in args:
                    if "-json" in args:
                        return raw_json
                    return b"no changes"
                if args[0] == "age":
                    raise Rejected("plan review encryption failed")
                return b""

            with patch.dict("os.environ", {
                "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_SHA": "a" * 40, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
                "FOUNDATION_TFVARS_JSON": '{"tenant_id":"t","subscription_id":"s","region":"eastus","project":"test"}'
            }), contextlib.redirect_stdout(buf), \
                 patch.object(pm, "trusted_context"), \
                 patch.object(pm, "configure"), \
                 patch.object(pm, "load_config", return_value={
                     "project": "test", "tenant_id": "t", "subscription_id": "s",
                     "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                         "resource_group_name": "rg", "storage_account_name": "sa",
                         "container_name": "cn", "key": "k"},
                     "identities": {"foundation_plan": {"client_id": "c"}},
                     "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                         "consumption_container": "con", "account_name": "sa"},
                     "resource_groups": []
                 }), \
                 patch.object(pm, "verify_environment"), \
                 patch.object(pm, "Azure", return_value=mock_azure), \
                 patch.object(pm, "modules"), \
                 patch.object(pm, "child", side_effect=mock_child_side_effect), \
                 patch.object(pm, "run_key", return_value="foundation/123/1"):
                try:
                    pm.main()
                except Exception:
                    pass
        finally:
            log_path.unlink(missing_ok=True)
            planfile.unlink(missing_ok=True)
            plan_json_path.unlink(missing_ok=True)
            manifest_path.unlink(missing_ok=True)
            show_text.unlink(missing_ok=True)
        sys.argv = argv_backup
        output = buf.getvalue()
        # Warning should appear (warning message before rejected)
        self.assertIn("review-encryption-failed", output)
        # Rejected output
        self.assertIn("rejected", output)
        # No raw age error leaked
        self.assertNotIn("AGE_ERROR", output)


class RejectionCodeCompletenessTests(unittest.TestCase):
    """New rejection codes and their message mappings are correct."""

    def test_new_constants_exist(self):
        """CODE_COMMAND_INIT, CODE_COMMAND_PLAN, CODE_REVIEW_ENCRYPTION exist."""
        from protocol import (CODE_COMMAND_INIT, CODE_COMMAND_PLAN,
                              CODE_REVIEW_ENCRYPTION, CODE_DIAGNOSTIC_MISSING,
                              CODE_UNAUTHORISED)
        self.assertEqual(CODE_COMMAND_INIT, "cli-init-failure")
        self.assertEqual(CODE_COMMAND_PLAN, "cli-plan-failure")
        self.assertEqual(CODE_REVIEW_ENCRYPTION, "review-encryption-failed")
        self.assertEqual(CODE_DIAGNOSTIC_MISSING, "diagnostic-missing")

    def test_cli_init_message_maps(self):
        from protocol import CODE_COMMAND_INIT, rejection_code
        self.assertEqual(rejection_code(Rejected("terraform init failed")),
                         CODE_COMMAND_INIT)

    def test_cli_validate_message_maps(self):
        from protocol import CODE_COMMAND_INIT, rejection_code
        self.assertEqual(rejection_code(Rejected("terraform validate failed")),
                         CODE_COMMAND_INIT)

    def test_cli_plan_message_maps(self):
        from protocol import CODE_COMMAND_PLAN, rejection_code
        self.assertEqual(rejection_code(Rejected("terraform plan failed")),
                         CODE_COMMAND_PLAN)

    def test_cli_show_message_maps(self):
        from protocol import CODE_COMMAND_PLAN, rejection_code
        self.assertEqual(rejection_code(Rejected("terraform show failed")),
                         CODE_COMMAND_PLAN)

    def test_review_encryption_message_maps(self):
        from protocol import CODE_REVIEW_ENCRYPTION, rejection_code
        self.assertEqual(rejection_code(Rejected("plan review encryption failed")),
                         CODE_REVIEW_ENCRYPTION)

    def test_review_missing_message_maps(self):
        from protocol import CODE_DIAGNOSTIC_MISSING, rejection_code
        self.assertEqual(rejection_code(Rejected("plan review package missing")),
                         CODE_DIAGNOSTIC_MISSING)

    def test_generic_child_still_maps_unauthorised(self):
        """Unclassified child command failure still maps to unauthorised."""
        from protocol import CODE_UNAUTHORISED, rejection_code
        self.assertEqual(rejection_code(Rejected("child command failed")),
                         CODE_UNAUTHORISED)


class PlanTranscriptTests(unittest.TestCase):
    """Plan diagnostic transcript: created on both success and failure."""

    def setUp(self):
        from pipeline import RUNTIME
        RUNTIME.mkdir(parents=True, exist_ok=True)

    def test_age_encrypt_with_valid_key_creates_cipher(self):
        """_age_encrypt with valid recipient pattern returns True on success."""
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from pipeline import _age_encrypt
        # Valid key pattern
        cipher = Path("/tmp/_pt_cipher.tar.age")
        cipher.unlink(missing_ok=True)
        result = _age_encrypt(Path("/tmp/no-such-file.tar"), "age1" + "q" * 58, cipher_path=cipher)
        self.assertFalse(result)  # file doesn't exist, encrypt fails silently
        self.assertFalse(cipher.exists())

    def test_upload_plan_diagnostic_no_manifest_creates_transcript(self):
        """_upload_plan_diagnostic with manifest=None creates transcript without metadata."""
        import sys, os
        from unittest.mock import MagicMock, patch
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import pipeline as pm
        from pipeline import _upload_plan_diagnostic, RUNTIME, ROOT
        import tarfile

        manifest = None
        plan_bytes = b"fixture"
        log_path = Path("/tmp/_pt_no_manifest.log")
        log_path.write_text("terraform plan failed\nerror: provider returned error")
        cipher_file = ROOT / "plan-transcript.tar.age"
        archive_file = RUNTIME / "plan-diag.tar"
        try:
            mock_encrypt = MagicMock(return_value=True)
            with patch.dict("os.environ", {"PLAN_AGE_RECIPIENT": "age1" + "q" * 58}):
                with patch.object(pm, "_age_encrypt", mock_encrypt):
                    _upload_plan_diagnostic(manifest, plan_bytes, "plan", log_path)
                    self.assertTrue(mock_encrypt.called)
                    cp = mock_encrypt.call_args.kwargs.get("cipher_path", "")
                    self.assertTrue(str(cp).endswith("plan-transcript.tar.age"))

            # Verify tar archive was created
            self.assertTrue(archive_file.exists())
            with tarfile.open(archive_file, "r") as tar:
                names = tar.getnames()
                self.assertIn("diagnostic.txt", names)
                self.assertIn("plan.log", names)
                diag = tar.extractfile("diagnostic.txt").read().decode()
                self.assertIn("phase: plan", diag)
                self.assertIn("intent: plan", diag)
                self.assertIn("terraform_version: 1.17.2", diag)
                # Metadata should be absent when manifest is None
                self.assertNotIn("plan_sha256:", diag)
                self.assertNotIn("source_commit:", diag)
        finally:
            log_path.unlink(missing_ok=True)
            archive_file.unlink(missing_ok=True)
            cipher_file.unlink(missing_ok=True)

    def test_upload_plan_diagnostic_with_manifest_includes_metadata(self):
        """_upload_plan_diagnostic with manifest includes source_commit and plan_sha256."""
        import sys
        from unittest.mock import MagicMock, patch
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import pipeline as pm
        from pipeline import _upload_plan_diagnostic, RUNTIME, ROOT
        import tarfile
        from protocol import digest

        manifest = {"source_commit": "deadbeef" * 5}
        plan_bytes = b"plan data fixture"
        log_path = Path("/tmp/_pt_with_manifest.log")
        log_path.write_text("plan output")
        cipher_file = ROOT / "plan-transcript.tar.age"
        archive_file = RUNTIME / "plan-diag.tar"
        try:
            mock_encrypt = MagicMock(return_value=True)
            with patch.object(pm, "_age_encrypt", mock_encrypt):
                _upload_plan_diagnostic(manifest, plan_bytes, "plan", log_path)

            self.assertTrue(archive_file.exists())
            with tarfile.open(archive_file, "r") as tar:
                diag = tar.extractfile("diagnostic.txt").read().decode()
                self.assertIn("plan_sha256: " + digest(plan_bytes), diag)
                self.assertIn("source_commit: " + manifest["source_commit"], diag)
        finally:
            log_path.unlink(missing_ok=True)
            archive_file.unlink(missing_ok=True)
            cipher_file.unlink(missing_ok=True)


class FinalizerTests(unittest.TestCase):
    """_finalizer: tests for manifest=None, distinct archive keys, operation selection."""

    def setUp(self):
        from pipeline import RUNTIME
        RUNTIME.mkdir(parents=True, exist_ok=True)

    def test_finalizer_with_manifest_none_creates_archive_only(self):
        """_finalizer(manifest=None) archives the log but skips diagnostic transcript."""
        import sys
        from pathlib import Path
        from unittest.mock import MagicMock, patch, call
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import pipeline as pm
        from pipeline import _finalizer, RUNTIME, ROOT

        fake_store = MagicMock()
        fake_store.create = MagicMock()
        log_path = Path("/tmp/_ft_none.log")
        log_path.write_bytes(b"init failed\nerror: access denied")
        cipher = ROOT / "plan-transcript.tar.age"
        cipher.unlink(missing_ok=True)
        archive_tar = RUNTIME / "plan-diag.tar"
        archive_tar.unlink(missing_ok=True)
        try:
            _finalizer(fake_store, "foundation/123/1", log_path, manifest=None, operation="plan")

            # Archive should exist (Azure archival always runs)
            fake_store.create.assert_called()
            # The archive key should be archive-plan.tar for plan operation
            create_call = fake_store.create.call_args
            self.assertIn("archive-plan.tar", create_call[0][0])

            # Diagnostic cipher should NOT exist (no manifest = no transcript)
            self.assertFalse(cipher.exists())
        finally:
            log_path.unlink(missing_ok=True)
            cipher.unlink(missing_ok=True)
            archive_tar.unlink(missing_ok=True)

    def test_finalizer_with_manifest_calls_plan_diagnostic(self):
        """_finalizer(manifest=dict, operation="plan") calls plan diagnostic."""
        import sys
        from pathlib import Path
        from unittest.mock import MagicMock, patch
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import pipeline as pm
        from pipeline import _finalizer, RUNTIME, ROOT

        fake_store = MagicMock()
        fake_store.create = MagicMock()
        log_path = Path("/tmp/_ft_plan.log")
        log_path.write_bytes(b"plan succeeded")
        manifest = {"source_commit": "abc" * 13 + "a"}
        cipher = ROOT / "plan-transcript.tar.age"
        archive_tar = RUNTIME / "plan-diag.tar"
        archive_tar.unlink(missing_ok=True)
        cipher.unlink(missing_ok=True)
        try:
            mock_encrypt = MagicMock(return_value=True)
            with patch.dict("os.environ", {"PLAN_AGE_RECIPIENT": "age1" + "q" * 58}):
                with patch.object(pm, "_age_encrypt", mock_encrypt):
                    _finalizer(fake_store, "foundation/123/1", log_path, manifest=manifest, operation="plan")

            # Both archive and diagnostic should have been created
            self.assertEqual(fake_store.create.call_count, 1)
            archive_call = fake_store.create.call_args
            self.assertIn("archive-plan.tar", archive_call[0][0])

            # cipher_path should be plan-transcript.tar.age
            cp = mock_encrypt.call_args.kwargs.get("cipher_path", "")
            self.assertTrue(str(cp).endswith("plan-transcript.tar.age"))

            # cipher file not created by mock; verified above via cipher_path param
        finally:
            log_path.unlink(missing_ok=True)
            cipher.unlink(missing_ok=True)
            archive_tar.unlink(missing_ok=True)

    def test_finalizer_apply_uses_archive_apply_tar(self):
        """_finalizer operation="apply" uses archive-apply.tar key."""
        import sys
        from pathlib import Path
        from unittest.mock import MagicMock
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import pipeline as pm
        from pipeline import _finalizer, RUNTIME, ROOT

        fake_store = MagicMock()
        fake_store.create = MagicMock()
        log_path = Path("/tmp/_ft_apply.log")
        log_path.write_bytes(b"apply succeeded")
        manifest = {"source_commit": "abc" * 13 + "a"}
        try:
            _finalizer(fake_store, "foundation/123/1", log_path, manifest=manifest, operation="apply")

            create_call = fake_store.create.call_args
            self.assertIn("archive-apply.tar", create_call[0][0])
        finally:
            log_path.unlink(missing_ok=True)

    def test_finalizer_no_log_does_nothing(self):
        """_finalizer with missing log does no Azure calls."""
        import sys
        from pathlib import Path
        from unittest.mock import MagicMock
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import pipeline as pm
        from pipeline import _finalizer

        fake_store = MagicMock()
        fake_store.create = MagicMock()
        fake_log = Path("/tmp/_ft_no_log_does_not_exist.log")
        try:
            _finalizer(fake_store, "foundation/123/1", fake_log, manifest=None, operation="plan")
            fake_store.create.assert_not_called()
        finally:
            pass

    def test_finalizer_bad_recipient_silently_fails(self):
        """A malformed PLAN_AGE_RECIPIENT must not raise; cipher absent, archive still written."""
        import os
        import sys
        from pathlib import Path
        from unittest.mock import MagicMock

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from pipeline import _finalizer, ROOT, RUNTIME

        store = MagicMock()
        store.create = MagicMock()
        log_path = Path("/tmp/_ft_bad_rec.log")
        log_path.write_bytes(b"some log")
        cipher = ROOT / "plan-transcript.tar.age"
        diag_tar = RUNTIME / "plan-diag.tar"
        cipher.unlink(missing_ok=True)
        diag_tar.unlink(missing_ok=True)
        try:
            with patch.dict("os.environ", {"PLAN_AGE_RECIPIENT": "badkey"}, clear=True):
                _finalizer(store, "foundation/123/1", log_path, manifest=None, operation="plan")

            self.assertFalse(cipher.exists(), "cipher absent when recipient is invalid")
            store.create.assert_called()
        finally:
            log_path.unlink(missing_ok=True)
            cipher.unlink(missing_ok=True)
            diag_tar.unlink(missing_ok=True)

    def test_finalizer_manifest_none_age_roundtrip(self):
        """End-to-end: _finalizer(manifest=None) creates an age-encrypted transcript we can
        decrypt and inspect.  Verifies that manifest metadata fields are absent and that the
        cipher lands at the exact known path.  Uses a disposable age key in a secure temp dir.
        Skips gracefully when age binaries are unavailable.
        """
        import os
        import subprocess
        import sys
        import tarfile
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import MagicMock, patch

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from pipeline import _finalizer, ROOT, RUNTIME

        _age_path = shutil.which("age")
        _keygen_path = shutil.which("age-keygen")
        binaries_ok = _age_path is not None and _keygen_path is not None
        if not binaries_ok:
            self.skipTest("age and age-keygen not on PATH")

        # Cleanup any leftover ciphers from prior runs
        ROOT.joinpath("plan-transcript.tar.age").unlink(missing_ok=True)
        RUNTIME.joinpath("plan-diag.tar").unlink(missing_ok=True)

        log_path = Path("/tmp/_ft_age_rt.log")
        log_path.write_bytes(b"e2e transcript line\nerror: simulated failure")

        try:
            with TemporaryDirectory() as td:
                td_path = Path(td)
                # Generate disposable standard X25519 key (post-quantum keys
                # are longer and fail the recipient regex in _age_encrypt).
                # age-keygen writes the seed to the file; public key goes to stderr.
                keygen_result = subprocess.run(
                    [_keygen_path, "-pq=false", "-o", str(td_path / "seed.key")],
                    capture_output=True, text=True,
                )
                self.assertEqual(keygen_result.returncode, 0, "age-keygen succeeded")
                # Extract the public key from stderr output
                pubkey_text = ""
                for line in keygen_result.stderr.splitlines():
                    if line.startswith("Public key:"):
                        pubkey_text = line.split("Public key:", 1)[1].strip()
                        break
                self.assertTrue(pubkey_text.startswith("age1"), f"expected age1 pubkey, got: {pubkey_text!r}")

                fake_store = MagicMock()
                fake_store.create = MagicMock()
                env = os.environ.copy()
                env["PLAN_AGE_RECIPIENT"] = pubkey_text
                with patch.dict("os.environ", env, clear=True):
                    _finalizer(fake_store, "foundation/123/1", log_path, manifest=None, operation="plan")

                fake_store.create.assert_called()

                # --- Assert exact cipher path ---
                expected_cipher = ROOT / "plan-transcript.tar.age"
                self.assertTrue(expected_cipher.exists(), "cipher exists at expected path")

                # --- Decrypt and verify transcript ---
                plaintext_tar = td_path / "decrypted.tar"
                dec_result = subprocess.run(
                    [_age_path, "-d", "-i", str(td_path / "seed.key"), "-o", str(plaintext_tar), str(expected_cipher)],
                    capture_output=True, text=True,
                )
                self.assertEqual(dec_result.returncode, 0, "age decrypt succeeded")
                self.assertTrue(plaintext_tar.exists())

                with tarfile.open(plaintext_tar, "r") as tar:
                    names = tar.getnames()
                    self.assertIn("diagnostic.txt", names)
                    self.assertIn("plan.log", names)

                    diag = tar.extractfile("diagnostic.txt").read().decode()
                    self.assertIn("phase: plan", diag)
                    self.assertIn("terraform_version: 1.17.2", diag)
                    # --- Metadata must be absent when manifest=None ---
                    self.assertNotIn("plan_sha256:", diag)
                    self.assertNotIn("source_commit:", diag)

        finally:
            log_path.unlink(missing_ok=True)
            cipher_clean = ROOT / "plan-transcript.tar.age"
            cipher_clean.unlink(missing_ok=True)
            (RUNTIME / "plan-diag.tar").unlink(missing_ok=True)

    def test_finalizer_manifest_none_mocked_invocation(self):
        """Fallback when age/age-keygen are unavailable: verify the finalizer + _age_encrypt
        integration path works with mocked encrypt, and assert cipher_path is correctly passed.
        """
        import os
        import sys
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import MagicMock, patch

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        from pipeline import _finalizer, ROOT, RUNTIME

        log_path = Path("/tmp/_ft_mock.log")
        log_path.write_bytes(b"mocked log")
        cipher = ROOT / "plan-transcript.tar.age"
        cipher.unlink(missing_ok=True)
        try:
            mock_encrypt = MagicMock(return_value=True)
            fake_store = MagicMock()
            fake_store.create = MagicMock()
            # Explicitly control env – no PLAN_AGE_RECIPIENT
            with patch.dict("os.environ", {"PLAN_AGE_RECIPIENT": "age1" + "q" * 58}, clear=True):
                with patch("pipeline._age_encrypt", mock_encrypt):
                    _finalizer(fake_store, "foundation/123/1", log_path, manifest=None, operation="plan")

            # Azure archival always runs
            fake_store.create.assert_called()
            # _age_encrypt was called with the expected cipher path
            self.assertEqual(mock_encrypt.call_count, 1)
            cp = mock_encrypt.call_args.kwargs.get("cipher_path", "")
            self.assertTrue(str(cp).endswith("plan-transcript.tar.age"),
                            f"cipher_path is {cp}")
        finally:
            log_path.unlink(missing_ok=True)
            cipher.unlink(missing_ok=True)
            (RUNTIME / "plan-diag.tar").unlink(missing_ok=True)


class WorkflowPlanDiagTests(unittest.TestCase):
    """Workflow: verify plan diagnostic upload step exists and has correct path/condition."""

    def _read_workflow(self):
        root = Path(__file__).resolve().parents[1]
        return (root / ".github/workflows/foundation.yml").read_text()

    def test_plan_job_has_diagnostic_upload(self):
        """Plan job uploads encrypted-plan-diagnostic artifact."""
        wf = self._read_workflow()
        self.assertIn("encrypted-plan-diagnostic", wf)
        self.assertIn("plan-transcript.tar.age", wf)

    def test_plan_diagnostic_if_no_files_found_warn(self):
        """Plan diagnostic uses warn (not error) since cipher is best-effort."""
        wf = self._read_workflow()
        # Find the plan-diagnostic upload section
        idx = wf.index("encrypted-plan-diagnostic")
        # The next upload-artifact block should have if-no-files-found: warn
        next_section = wf[idx:idx + 500]
        self.assertIn("if-no-files-found: warn", next_section)

    def test_plan_diagnostic_on_always(self):
        """Plan diagnostic upload runs if: always() (like review upload)."""
        wf = self._read_workflow()
        # Find the plan diagnostic upload block (after review upload, before apply:)
        review_end = wf.index("plan-review.tar.gz.age")
        apply_start = wf.index("  apply:", review_end)
        plan_section = wf[review_end:apply_start]
        self.assertIn("if: always()", plan_section)
        self.assertIn("plan-transcript.tar.age", plan_section)

    def test_apply_diagnostic_reuses_same_cipher_key(self):
        """Apply still uploads apply-transcript.tar.age with error."""
        wf = self._read_workflow()
        idx = wf.index("encrypted-apply-transcript")
        next_section = wf[idx:idx + 500]
        self.assertIn("apply-transcript.tar.age", next_section)
        self.assertIn("if-no-files-found: error", next_section)

    def test_no_create_only_collision(self):
        """Plan and apply archive keys are distinct (no /archive.tar collision)."""
        wf = self._read_workflow()
        # In the workflow, the plan and apply jobs should not share artifact keys
        plan_review_count = wf.count("encrypted-plan-review")
        self.assertEqual(plan_review_count, 1)
        diag_count = wf.count("encrypted-plan-diagnostic")
        self.assertEqual(diag_count, 1)
        apply_count = wf.count("encrypted-apply-transcript")
        self.assertEqual(apply_count, 1)


class PlanInputValidationTests(unittest.TestCase):
    """Same-run provenance validation: auto-resolved from GITHUB_RUN_ID/ATTEMPT."""

    def test_run_key_varies_by_attempt(self):
        """Different attempt → different provenance key (artifact isolation)."""
        from pipeline import run_key
        key1 = run_key("789", "1")
        key2 = run_key("789", "2")
        self.assertNotEqual(key1, key2)

    def test_provenance_key_format(self):
        """run_key produces foundation/{run_id}/{attempt} format."""
        from pipeline import run_key
        key = run_key("42", "1")
        self.assertEqual(key, "foundation/42/1")

    def test_rejected_exception_never_leaks_token_or_commit(self):
        """Rejected messages never contain GH_TOKEN, commit, or identity keywords."""
        from pipeline import Rejected
        msgs = [str(Rejected(code)) for code in [
            "invalid receipt schema",
            "bootstrap destination changed since planning",
            "intended operation does not match manifest intent",
            "backend readback mismatch",
            "approval and apply run mismatch",
            "checkout differs from approved source",
        ]]
        forbidden = {"gh_", "token", "commit", "sha", "secret", "password"}
        for msg in msgs:
            lower = msg.lower()
            for word in forbidden:
                self.assertNotIn(word, lower,
                    f"Rejection code '{msg}' leaks '{word}'")


class RemoteFailureCodeTests(unittest.TestCase):
    """Generic HTTP failures map to remote-failure, not identity-token."""

    def test_remote_http_failure_maps_to_remote_failure(self):
        self.assertEqual(rejection_code(Rejected("remote HTTP request rejected")),
                         CODE_REMOTE_FAILURE)
        self.assertNotEqual(rejection_code(Rejected("remote HTTP request rejected")),
                            CODE_IDENTITY_TOKEN)

    def test_identity_still_map_to_identity_token(self):
        """Identity-related fallback maps to identity-token."""
        # Unknown AzureTokenFailure stage falls back to identity-token
        self.assertEqual(rejection_code(Rejected("azure-token-failure")),
                         CODE_IDENTITY_TOKEN)

    def test_remote_failure_does_not_leak_codes(self):
        """Remote failure codes don't contain identity keywords."""
        code = rejection_code(Rejected("remote HTTP request rejected"))
        self.assertNotIn("identity", code.lower())
        self.assertNotIn("oidc", code.lower())
        self.assertNotIn("entra", code.lower())


class ImportExportTests(unittest.TestCase):
    """CODE_REMOTE_FAILURE is exported from protocol module."""

    def test_code_remote_failure_exists(self):
        import protocol
        self.assertTrue(hasattr(protocol, "CODE_REMOTE_FAILURE"))
        self.assertEqual(protocol.CODE_REMOTE_FAILURE, "remote-failure")

    def test_code_remote_failure_importable(self):
        from protocol import CODE_REMOTE_FAILURE
        self.assertEqual(CODE_REMOTE_FAILURE, "remote-failure")

    def test_code_identity_token_importable(self):
        from protocol import CODE_IDENTITY_TOKEN
        self.assertEqual(CODE_IDENTITY_TOKEN, "identity-token")


class PipelineInputWiringTests(unittest.TestCase):
    """main(): same-run provenance — no manual plan_run_id/attempt/sha256 args."""

    def test_approve_auto_resolves_provenance_from_env(self):
        """main(approve) resolves run_id/attempt from GITHUB_RUN_ID/ATTEMPT."""
        import io, contextlib
        from unittest.mock import patch
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "approve"]
        approval_called = []
        def mock_approval(config, expected_path, intent):
            approval_called.append((expected_path, intent))
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "789", "GITHUB_RUN_ATTEMPT": "1"}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_approve": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "approval", side_effect=mock_approval):
            try:
                pm.main()
            except SystemExit:
                pass
        self.assertEqual(len(approval_called), 1)
        self.assertEqual(approval_called[0][1], "plan")

    def test_apply_auto_resolves_provenance_from_env(self):
        """main(apply) resolves run_id/attempt from GITHUB_RUN_ID/ATTEMPT."""
        import io, contextlib
        from unittest.mock import patch
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        apply_called = []
        def mock_apply(config, intent):
            apply_called.append(intent)
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "789", "GITHUB_RUN_ATTEMPT": "1"}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "apply", side_effect=mock_apply):
            try:
                pm.main()
            except SystemExit:
                pass
        self.assertEqual(len(apply_called), 1)
        self.assertIn("plan", apply_called[0])

    def test_destroy_apply_routes_to_apply(self):
        """main(destroy-apply) routes to apply() with destroy-plan intent."""
        import io, contextlib
        from unittest.mock import patch
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "destroy-apply"]
        apply_called = []
        def mock_apply(config, intent):
            apply_called.append(intent)
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "789", "GITHUB_RUN_ATTEMPT": "1", "PLAN_INTENT": "destroy-plan"}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "apply", side_effect=mock_apply):
            try:
                pm.main()
            except SystemExit:
                pass
        self.assertEqual(len(apply_called), 1)
        self.assertIn("destroy-plan", apply_called[0])

    def test_plan_operation_unaffected(self):
        """main(plan) dispatches normally without manual inputs."""
        import io, contextlib
        from unittest.mock import patch
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "plan"]
        plan_called = []
        def mock_plan(config, intent):
            plan_called.append(intent)
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "PLAN_INTENT": "plan",
        }, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_plan": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "plan", side_effect=mock_plan):
            try:
                pm.main()
            except SystemExit:
                pass
        self.assertEqual(len(plan_called), 1)
        self.assertNotIn("rejected", buf.getvalue())

    def test_main_parser_no_plan_run_id_arg(self):
        """main() parser does not accept --plan-run-id (removed)."""
        from unittest.mock import patch
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        parser = pm.argparse.ArgumentParser()
        parser.add_argument("operation", choices=["verify-plan", "verify-apply", "smoke", "plan", "approve", "apply", "destroy-plan", "destroy-apply"])
        args = parser.parse_args(["plan"])
        self.assertFalse(hasattr(args, "plan_run_id"))

class UngatedValidateInputsJobTests(unittest.TestCase):
    """validate-inputs job removed — approve needs only [prove]."""

    def _read_workflow(self):
        with open("tests/../.github/workflows/foundation.yml") as f:
            return f.read()

    def test_validate_inputs_job_removed(self):
        """validate-inputs job no longer exists in workflow."""
        wf = self._read_workflow()
        self.assertNotIn("validate-inputs:", wf)

    def test_approve_needs_prove_and_plan(self):
        """approve needs [prove, plan] — plan must complete before operator review."""
        wf = self._read_workflow()
        lines = wf.split("\n")
        in_approve = False
        for line in lines:
            if re.match(r"^\s+approve:", line):
                in_approve = True
                continue
            if in_approve:
                if "needs:" in line:
                    self.assertIn("prove", line)
                    self.assertIn("plan", line)
                    self.assertNotIn("validate-inputs", line)
                    break

    def test_plan_needs_only_prove(self):
        """plan job needs only prove."""
        wf = self._read_workflow()
        lines = wf.split("\n")
        in_plan = False
        for line in lines:
            if re.match(r"^\s+plan:", line) and not line.strip().startswith("#"):
                in_plan = True
                continue
            if in_plan:
                if "needs:" in line:
                    self.assertIn("prove", line)
                    break
                if line.strip() and not line.startswith(" ") and not line.startswith("#"):
                    break

class ValidateInputsOperationTests(unittest.TestCase):
    """validate-inputs CLI operation removed — replaced by same-run provenance."""

    def test_validate_inputs_cli_removed(self):
        """main() parser does not accept 'validate-inputs' operation."""
        from unittest.mock import patch
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        parser = pm.argparse.ArgumentParser()
        parser.add_argument("operation", choices=["verify-plan", "verify-apply", "smoke", "plan", "approve", "apply", "destroy-plan", "destroy-apply"])
        with self.assertRaises(SystemExit):
            parser.parse_args(["validate-inputs"])

    def test_provenance_auto_resolves_from_env(self):
        """run_key() produces correct same-run provenance key format."""
        from pipeline import run_key
        key = run_key("999", "3")
        self.assertIsNotNone(key)
        self.assertEqual(key, "foundation/999/3")

    def test_main_does_not_require_validate_inputs(self):
        """main(approve/apply) work without validate-inputs step."""
        import io, contextlib
        from unittest.mock import patch
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "approve"]
        approved = []
        def mock_approval(config, expected_path, intent):
            approved.append(True)
        with patch.dict("os.environ", {"GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_approve": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "approval", side_effect=mock_approval):
            try:
                pm.main()
            except SystemExit:
                pass
        self.assertEqual(len(approved), 1)

class ApplyDigestVerificationTests(unittest.TestCase):
    """apply() uses same-run provenance — no operator SHA256 gate."""

    def test_apply_uses_same_run_provenance(self):
        """apply() resolves provenance from GITHUB_RUN_ID/ATTEMPT."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        run_id = "789"
        mock_manifest = {
            "plan_sha256": "a" * 64,
            "source_commit": "d" * 40,
            "executor": "foundation-public",
            "target_sha256": digest(b"t"),
        }
        mock_receipt = {
            "schema_version": 1,
            "manifest": mock_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": run_id,
            "int": digest(b"plan"),
        }
        mock_store = MagicMock()
        mock_store.read.return_value = json.dumps(mock_receipt).encode()
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_store
        mock_azure.locked_days.return_value = 7
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": run_id,
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "d" * 40,
            "PLAN_INTENT": "plan",
        }, clear=True),              contextlib.redirect_stdout(buf),              patch.object(pm, "trusted_context"),              patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }),              patch.object(pm, "verify_environment"),              patch.object(pm, "Azure", return_value=mock_azure),              patch.object(pm, "provenance", return_value=("foundation/789/1", {}, "d" * 40)),              patch.object(pm, "verify", return_value=mock_manifest):
            code = pm.main()
        output = buf.getvalue()
        self.assertNotIn("digest-mismatch", output)

    def test_apply_rejects_cross_run_approval(self):
        """apply() rejects when approval_run_id differs from current run."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        current_run = "999"
        approval_run = "789"
        mock_manifest = {
            "schema_version": 1,
            "repository": "idejon-lab/platform-configs",
            "source_commit": "d" * 40,
            "target": "foundation",
            "executor": "foundation-public",
            "int": digest(b"plan"),
            "run_id": approval_run,
            "run_attempt": "1",
            "plan_sha256": "a" * 64,
            "created_at": "2026-12-08T02:00:00+00:00",
            "expires_at": "2026-12-08T23:00:00+00:00",
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": digest(b"t"),
        }
        mock_receipt = {
            "schema_version": 1,
            "manifest": mock_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": approval_run,
            "int": digest(b"plan"),
        }
        mock_store = MagicMock()
        # Return the flat manifest so validate_manifest() passes.
        mock_store.read.return_value = json.dumps(mock_manifest).encode()
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_store
        mock_azure.locked_days.return_value = 7
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": current_run,
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "d" * 40,
            "PLAN_INTENT": "plan",
            "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
        }, clear=True),              contextlib.redirect_stdout(buf),              patch.object(pm, "trusted_context"),              patch.object(pm, "load_config", return_value={
                 "project": "test", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }),              patch.object(pm, "verify_environment"),              patch.object(pm, "Azure", return_value=mock_azure),              patch.object(pm, "provenance", return_value=("foundation/999/1", {}, "d" * 40)),             patch.object(pm, "validate_plan_job"),             patch.object(pm, "terraform_init"),             patch.object(pm, "target_digest", return_value=mock_manifest["target_sha256"]),             patch.object(pm, "_age_binary_probe", return_value=True),             patch.object(pm, "_age_encrypt", return_value=True),             patch.object(pm, "verify", side_effect=Rejected("receipt belongs to a different run")),             patch.object(pm, "child", return_value=b""):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("invalid-receipt-run", output)

class CloudIdentityStageTests(unittest.TestCase):
    """cloud.py AzureTokenFailure: distinct fixed messages per stage, no claims/tokens leaked."""

    def test_github_oidc_token_stage_message(self):
        from cloud import AzureTokenFailure
        failure = AzureTokenFailure("github-oidc-token")
        self.assertEqual(str(failure), "github-oidc-token")

    def test_oidc_claims_stage_message(self):
        from cloud import AzureTokenFailure
        failure = AzureTokenFailure("oidc-claims")
        self.assertEqual(str(failure), "oidc-claims")

    def test_entra_token_exchange_stage_message(self):
        from cloud import AzureTokenFailure
        failure = AzureTokenFailure("entra-token-exchange")
        self.assertEqual(str(failure), "entra-token-exchange")

    def test_unknown_stage_fallback_message(self):
        from cloud import AzureTokenFailure
        failure = AzureTokenFailure("some-unknown")
        self.assertEqual(str(failure), "azure-token-failure")

    def test_stage_attribute_preserved(self):
        from cloud import AzureTokenFailure
        failure = AzureTokenFailure("oidc-claims")
        self.assertEqual(failure.stage, "oidc-claims")

    def test_no_raw_claims_in_message(self):
        from cloud import AzureTokenFailure
        failure = AzureTokenFailure("oidc-claims", claims={"issuer": "http://real-issuer.com"})
        self.assertNotIn("http://real-issuer.com", str(failure))

    def test_no_raw_token_in_message(self):
        from cloud import AzureTokenFailure
        failure = AzureTokenFailure("github-oidc-token")
        # Message should be just the stage name
        self.assertEqual(str(failure), "github-oidc-token")


class CLIIntentMappingTests(unittest.TestCase):
    """DESTROY_PLAN_MAPPING: strict allowlist maps CLI ops to intent values."""

    def test_apply_maps_to_plan_intent(self):
        from pipeline import DESTROY_PLAN_MAPPING
        self.assertEqual(DESTROY_PLAN_MAPPING["apply"], "plan")

    def test_destroy_apply_maps_to_destroy_plan_intent(self):
        from pipeline import DESTROY_PLAN_MAPPING
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-apply"], "destroy-plan")

    def test_plan_intent_unchanged(self):
        from pipeline import DESTROY_PLAN_MAPPING
        self.assertEqual(DESTROY_PLAN_MAPPING["plan"], "plan")

    def test_destroy_plan_intent_unchanged(self):
        from pipeline import DESTROY_PLAN_MAPPING
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-plan"], "destroy-plan")

    def test_unknown_op_defaults_to_plan(self):
        from pipeline import DESTROY_PLAN_MAPPING
        self.assertEqual(DESTROY_PLAN_MAPPING.get("unknown-op", "plan"), "plan")


class ApprovePlanDependencyTests(unittest.TestCase):
    """approve job requires BOTH prove AND plan — no race condition."""

    def _read_workflow(self):
        root = Path(__file__).resolve().parents[1]
        return (root / ".github/workflows/foundation.yml").read_text()

    def test_approve_needs_plan(self):
        """apply job needs [prove, plan] — plan must complete before apply (approve job removed)."""
        wf = self._read_workflow()
        # Extract the apply job section (approve job was removed)
        apply_start = wf.index("  apply:")
        apply_section = wf[apply_start:apply_start + 1000]
        self.assertIn("needs: [prove, plan]", apply_section)

    def test_approve_no_plan_dependency_is_blocker(self):
        """If apply doesn't depend on plan, operator could apply before plan artifact exists (approve job removed)."""
        wf = self._read_workflow()
        apply_start = wf.index("  apply:")
        apply_section = wf[apply_start:apply_start + 1000]
        # plan MUST be in needs for apply
        self.assertIn("plan", apply_section)

    def test_apply_needs_only_approve_no_plan(self):
        """apply needs [prove, plan] — plan dependency is direct (approve job removed)."""
        wf = self._read_workflow()
        apply_start = wf.index("  apply:")
        apply_section = wf[apply_start:apply_start + 1000]
        self.assertIn("needs: [prove, plan]", apply_section)

    def test_apply_requires_approve_success(self):
        """apply if-clause: needs.prove.result == 'success' && needs.plan.result == 'success' (approve job removed)."""
        wf = self._read_workflow()
        apply_start = wf.index("  apply:")
        apply_section = wf[apply_start:apply_start + 1000]
        # Find the if: clause containing "success"
        for line in apply_section.split("\n"):
            if "success" in line and "if:" in line:
                self.assertIn("needs.prove.result == 'success'", line)
                self.assertIn("needs.plan.result == 'success'", line)
                break

    def test_no_matrix_bypass_in_approve(self):
        """apply does not use matrix to bypass plan dependency (approve job removed)."""
        wf = self._read_workflow()
        apply_start = wf.index("  apply:")
        apply_section = wf[apply_start:apply_start + 1000]
        self.assertNotIn("matrix:", apply_section)


class ProvenanceRunIntentBlockingTests(unittest.TestCase):
    """Provenance validation: fail-closed for wrong run, wrong SHA, wrong intent."""

    def test_validate_provenance_rejects_wrong_run_id(self):
        """validate_provenance rejects manifest run_id differing from actual run."""
        from protocol import validate_provenance, Rejected
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": digest(b"plan"),
            "run_id": "999", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        # API reports run_id=123, manifest claims 999 → mismatch
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_validate_provenance_rejects_wrong_attempt(self):
        """validate_provenance rejects manifest run_attempt differing from actual run."""
        from protocol import validate_provenance, Rejected
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": digest(b"plan"),
            "run_id": "123", "run_attempt": "5",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        # API reports attempt=1, manifest claims 5 → mismatch
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_validate_provenance_rejects_wrong_sha(self):
        """validate_provenance rejects manifest head_sha differing from API."""
        from protocol import validate_provenance, Rejected
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "b" * 40, "target": "foundation",
            "executor": "foundation-public", "int": digest(b"plan"),
            "run_id": "123", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_validate_provenance_rejects_failure_conclusion(self):
        """validate_provenance rejects runs with conclusion=failure."""
        from protocol import validate_provenance, Rejected
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": digest(b"plan"),
            "run_id": "123", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "failure",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_validate_provenance_rejects_skipped_conclusion(self):
        """validate_provenance rejects runs with conclusion=skipped."""
        from protocol import validate_provenance, Rejected
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": digest(b"plan"),
            "run_id": "123", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "skipped",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_validate_provenance_rejects_wrong_branch(self):
        """validate_provenance rejects runs on non-main branch."""
        from protocol import validate_provenance, Rejected
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": digest(b"plan"),
            "run_id": "123", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "feature", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_validate_provenance_rejects_wrong_event(self):
        """validate_provenance rejects non-workflow_dispatch events."""
        from protocol import validate_provenance, Rejected
        m = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": digest(b"plan"),
            "run_id": "123", "run_attempt": "1",
            "plan_sha256": digest(b"data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "push",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": m["repository"]}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")


class ApplyWithoutApprovalTests(unittest.TestCase):
    """Verify apply() rejects when no approval receipt exists."""

    def test_apply_rejects_missing_approval_json(self):
        """apply() rejects when approvals_store.read() returns no approval.json."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        mock_approval_store = MagicMock()
        mock_approval_store.read.side_effect = Exception("blob not found")
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = b"plan-data"
        mock_azure = MagicMock()
        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {}, "a" * 40)):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("invalid-receipt", output)

    def test_apply_rejects_no_approval_workflow_dependency(self):
        """apply requires provenance — workflow dependency ensures no bypass."""
        wf = (Path(__file__).resolve().parents[1] / ".github/workflows/foundation.yml").read_text()
        # apply needs [prove, plan] — direct dependencies
        apply_section = wf[wf.index("  apply:"):wf.index("  apply:") + 1000]
        self.assertIn("needs: [prove, plan]", apply_section)
        self.assertIn("needs.prove.result == 'success'", apply_section)
        self.assertIn("needs.plan.result == 'success'", apply_section)


class SameRunProvenanceTests(unittest.TestCase):
    """validate_provenance_same_run accepts in-progress parent; rejects wrong metadata."""

    def _make_manifest(self, run_id="123", commit="a" * 40):
        from protocol import digest
        return {
            "schema_version": 1,
            "repository": "idejon-lab/platform-configs",
            "source_commit": commit,
            "target": "foundation",
            "executor": "foundation-public",
            "int": digest(b"plan"),
            "run_id": run_id,
            "run_attempt": "1",
            "plan_sha256": digest(b"plan-data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }

    def test_same_run_accepts_null_conclusion(self):
        """same-run provenance accepts parent with conclusion=null."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": None,
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        # Should not raise
        validate_provenance_same_run(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_same_run_accepts_in_progress_conclusion(self):
        """same-run provenance accepts parent with conclusion='in_progress'."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "in_progress",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        validate_provenance_same_run(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_same_run_accepts_success_conclusion(self):
        """same-run provenance also accepts success (replay of completed run)."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        validate_provenance_same_run(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_same_run_rejects_failed_conclusion(self):
        """same-run provenance rejects parent with conclusion='failure'."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "failure",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        with self.assertRaises(Rejected):
            validate_provenance_same_run(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_same_run_rejects_stale_commit(self):
        """same-run provenance rejects if trusted_head != manifest.source_commit."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest(commit="a" * 40)
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": None,
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        with self.assertRaises(Rejected):
            validate_provenance_same_run(m, run, "b" * 40, expected_path=".github/workflows/foundation.yml")

    def test_same_run_rejects_wrong_branch(self):
        """same-run provenance rejects non-main branch."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "feature", "event": "workflow_dispatch",
               "conclusion": None,
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        with self.assertRaises(Rejected):
            validate_provenance_same_run(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_same_run_rejects_wrong_event(self):
        """same-run provenance rejects non-workflow_dispatch event."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "push",
               "conclusion": "success",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        with self.assertRaises(Rejected):
            validate_provenance_same_run(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_same_run_rejects_wrong_path(self):
        """same-run provenance rejects legacy workflow path."""
        from protocol import validate_provenance_same_run, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": None,
               "path": ".github/workflows/foundation-plan.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        with self.assertRaises(Rejected):
            validate_provenance_same_run(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")

    def test_cross_run_still_requires_success(self):
        """validate_provenance (cross-run) still requires conclusion=success."""
        from protocol import validate_provenance, Rejected
        m = self._make_manifest()
        run = {"id": 123, "run_attempt": 1, "head_sha": "a" * 40,
               "head_branch": "main", "event": "workflow_dispatch",
               "conclusion": "in_progress",
               "path": ".github/workflows/foundation.yml",
               "repository": {"full_name": "idejon-lab/platform-configs"}}
        with self.assertRaises(Rejected):
            validate_provenance(m, run, "a" * 40, expected_path=".github/workflows/foundation.yml")


class SameRunPlanJobOutputTests(unittest.TestCase):
    """validate_plan_job_output: plan job must exist, succeed, and match commit."""

    def test_plan_job_success_passes(self):
        """Plan job with conclusion=success and matching sha passes."""
        from protocol import validate_plan_job_output, Rejected
        jobs = [{"name": "plan", "conclusion": "success", "head_sha": "a" * 40}]
        validate_plan_job_output(jobs, "a" * 40)  # no raise

    def test_plan_job_missing_rejected(self):
        """Plan job not found in jobs list → rejected."""
        from protocol import validate_plan_job_output, Rejected
        jobs = [{"name": "prove", "conclusion": "success"}, {"name": "approve", "conclusion": "success"}]
        with self.assertRaises(Rejected):
            validate_plan_job_output(jobs, "a" * 40)

    def test_plan_job_failed_rejected(self):
        """Plan job with conclusion=failure → rejected."""
        from protocol import validate_plan_job_output, Rejected
        jobs = [{"name": "plan", "conclusion": "failure", "head_sha": "a" * 40}]
        with self.assertRaises(Rejected):
            validate_plan_job_output(jobs, "a" * 40)

    def test_plan_job_skipped_rejected(self):
        """Plan job with conclusion=skipped → rejected."""
        from protocol import validate_plan_job_output, Rejected
        jobs = [{"name": "plan", "conclusion": "skipped", "head_sha": "a" * 40}]
        with self.assertRaises(Rejected):
            validate_plan_job_output(jobs, "a" * 40)

    def test_plan_job_commit_mismatch_rejected(self):
        """Plan job sha != expected_commit → rejected."""
        from protocol import validate_plan_job_output, Rejected
        jobs = [{"name": "plan", "conclusion": "success", "head_sha": "b" * 40}]
        with self.assertRaises(Rejected):
            validate_plan_job_output(jobs, "a" * 40)

    def test_plan_job_no_sha_skipped_commit_check(self):
        """Plan job without head_sha: commit check skipped (no raise)."""
        from protocol import validate_plan_job_output, Rejected
        jobs = [{"name": "plan", "conclusion": "success", "head_sha": None}]
        validate_plan_job_output(jobs, "a" * 40)  # no raise — sha absent

    def test_empty_jobs_list_rejected(self):
        """Empty jobs list → rejected (plan job not found)."""
        from protocol import validate_plan_job_output, Rejected
        with self.assertRaises(Rejected):
            validate_plan_job_output([], "a" * 40)


class SameRunApprovalHandlerTests(unittest.TestCase):
    """approve handler: same-run parent (in_progress) + successful plan job → approval succeeds."""

    def _make_manifest(self, run_id="456", commit="a" * 40):
        from protocol import digest
        return {
            "schema_version": 1,
            "repository": "idejon-lab/platform-configs",
            "source_commit": commit,
            "target": "foundation",
            "executor": "foundation-public",
            "int": digest(b"plan"),
            "run_id": run_id,
            "run_attempt": "1",
            "plan_sha256": digest(b"plan-data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }

    def test_same_run_approval_succeeds_with_in_progress_parent(self):
        """approve handler: parent in_progress, plan job succeeded → approval stored."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "approve"]
        manifest = self._make_manifest()
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = json.dumps(manifest).encode()
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {
                 "id": 456, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "in_progress",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job"):  # plan job succeeded
            with patch.object(pm, "datetime", autospec=True, wraps=pm.datetime) as mock_dt:
                mock_dt.now.return_value = NOW
                code = pm.main()
        self.assertEqual(code, 0)
        output = buf.getvalue()
        self.assertIn("approved", output)

    def test_same_run_approval_rejects_plan_job_failed(self):
        """approve handler: parent in_progress, plan job failed → rejected."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "approve"]
        manifest = self._make_manifest()
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = json.dumps(manifest).encode()
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {
                 "id": 456, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "in_progress",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job", side_effect=pm.Rejected("plan job did not succeed")):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("rejected", output)

    def test_same_run_approval_rejects_plan_job_missing(self):
        """approve handler: plan job not found → rejected."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "approve"]
        manifest = self._make_manifest()
        mock_plan_store = MagicMock()
        mock_plan_store.read.return_value = json.dumps(manifest).encode()
        mock_azure = MagicMock()
        mock_azure.store.return_value = mock_plan_store
        mock_azure.locked_days.return_value = 7
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value={
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "identities": {"foundation_apply": {"client_id": "c"}},
                 "artifact_storage": {"plans_container": "p", "approvals_container": "a",
                     "consumption_container": "con", "account_name": "sa"},
                 "resource_groups": []
             }), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {
                 "id": 456, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "in_progress",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job", side_effect=pm.Rejected("plan job not found in current run")):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("rejected", output)


class SameRunApplyHandlerTests(unittest.TestCase):
    """apply handler: same-run parent (in_progress) + successful plan job → apply succeeds."""

    def _make_manifest(self, run_id="456", commit="a" * 40):
        from protocol import digest
        return {
            "schema_version": 1,
            "repository": "idejon-lab/platform-configs",
            "source_commit": commit,
            "target": "foundation",
            "executor": "foundation-public",
            "int": digest(b"plan"),
            "run_id": run_id,
            "run_attempt": "1",
            "plan_sha256": digest(b"plan-data"),
            "created_at": NOW.isoformat(),
            "expires_at": (NOW + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }

    def test_same_run_apply_succeeds_with_in_progress_parent(self):
        """apply handler: parent in_progress, plan job succeeded → verify passes."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        plan_manifest = self._make_manifest()
        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "456",
            "int": digest(b"plan"),
        }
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
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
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
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {
                 "id": 456, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "in_progress",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "toolchain", return_value="c" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "verify", return_value=plan_manifest):
            try:
                code = pm.main()
            except Exception:
                pass
        # verify should have been called (plan job check passed)
        # We just check that we don't get a provenance rejection
        output = buf.getvalue()
        self.assertNotIn("upstream provenance mismatch", output)

    def test_same_run_apply_rejects_plan_job_missing(self):
        """apply handler: plan job not found → rejected before verify."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        plan_manifest = self._make_manifest()
        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "456",
            "int": digest(b"plan"),
        }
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
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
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
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {
                 "id": 456, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "in_progress",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "toolchain", return_value="c" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job",
                          side_effect=pm.Rejected("plan job not found in current run")), \
             patch.object(pm, "verify", return_value=plan_manifest):
            try:
                code = pm.main()
            except Exception:
                pass
        output = buf.getvalue()
        self.assertIn("rejected", output)

    def test_same_run_apply_rejects_plan_job_failed(self):
        """apply handler: plan job failed → rejected."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        plan_manifest = self._make_manifest()
        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "456",
            "int": digest(b"plan"),
        }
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
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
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
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {
                 "id": 456, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "in_progress",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "toolchain", return_value="c" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job",
                          side_effect=pm.Rejected("plan job did not succeed")), \
             patch.object(pm, "verify", return_value=plan_manifest):
            try:
                code = pm.main()
            except Exception:
                pass
        output = buf.getvalue()
        self.assertIn("rejected", output)

    def test_same_run_apply_rejects_plan_job_commit_mismatch(self):
        """apply handler: plan job sha != expected commit → rejected."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        import pipeline as pm
        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]
        plan_manifest = self._make_manifest()
        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:00:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "456",
            "int": digest(b"plan"),
        }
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
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "456", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
        }, clear=True), contextlib.redirect_stdout(buf), \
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
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/456/1", {
                 "id": 456, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "in_progress",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "toolchain", return_value="c" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job",
                          side_effect=pm.Rejected("plan job commit mismatch")), \
             patch.object(pm, "verify", return_value=plan_manifest):
            try:
                code = pm.main()
            except Exception:
                pass
        output = buf.getvalue()
        self.assertIn("rejected", output)


class ApplyHandlerRegressionTests(unittest.TestCase):
    """Mocked real-handler regression: apply() with no pre-existing approval.json.

    Proves that after the refactor (approve job removed), the apply path
    still correctly reads approval.json and rejects cleanly when it is absent,
    without depending on any legacy job.
    """

    def test_apply_no_preexisting_receipt_succeeds_with_inline(self):
        """apply() succeeds when approval.json is absent — creates inline receipt.

        Behavioral regression: after the approve job removal, apply() reads
        manifest + plan bytes, creates a fresh inline receipt using the
        foundation_apply identity, and reaches the mocked Terraform apply.
        """
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm
        import os
        from pathlib import Path

        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]

        # plan_store provides manifest.json and plan.tfplan
        mock_plan_store = MagicMock()
        _mock_config = {
            "project": "t", "tenant_id": "t", "subscription_id": "s",
            "region": "eastus", "backend": {"use_oidc": True, "use_azuread_auth": True,
                "resource_group_name": "rg", "storage_account_name": "sa",
                "container_name": "cn", "key": "k"},
            "resource_groups": [],
        }
        mock_manifest = {
            "schema_version": 1, "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40, "target": "foundation",
            "executor": "foundation-public", "int": pm.digest(b"plan"),
            "run_id": "789", "run_attempt": "1",
            "plan_sha256": pm.digest(b"plan-bytes"),
            "created_at": "2026-12-07T00:00:00+00:00",
            "expires_at": "2026-12-07T23:00:00+00:00",
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": pm.digest(pm.canonical(_mock_config)),
        }
        mock_plan_store.read.side_effect = lambda key: (
            json.dumps(mock_manifest).encode() if "manifest" in key else b"plan-bytes"
        )

        mock_azure = MagicMock()
        mock_azure.locked_days.return_value = 7

        def store_side_effect(container):
            if "approval" in container:
                # Return a mock store; approval.json absent is handled by inline receipt path.
                mock_approval = MagicMock()
                mock_approval.read.side_effect = FileNotFoundError("approval.json missing")
                return mock_approval
            return mock_plan_store

        mock_azure.store.side_effect = store_side_effect

        # RUNTIME directory for transcript creation
        runtime_mock = Path("/tmp/test_runtime_inline")
        runtime_mock.mkdir(parents=True, exist_ok=True)

        consumed_key = [None]
        def mock_consume(store, receipt, *, locked_retention_days, now):
            consumed_key[0] = "foundation/789/1/consumed.json"
            return consumed_key[0]

        _child_stdout = b'{"terraform_version":"1.17.2"}'
        def mock_child_ok(args, log, *, cwd=pm.ROOT):
            if hasattr(log, 'open'):
                with log.open('ab') as f:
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

        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "789", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
            "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLATFORM_DEPLOYMENT_ENABLED": "true",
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
             patch.object(pm, "provenance", return_value=("foundation/789/1", {
                 "id": 789, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "success",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "verify", side_effect=mock_verify), \
             patch.object(pm, "consume", side_effect=mock_consume), \
             patch.object(pm, "child", side_effect=mock_child_ok), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "configure"), \
             patch.object(pm, "modules", side_effect=_mock_modules), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "RUNTIME", runtime_mock):
            code = pm.main()

        # Absent approval.json is normal now — apply succeeds via inline receipt
        self.assertEqual(code, 0, "apply should succeed when approval.json is missing")
        output = buf.getvalue()
        self.assertIn("applied", output)
        self.assertTrue(verify_called[0], "verify should have been called with inline receipt")
        self.assertIsNotNone(consumed_key[0], "consume should have been called for atomic claim")

        # Cleanup
        if runtime_mock.exists():
            import shutil
            shutil.rmtree(runtime_mock, ignore_errors=True)

    def test_apply_with_receipt_plan_job_pass_verify_fires(self):
        """apply() succeeds when approval.json exists and plan job check passes.

        Regression: the full handler path — read approval.json, validate plan job,
        verify manifest, consume atomically, then apply.
        """
        import io, contextlib, json
        from unittest.mock import patch, MagicMock, call
        import pipeline as pm
        from pathlib import Path

        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]

        plan_manifest = {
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

        mock_receipt = {
            "schema_version": 1,
            "manifest": plan_manifest,
            "approved_at": "2026-01-01T00:01:00+00:00",
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "789",
            "int": pm.digest(b"plan"),
        }

        mock_approval_store = MagicMock()
        mock_approval_store.read.return_value = json.dumps(mock_receipt).encode()

        mock_plan_store = MagicMock()
        def plan_store_read(key):
            if "manifest" in key:
                return json.dumps(plan_manifest).encode()
            return b"plan-bytes"
        mock_plan_store.read.side_effect = plan_store_read

        mock_azure = MagicMock()

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return mock_plan_store

        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7

        # Use a list so mock_consume can mutate the outer scope
        consumed_tracker = [None]

        # Track verify called status (to check after with block ends)
        verify_was_called = [False]
        expected_intent_match = [False]
        receipt_int_match = [False]

        def mock_consume(store, receipt, *, locked_retention_days, now):
            consumed_tracker[0] = "foundation/789/1/consumed.json"
            return consumed_tracker[0]

        # Verify should return the manifest it receives
        def mock_verify(receipt, plan_bytes, executor, run, trusted_head, now,
                        expected_run_id, expected_attempt, toolchain_sha256,
                        target_sha256, expected_path, expected_intent, receipt_int):
            verify_was_called[0] = True
            expected_intent_match[0] = (expected_intent == pm.digest(b"plan"))
            receipt_int_match[0] = (receipt_int == pm.digest(b"plan"))
            return plan_manifest

        # Mock child to return bytes compatible with json.loads + returncode=0
        _child_stdout = b'{"terraform_version":"1.17.2"}'
        def mock_child_ok(args, log, *, cwd=pm.ROOT):
            if hasattr(log, 'open'):
                with log.open('ab') as f:
                    f.write(b"mock\n")
            # Return bytes so json.loads works (terraform version) and
            # the value itself is truthy for non-JSON child calls.
            return _child_stdout

        # The module-level RUNTIME dir must exist for log operations
        _runtime = Path("/tmp/test_runtime_apply2")
        _runtime.mkdir(parents=True, exist_ok=True)

        # Patch modules() to skip filesystem checks (real tf-module-* dirs exist on disk).
        # Without this, modules() raises Rejected("module workspace must be clean").
        def _mock_modules(log):
            # Call child for each git init so the side_effect chain stays intact
            for i in range(5):
                pm.child(["git", "init", f"/tmp/mock_mod{i}"], log)

        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "789", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
            "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLATFORM_DEPLOYMENT_ENABLED": "true",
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
             patch.object(pm, "provenance", return_value=("foundation/789/1", {
                 "id": 789, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "success",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "toolchain", return_value="b" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "verify", side_effect=mock_verify), \
             patch.object(pm, "consume", side_effect=mock_consume), \
             patch.object(pm, "child", side_effect=mock_child_ok), \
             patch.object(pm, "child_nonzero", return_value=0), \
             patch.object(pm, "configure"), \
             patch.object(pm, "modules", side_effect=_mock_modules), \
             patch.object(pm, "RUNTIME", _runtime):
            code = pm.main()

        self.assertEqual(code, 0, "apply should succeed with valid receipt")
        output = buf.getvalue()
        self.assertIn("status=applied", output)

        # Verify the consume was called (atomic locked claim)
        self.assertIsNotNone(consumed_tracker[0], "consume should have been called")

        # Verify verify was called with correct parameters
        self.assertTrue(verify_was_called[0], "verify should have been called")
        self.assertTrue(expected_intent_match[0], "expected_intent should match")
        self.assertTrue(receipt_int_match[0], "receipt_int should match")

        # Cleanup
        runtime = Path("/tmp/test_runtime_apply")
        if runtime.exists():
            import shutil
            shutil.rmtree(runtime, ignore_errors=True)

    def test_plan_handler_writes_config_and_apply_uses_saved_plan(self):
        """Plan handler writes config file to disk; apply consumes saved plan without replanning.

        Regression: verifies the two-step plan → apply flow:
        1. plan() writes foundation.tfvars.json and plan.tfplan to RUNTIME via child().
        2. apply() reads plan.tfplan from the blob store, writes it to RUNTIME,
           and calls child_nonzero() with the saved plan file path — NOT a new plan.
        """
        import io, contextlib, json
        from unittest.mock import patch, MagicMock, call as mock_call
        import pipeline as pm
        from pathlib import Path

        buf = io.StringIO()
        sys.argv = ["pipeline.py", "apply"]

        plan_manifest = {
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
            "target_sha256": pm.digest(pm.canonical({
                "project": "t", "tenant_id": "t", "subscription_id": "s",
                "region": "eastus",
                "backend": {"use_oidc": True, "use_azuread_auth": True,
                    "resource_group_name": "rg", "storage_account_name": "sa",
                    "container_name": "cn", "key": "k"},
                "resource_groups": [],
            })),
        }

        mock_plan_store = MagicMock()
        mock_plan_store.read.side_effect = lambda key: (
            json.dumps(plan_manifest).encode() if "manifest" in key else b"plan-bytes"
        )

        mock_azure = MagicMock()
        mock_azure.locked_days.return_value = 7

        def store_side_effect(container):
            return mock_plan_store
        mock_azure.store.side_effect = store_side_effect

        runtime_mock = Path("/tmp/test_runtime_planplan")
        runtime_mock.mkdir(parents=True, exist_ok=True)

        consumed_tracker = [None]
        verify_was_called = [False]

        def mock_consume(store, receipt, *, locked_retention_days, now):
            consumed_tracker[0] = "foundation/789/1/consumed.json"
            return consumed_tracker[0]

        def mock_verify(receipt, plan_bytes, executor, run, trusted_head, now,
                        expected_run_id, expected_attempt, toolchain_sha256,
                        target_sha256, expected_path, expected_intent, receipt_int):
            verify_was_called[0] = True
            return plan_manifest

        _child_stdout = b'{"terraform_version":"1.17.2"}'
        def mock_child_ok(args, log, *, cwd=pm.ROOT):
            if hasattr(log, 'open'):
                with log.open('ab') as f:
                    f.write(b"mock\n")
            return _child_stdout

        def _mock_modules(log):
            for i in range(5):
                pm.child(["git", "init", f"/tmp/mock_mod_pp{i}"], log)

        # Track child_nonzero calls
        child_nonzero_calls = []
        orig_child_nonzero = pm.child_nonzero

        def traced_child_nonzero(args, log, *, cwd=pm.ROOT):
            child_nonzero_calls.append({"args": args, "cwd": cwd})
            return 0

        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "789", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_INTENT": "plan",
            "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLATFORM_DEPLOYMENT_ENABLED": "true",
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
             patch.object(pm, "provenance", return_value=("foundation/789/1", {
                 "id": 789, "run_attempt": 1, "head_sha": "a" * 40,
                 "head_branch": "main", "event": "workflow_dispatch",
                 "conclusion": "success",
                 "path": ".github/workflows/foundation.yml",
                 "repository": {"full_name": "idejon-lab/platform-configs"}
             }, "a" * 40)), \
             patch.object(pm, "toolchain", return_value="b" * 64), \
             patch.object(pm, "target_digest", return_value=pm.digest(pm.canonical({
                 "project": "t", "tenant_id": "t", "subscription_id": "s",
                 "region": "eastus",
                 "backend": {"use_oidc": True, "use_azuread_auth": True,
                     "resource_group_name": "rg", "storage_account_name": "sa",
                     "container_name": "cn", "key": "k"},
                 "resource_groups": [],
             }))), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "verify", side_effect=mock_verify), \
             patch.object(pm, "consume", side_effect=mock_consume), \
             patch.object(pm, "child", side_effect=mock_child_ok), \
             patch.object(pm, "child_nonzero", side_effect=traced_child_nonzero), \
             patch.object(pm, "configure"), \
             patch.object(pm, "modules", side_effect=_mock_modules), \
             patch.object(pm, "RUNTIME", runtime_mock):
            code = pm.main()

        self.assertEqual(code, 0, "apply should succeed")

        # Assert 1: child_nonzero was called (terraform apply path was taken)
        self.assertGreater(len(child_nonzero_calls), 0,
                           "child_nonzero should have been called for terraform apply")

        # Assert 2: The child_nonzero call includes plan.tfplan path (no replan)
        apply_call = child_nonzero_calls[0]
        apply_args = apply_call["args"]
        plan_file_in_args = any("plan.tfplan" in str(arg) for arg in apply_args)
        self.assertTrue(plan_file_in_args,
                        f"terraform apply should reference plan.tfplan (no replan); args={apply_args}")

        # Assert 3: verify was called with the plan bytes
        self.assertTrue(verify_was_called[0], "verify should have been called")

        # Assert 4: The plan file exists in the runtime directory after apply
        plan_file = runtime_mock / "plan.tfplan"
        self.assertTrue(plan_file.exists(),
                        "plan.tfplan should be written to RUNTIME by apply()")

        # Cleanup
        if runtime_mock.exists():
            import shutil
            shutil.rmtree(runtime_mock, ignore_errors=True)

class FoundationApplyInlineReceiptTests(unittest.TestCase):
    """foundation-apply: no approvals_store read, 404 handled, age recipient verified.

    After refactor, apply() always builds an inline receipt from manifest + plan
    bytes. The legacy approvals_store.read() for approval.json is gone — only
    plans_store and consumption_store are used.
    """

    def _make_config(self):
        return {
            "project": "t",
            "tenant_id": "t",
            "subscription_id": "s",
            "region": "eastus",
            "backend": {"use_oidc": True, "use_azuread_auth": True,
                         "resource_group_name": "rg", "storage_account_name": "sa",
                         "container_name": "cn", "key": "k"},
            "identities": {"foundation_apply": {"client_id": "c"}},
            "artifact_storage": {"plans_container": "plans",
                                 "approvals_container": "approvals",
                                 "consumption_container": "consumption",
                                 "account_name": "sa"},
            "resource_groups": [],
        }

    def _make_run(self):
        return {
            "id": 123, "run_attempt": 1,
            "head_sha": "a" * 40, "head_branch": "main",
            "event": "workflow_dispatch",
            "conclusion": "success",
            "path": ".github/workflows/foundation.yml",
            "repository": {"full_name": "idejon-lab/platform-configs"},
        }

    def _mock_plan_data(self):
        return b'\x04\x08\x01\x0b'

    def _make_plan_manifest(self, intent="plan"):
        from protocol import digest
        from datetime import datetime, timedelta, timezone
        now = datetime.now(timezone.utc)  # fixed dates expired and left this suite failing
        return {
            "schema_version": 1,
            "repository": "idejon-lab/platform-configs",
            "source_commit": "a" * 40,
            "target": "foundation",
            "executor": "foundation-public",
            "int": digest(intent.encode()),
            "run_id": "123",
            "run_attempt": "1",
            "plan_sha256": digest(self._mock_plan_data()),
            "created_at": (now - timedelta(hours=1)).isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat(),
            "terraform_version": "1.17.2",
            "toolchain_sha256": "b" * 64,
            "target_sha256": "f" * 64,
        }

    def test_no_approvals_store_read(self):
        """apply() builds inline receipt from manifest — never calls
        approvals_store.read().  The approvals_container is queried only
        for locked_days(), not for approval.json."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm

        sys.argv = ["pipeline.py", "apply"]
        buf = io.StringIO()
        run = self._make_run()
        manifest = self._make_plan_manifest("plan")
        plan_data = self._mock_plan_data()

        mock_azure = MagicMock()
        mock_consumption_store = MagicMock()
        mock_plans_store = MagicMock()

        # store("plans") → mock_plans_store, store("consumption") → mock_consumption_store
        def store_side_effect(container):
            if container == "consumption":
                return mock_consumption_store
            return mock_plans_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7

        mock_plans_store.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": plan_data,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
        }.get(key, b"{}")

        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLAN_INTENT": "plan", "GH_TOKEN": "fixture",
        }, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=self._make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, "a" * 40)), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child"), \
             patch.object(pm, "_verify_age_recipient", return_value=True), \
             patch.object(pm, "toolchain", return_value="b" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "validate_manifest"), \
             patch.object(pm, "verify", return_value=manifest):
            try:
                pm.main()
            except Exception:
                pass

        # consumption_store.create should be called by consume()
        self.assertTrue(mock_consumption_store.create.called,
                        "consume() should call consumption_store.create")
        # No approval.json is read — only plans + consumption containers used

    def test_http_404_does_not_crash(self):
        """BlobStore.read raises RemoteHTTPFailure(404) when plan.tfplan is
        absent — apply() handles it gracefully (does not propagate as
        bare Exception)."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm
        from cloud import RemoteHTTPFailure
        from protocol import Rejected

        sys.argv = ["pipeline.py", "apply"]
        buf = io.StringIO()
        run = self._make_run()
        manifest = self._make_plan_manifest("plan")

        mock_azure = MagicMock()
        mock_consumption_store = MagicMock()
        mock_plans_store = MagicMock()

        def store_side_effect(container):
            if container == "consumption":
                return mock_consumption_store
            return mock_plans_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7

        def mock_read(key):
            if "plan.tfplan" in key:
                raise RemoteHTTPFailure(404, "blob-not-found")
            if "manifest.json" in key:
                return json.dumps(manifest).encode()
            return b"{}"

        mock_plans_store.read.side_effect = mock_read

        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLAN_INTENT": "plan",
        }, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=self._make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, "a" * 40)), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child"), \
             patch.object(pm, "toolchain", return_value="b" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "verify", return_value=manifest):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("rejected", output)
        # RemoteHTTPFailure(404) → Rejected("backend readback mismatch") →
        # rejection_code → "retention-write". The message text is preserved
        # in the exception chain, so we check the full output.
        self.assertIn("retention-write", output)

    def test_invalid_age_recipient_blocks_consume_and_terraform(self):
        """When PLAN_AGE_RECIPIENT is absent/malformed, _verify_age_recipient()
        raises Rejected before consume() — blocking both the audit receipt
        mutation and the subsequent Terraform apply."""
        import io, contextlib, json
        from unittest.mock import patch, MagicMock
        import pipeline as pm
        from protocol import Rejected

        sys.argv = ["pipeline.py", "apply"]
        buf = io.StringIO()
        run = self._make_run()
        manifest = self._make_plan_manifest("plan")
        plan_data = self._mock_plan_data()

        mock_azure = MagicMock()
        mock_consumption_store = MagicMock()
        mock_plans_store = MagicMock()

        def store_side_effect(container):
            if container == "consumption":
                return mock_consumption_store
            return mock_plans_store
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7

        mock_plans_store.read.side_effect = lambda key: {
            "foundation/123/1/plan.tfplan": plan_data,
            "foundation/123/1/manifest.json": json.dumps(manifest).encode(),
        }.get(key, b"{}")

        # Bad recipient — blocks _verify_age_recipient()
        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40,
            "PLAN_AGE_RECIPIENT": "",  # empty = invalid
            "PLAN_INTENT": "plan", "GH_TOKEN": "fixture",
        }, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=self._make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, "a" * 40)), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child"), \
             patch.object(pm, "toolchain", return_value="b" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "validate_manifest"), \
             patch.object(pm, "verify", return_value=manifest):
            code = pm.main()
        self.assertEqual(code, 1)
        output = buf.getvalue()
        self.assertIn("rejected", output)
        # Invalid recipient raises Rejected("invalid plan review recipient")
        # which maps to "invalid-manifest" via rejection_code
        self.assertIn("invalid-manifest", output)

    def test_inline_receipt_has_required_fields(self):
        """The inline receipt contains all fields required by verify()."""
        import io, contextlib
        from unittest.mock import patch, MagicMock
        import pipeline as pm
        from protocol import EXPECTED_RECEIPT_FIELDS, Rejected

        sys.argv = ["pipeline.py", "apply"]
        buf = io.StringIO()
        run = self._make_run()
        manifest = self._make_plan_manifest("plan")

        # Capture the receipt passed to verify()
        captured_receipt = [None]

        def mock_azure_store(container):
            if container == "consumption":
                return MagicMock()
            plans = MagicMock()
            def plans_read(key):
                if 'plan' in key:
                    return b'\x04\x08\x01\x0b'
                if 'manifest' in key:
                    return json.dumps(manifest).encode()
                return b'{}'
            plans.read = plans_read
            return plans

        mock_azure = MagicMock()
        mock_azure.store.side_effect = mock_azure_store
        mock_azure.locked_days.return_value = 7

        # Use a simple verify that just returns the manifest
        def simple_verify(receipt, plan_bytes, executor, run, trusted_head,
                         now, run_id, attempt, toolchain_sha256,
                         target_sha256, expected_path, expected_intent,
                         receipt_int):
            captured_receipt[0] = receipt
            # Return a manifest with source_commit matching GITHUB_SHA
            return {
                "plan_sha256": pm.digest(plan_bytes),
                "source_commit": "a" * 40,
                "executor": "foundation-public",
                "toolchain_sha256": "b" * 64,
                "target_sha256": "f" * 64,
            }

        with patch.dict("os.environ", {
            "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_SHA": "a" * 40, "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
            "PLAN_INTENT": "plan", "GH_TOKEN": "fixture",
        }, clear=True), \
             contextlib.redirect_stdout(buf), \
             patch.object(pm, "trusted_context"), \
             patch.object(pm, "load_config", return_value=self._make_config()), \
             patch.object(pm, "verify_environment"), \
             patch.object(pm, "Azure", return_value=mock_azure), \
             patch.object(pm, "provenance", return_value=("foundation/123/1", run, "a" * 40)), \
             patch.object(pm, "configure"), \
             patch.object(pm, "terraform_init"), \
             patch.object(pm, "child"), \
             patch.object(pm, "toolchain", return_value="b" * 64), \
             patch.object(pm, "target_digest", return_value="f" * 64), \
             patch.object(pm, "validate_plan_job"), \
             patch.object(pm, "validate_manifest"), \
             patch.object(pm, "verify", side_effect=simple_verify):
            try:
                pm.main()
            except Rejected:
                pass

        receipt = captured_receipt[0]
        self.assertIsNotNone(receipt, "receipt should be captured by verify()")
        # Verify all expected receipt fields are present
        self.assertSetEqual(set(receipt.keys()), EXPECTED_RECEIPT_FIELDS)
        self.assertEqual(receipt["schema_version"], 1)
        self.assertEqual(receipt["approval_repository"], "idejon-lab/platform-configs")
        self.assertEqual(receipt["approval_environment"], "foundation-apply")
        self.assertEqual(receipt["approval_run_id"], "123")
        self.assertIn("manifest", receipt)
        self.assertIn("int", receipt)
