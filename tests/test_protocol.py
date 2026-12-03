import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protocol import Rejected, approve, canonical, consume, digest, plan_counts, run_key, verify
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
