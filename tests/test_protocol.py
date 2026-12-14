"""Plan binding, one-time claim, public codes, environment policy and workflow boundaries."""
import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protocol import (FOUNDATION_TTL, REASONS, Rejected, consume, digest, plan_counts, rejection_code, run_key,
                      validate_manifest, validate_plan_job_output, verify_plan)
from cloud import trusted_context, validate_environment

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
DATA = b"saved plan fixture - never a real Terraform plan"
COMMIT = "a" * 40


def manifest(intent="plan", now=NOW, **changes):
    return {"schema_version": 1, "repository": "idejon-lab/platform-configs", "source_commit": COMMIT,
            "target": "foundation", "executor": "foundation-public", "int": digest(intent.encode()),
            "run_id": "123", "run_attempt": "1", "plan_sha256": digest(DATA),
            "created_at": (now - timedelta(minutes=1)).isoformat(), "expires_at": (now + timedelta(minutes=30)).isoformat(),
            "terraform_version": "1.17.2", "toolchain_sha256": "b" * 64, "target_sha256": "f" * 64} | changes


class Store:
    def __init__(self):
        self.items = {}
    def create(self, key, value):
        if key in self.items:
            raise Rejected("plan already consumed")
        self.items[key] = value


class VerifyPlanTests(unittest.TestCase):
    def check(self, value=None, data=DATA, **changes):
        kwargs = {"run_id": "123", "attempt": "1", "commit": COMMIT, "intent": "plan",
                  "toolchain_sha256": "b" * 64, "target_sha256": "f" * 64, "now": NOW} | changes
        verify_plan(value or manifest(), data, **kwargs)

    def test_exact_plan_accepted(self):
        self.check()
        self.check(manifest("destroy-plan"), intent="destroy-plan")

    def test_each_binding_is_enforced(self):
        for code, call in {
            "digest-mismatch": dict(data=DATA + b"x"),
            "plan-run-mismatch": dict(run_id="124"),
            "stale-commit": dict(commit="c" * 40),
            "intent-mismatch": dict(intent="destroy-plan"),
            "target-mismatch": dict(target_sha256="e" * 64),
        }.items():
            with self.subTest(code), self.assertRaises(Rejected) as caught:
                self.check(**call)
            self.assertEqual(rejection_code(caught.exception), code)
        for call in (dict(attempt="2"), dict(toolchain_sha256="c" * 64), dict(now=NOW + timedelta(minutes=30)),
                     dict(now=NOW - timedelta(minutes=2))):
            with self.subTest(call), self.assertRaises(Rejected):
                self.check(**call)

    def test_manifest_schema_target_and_ttl(self):
        for change in ({"override": True}, {"repository": "other/fork"}, {"executor": "environment-private"},
                       {"target": "environment"}, {"terraform_version": "1.0.0"}, {"plan_sha256": "x"},
                       {"created_at": "2026-01-01T00:00:00"},
                       {"expires_at": (NOW + FOUNDATION_TTL).isoformat()}):
            with self.subTest(change), self.assertRaises(Rejected):
                validate_manifest(manifest(**change))
        missing = manifest()
        del missing["int"]
        with self.assertRaises(Rejected):
            validate_manifest(missing)
        validate_manifest(manifest(expires_at=(NOW - timedelta(minutes=1) + FOUNDATION_TTL).isoformat()))
        self.assertEqual(FOUNDATION_TTL, timedelta(hours=24))

    def test_run_keys_cannot_inject_path_or_shell(self):
        for value in ["../1", "0", "1;whoami", "$(id)", "1/2", "1\n"]:
            with self.subTest(value=value), self.assertRaises(Rejected):
                run_key(value, "1")


class ClaimTests(unittest.TestCase):
    def test_claim_is_one_time(self):
        store = Store()
        consume(store, manifest(), locked_days=1, now=NOW)
        with self.assertRaises(Rejected):
            consume(store, manifest(), locked_days=1, now=NOW)
        self.assertEqual(list(store.items), ["foundation/123/1/consumed.json"])

    def test_claim_needs_locked_retention_and_unexpired_plan(self):
        store = Store()
        for kwargs in (dict(locked_days=0, now=NOW), dict(locked_days=1, now=NOW + timedelta(hours=1))):
            with self.assertRaises(Rejected):
                consume(store, manifest(), **kwargs)
        self.assertEqual(store.items, {})


class PlanJobTests(unittest.TestCase):
    def test_only_a_successful_plan_job_of_the_same_commit(self):
        validate_plan_job_output([{"name": "plan", "conclusion": "success", "head_sha": COMMIT}], COMMIT)
        for jobs in ([], [{"name": "apply", "conclusion": "success"}], [{"name": "plan", "conclusion": "failure"}],
                     [{"name": "plan", "conclusion": "skipped"}], [{"name": "plan", "conclusion": None}],
                     [{"name": "plan", "conclusion": "success", "head_sha": "c" * 40}]):
            with self.subTest(jobs=jobs), self.assertRaises(Rejected):
                validate_plan_job_output(jobs, COMMIT)


class CountAndCodeTests(unittest.TestCase):
    def test_counts(self):
        changes = [{"change": {"actions": ["create"]}}, {"change": {"actions": ["delete", "create"]}},
                   {"change": {"actions": ["no-op"], "importing": {"id": "private"}}}]
        counts = plan_counts({"resource_changes": changes})
        self.assertEqual((counts["create"], counts["replace"], counts["no-op"], counts["import"]), (1, 1, 1, 1))

    def test_unknown_actions_fail_closed(self):
        for actions in (["unexpected"], ["forget"], ["create", "forget"], [], None):
            with self.subTest(actions=actions), self.assertRaises(Rejected):
                plan_counts({"resource_changes": [{"change": {"actions": actions}}]})

    def test_codes_are_fixed_and_private_text_never_becomes_one(self):
        for code, (reason, messages) in REASONS.items():
            self.assertTrue(reason, code)
            for message in messages:
                self.assertEqual(rejection_code(Rejected(message)), code)
        for error in (Rejected("AccessKey=abc&Endpoint=https://10.0.0.1"), KeyError("terraform plan failed")):
            self.assertEqual(rejection_code(error), "unknown-error")


class EnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.info = {"protection_rules": [{"type": "required_reviewers", "prevent_self_review": False,
                                           "reviewers": [{"type": "User", "reviewer": {"login": "idejon"}}]}],
                     "can_admins_bypass": False,
                     "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
        self.policies = {"branch_policies": [{"name": "main", "type": "branch"}]}

    def test_expected_gate(self):
        validate_environment(self.info, self.policies)

    def test_weakened_policy_rejected(self):
        for change in ({"protection_rules": []}, {"can_admins_bypass": True}, {"deployment_branch_policy": None}):
            with self.subTest(change), self.assertRaises(Rejected):
                validate_environment(self.info | change, self.policies)
        self_review = copy.deepcopy(self.info)
        self_review["protection_rules"][0]["reviewers"][0]["reviewer"]["login"] = "someone"
        with self.assertRaises(Rejected):
            validate_environment(self_review, self.policies)
        for policy in ({"name": "*", "type": "branch"}, {"name": "main", "type": "tag"}):
            with self.assertRaises(Rejected):
                validate_environment(self.info, {"branch_policies": [policy]})

    def test_context_rejects_forks_prs_reruns_and_disabled(self):
        base = {"GITHUB_REPOSITORY": "idejon-lab/platform-configs", "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1", "PLATFORM_DEPLOYMENT_ENABLED": "true"}
        with patch.dict("os.environ", base, clear=True):
            trusted_context("idejon-lab/platform-configs")
        for key, value in {"GITHUB_REPOSITORY": "other/fork", "GITHUB_REF": "refs/heads/feature", "GITHUB_EVENT_NAME": "pull_request",
                           "GITHUB_RUN_ATTEMPT": "2", "PLATFORM_DEPLOYMENT_ENABLED": "false"}.items():
            with self.subTest(key=key), patch.dict("os.environ", base | {key: value}, clear=True), self.assertRaises(Rejected):
                trusted_context("idejon-lab/platform-configs")


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.foundation = (ROOT / ".github/workflows/foundation.yml").read_text()
        self.plan_job, self.apply_job = self.foundation.split("\n  apply:\n")

    def test_operations_are_the_only_input(self):
        inputs = self.foundation.split("\npermissions:")[0]
        self.assertIn("options:\n          - plan\n          - apply\n          - destroy", inputs)
        self.assertNotIn("type: string", inputs)

    def test_apply_is_gated_behind_a_successful_plan(self):
        self.assertIn("environment: foundation-plan", self.plan_job)
        self.assertIn("environment: foundation-apply", self.apply_job)
        self.assertIn("needs: plan", self.apply_job)
        self.assertIn("needs.plan.result == 'success'", self.apply_job)
        self.assertNotIn("FOUNDATION_TFVARS_JSON", self.apply_job)
        for job in (self.plan_job, self.apply_job):
            self.assertIn("vars.PLATFORM_DEPLOYMENT_ENABLED == 'true'", job)

    def test_only_encrypted_artifacts_with_stable_names(self):
        import re
        uploads = re.findall(r"name: ([a-z-]+)\n          path: (\S+)", self.foundation)
        self.assertEqual(uploads, [("plan-review", "platform-configs/plan-review.tar.gz.age"),
                                   ("plan-transcript", "platform-configs/plan-transcript.tar.age"),
                                   ("apply-transcript", "platform-configs/apply-transcript.tar.age")])
        self.assertEqual(self.foundation.count("upload-artifact@"), 3)

    def test_public_and_smoke_boundaries(self):
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            content = path.read_text()
            self.assertNotIn("pull_request_target:", content)
            self.assertNotIn("runs-on: alz-mgmt-dev", content)
            if path.name != "foundation.yml":
                self.assertNotIn("upload-artifact@", content)
        checks = (ROOT / ".github/workflows/checks.yml").read_text()
        self.assertNotIn("id-token: write", checks)
        self.assertNotIn("secrets.", checks)
        smoke = (ROOT / ".github/workflows/backend-smoke.yml").read_text()
        self.assertIn("vars.PLATFORM_BACKEND_SMOKE_ENABLED == 'true'", smoke)
        self.assertIn("PLATFORM_DEPLOYMENT_ENABLED: ${{ vars.PLATFORM_BACKEND_SMOKE_ENABLED }}", smoke)
        self.assertIn("run: python3 scripts/pipeline.py smoke", smoke)


if __name__ == "__main__":
    unittest.main()
