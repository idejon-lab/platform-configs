"""Run main() end to end against a fake cloud, GitHub, terraform and age."""
import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pipeline
from cloud import RemoteHTTPFailure
from protocol import Rejected, canonical, digest

COMMIT = "a" * 40
SUBSCRIPTION = "22222222-2222-4222-8222-222222222222"
PRIVATE = (SUBSCRIPTION, "10.9.8.7", "private-value", "PRIVATE-CHILD-OUTPUT")
PLAN_JSON = {"resource_changes": [
    {"address": "module.runner.azurerm_linux_virtual_machine.this",
     "change": {"actions": ["delete", "create"], "after": {"secret": "private-value"}}},
    {"address": "azurerm_public_ip.wireguard", "change": {"actions": ["create"], "after": {"ip": "10.9.8.7"}}},
    {"address": 'module.nsg["hub_nva"].azurerm_network_security_group.this', "change": {"actions": ["delete"]}},
    {"address": "azurerm_private_endpoint.seed_vault",
     "change": {"actions": ["no-op"], "importing": {"id": "/subscriptions/" + SUBSCRIPTION}}},
    {"address": "terraform_data.reviewed_inputs", "change": {"actions": ["no-op"]}},
]}
CONFIG = {"project": "idejon-lab", "tenant_id": "11111111-1111-4111-8111-111111111111", "subscription_id": SUBSCRIPTION,
          "region": "northcentralus", "resource_groups": {},
          "backend": {"use_oidc": True, "use_azuread_auth": True, "resource_group_name": "rg", "storage_account_name": "stfixture",
                      "container_name": "state", "key": "k"},
          "identities": {"foundation_plan": {"client_id": "c"}, "foundation_apply": {"client_id": "c"}},
          "artifact_storage": {"account_name": "stfixture", "plans_container": "plans", "consumption_container": "consumption",
                               "bootstrap_artifacts_container": "bootstrap"}}


class World:
    """Records events in order and lets a test break one thing at a time."""

    def __init__(self):
        self.blobs, self.events, self.commands, self.fail = {}, [], [], set()
        self.locked = 1
        self.run = {"id": 123, "run_attempt": 1, "head_sha": COMMIT, "head_branch": "main", "event": "workflow_dispatch",
                    "path": ".github/workflows/foundation.yml", "repository": {"full_name": "idejon-lab/platform-configs"}}
        self.head = COMMIT
        self.jobs = [{"name": "plan", "conclusion": "success", "head_sha": COMMIT}]
        self.live = ["203.0.113.9/32"]  # WireGuard source on the live NSG rule; None = first deploy
        self.plan_tfvars = None

    # Azure
    def __call__(self, config, identity):
        return self

    def store(self, container):
        world = self

        class Store:
            def read(self, name):
                if (container, name) not in world.blobs:
                    raise RemoteHTTPFailure(404)
                return world.blobs[(container, name)]

            def create(self, name, content):
                if (container, name) in world.blobs:
                    raise RemoteHTTPFailure(409)
                world.blobs[(container, name)] = content
                world.events.append(f"create {container}/{name}")
        return Store()

    def live_operator_cidrs(self, resource_group, project):
        self.events.append("read-live-wireguard-source")
        if isinstance(self.live, Exception):
            raise self.live
        return self.live

    def locked_days(self, container):
        if self.locked < 1:
            raise Rejected("locked replay protection not deployed")
        return self.locked

    def github(self, path):
        if path.endswith("/jobs"):
            return {"jobs": self.jobs}
        if path.endswith("/heads/main"):
            return {"object": {"sha": self.head}}
        return self.run

    def run_child(self, args, log, failure):
        self.commands.append(args)
        verb = "age" if args[0] == "age" else args[2] if args[0] == "terraform" and len(args) > 2 else args[0]
        with log.open("ab") as f:
            f.write(f"{verb} PRIVATE-CHILD-OUTPUT\nAuthorization: Bearer abc.def\n".encode())
        self.events.append(verb)
        if verb in self.fail:
            raise Rejected(failure)
        if verb == "age":
            Path(args[4]).write_bytes(b"cipher")
        if verb == "plan":
            tfvars_file = next(a for a in args if a.startswith("-var-file=")).removeprefix("-var-file=")
            self.plan_tfvars = json.loads(Path(tfvars_file).read_text())
            Path(args[-1].removeprefix("-out=")).write_bytes(b"saved-plan")
        if verb == "show" and "-json" in args:
            return json.dumps(PLAN_JSON).encode()
        return b"plan text"


class Harness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / ".runtime").mkdir()
        (self.root / "toolchain.json").write_text("{}")
        (self.root / "modules.lock.json").write_text("{}")
        self.world = World()

    def invoke(self, command, **env):
        world, summary = self.world, self.root / "summary.md"
        summary.write_text("")
        for name in self.root.glob("*.age"):
            name.unlink()
        tfvars = {k: CONFIG[k] for k in ("tenant_id", "subscription_id", "region", "project")}
        tfvars["bootstrap_artifacts"] = {"account_name": "stfixture", "container_name": "bootstrap"}
        tfvars["management_resource_group"] = {"name": "rg-fixture", "id": "/subscriptions/" + SUBSCRIPTION + "/resourceGroups/rg-fixture"}
        tfvars["wireguard"] = {"operator_public_cidrs": ["198.51.100.1/32"], "client_public_key": "k"}
        environment = {"GITHUB_REPOSITORY": "idejon-lab/platform-configs", "GITHUB_REF": "refs/heads/main",
                       "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
                       "GITHUB_SHA": COMMIT, "PLATFORM_DEPLOYMENT_ENABLED": "true", "PLAN_AGE_RECIPIENT": "age1" + "q" * 58,
                       "FOUNDATION_TFVARS_JSON": json.dumps(tfvars), "GITHUB_STEP_SUMMARY": str(summary)} | env
        out = io.StringIO()
        with patch.dict("os.environ", environment, clear=True), contextlib.redirect_stdout(out), \
                patch.object(sys, "argv", ["pipeline.py", command]), \
                patch.object(pipeline, "ROOT", self.root), patch.object(pipeline, "RUNTIME", self.root / ".runtime"), \
                patch.object(pipeline, "Azure", world), patch.object(pipeline, "github", world.github), \
                patch.object(pipeline, "run", world.run_child), patch.object(pipeline, "load_config", return_value=CONFIG), \
                patch.object(pipeline, "verify_environment", lambda name: world.events.append("environment " + name)), \
                patch.object(pipeline, "checkout_modules"), patch.object(pipeline.os, "umask"), \
                patch.object(pipeline, "terraform_init"):
            code = pipeline.main()
        self.out, self.summary = out.getvalue(), summary.read_text()
        for text in (self.out, self.summary):
            for secret in PRIVATE:
                self.assertNotIn(secret, text)
        self.assertNotIn("{", self.out)
        return code

    def transcript(self, phase):
        with tarfile.open(self.root / ".runtime" / (phase + "-transcript.tar")) as tar:
            return {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers()}

    def planned(self, command="plan"):
        self.assertEqual(self.invoke(command), 0, self.out)
        self.world.events.clear()
        self.world.commands.clear()


class PlanTests(Harness):
    def test_plan_publishes_saved_plan_and_encrypted_review(self):
        self.assertEqual(self.invoke("plan"), 0, self.out)
        self.assertEqual(self.world.events[0], "environment foundation-plan")
        for name in ("plan.tfplan", "plan.json", "manifest.json", "archive-plan.tar"):
            self.assertIn(("plans", "foundation/123/1/" + name), self.world.blobs)
        self.assertTrue((self.root / "plan-review.tar.gz.age").exists())
        self.assertTrue((self.root / "plan-transcript.tar.age").exists())
        self.assertIn("status=planned\n", self.out)
        self.assertIn("replace=1\n", self.out)
        self.assertNotIn("-destroy", sum(self.world.commands, []))

    def test_destroy_plan_really_destroys_and_binds_its_intent(self):
        self.assertEqual(self.invoke("destroy-plan"), 0, self.out)
        self.assertIn("-destroy", next(c for c in self.world.commands if "plan" in c))
        saved = json.loads(self.world.blobs[("plans", "foundation/123/1/manifest.json")])
        self.assertEqual(saved["int"], digest(b"destroy-plan"))

    def test_summary_lists_addresses_and_flags_destructive_actions(self):
        self.invoke("plan")
        self.assertIn("2 resource(s) will be deleted or replaced", self.summary)
        self.assertIn("| `module.runner.azurerm_linux_virtual_machine.this` | :warning: **REPLACE** |", self.summary)
        self.assertIn(":warning: **DELETE**", self.summary)
        self.assertIn("| `azurerm_private_endpoint.seed_vault` | import |", self.summary)
        self.assertNotIn("terraform_data.reviewed_inputs", self.summary)
        self.assertIn("`plan-review`", self.summary)
        self.assertIn("change=replace address=module.runner.azurerm_linux_virtual_machine.this\n", self.out)
        self.assertIn("change=import address=azurerm_private_endpoint.seed_vault\n", self.out)
        self.assertNotIn("address=terraform_data.reviewed_inputs", self.out)

    def test_addresses_that_look_private_are_redacted(self):
        for value in ('x.y["10.9.8.7/32"]', 'x.y["%s"]' % SUBSCRIPTION):
            self.assertEqual(pipeline.public_address(value), "(redacted)")

    def test_failures_show_a_code_and_reason_and_keep_detail_encrypted(self):
        for verb, code in (("plan", "cli-plan-failure"), ("age", "review-encryption-failed")):
            with self.subTest(verb):
                self.world = World()
                self.world.fail = {verb}
                self.assertEqual(self.invoke("plan"), 1)
                self.assertIn(f"status=rejected\ncode={code}\nstage=plan\n", self.out)
                self.assertIn(f"`{code}` at stage `plan`: ", self.summary)

    def test_transcript_has_exception_logs_and_sanitization(self):
        self.world.fail = {"show"}
        self.assertEqual(self.invoke("plan"), 1)
        content = self.transcript("plan")
        self.assertEqual(set(content), {"diagnostic.txt", "exception.txt", "plan.log", "show.log"})
        self.assertIn("rejection_code: cli-plan-failure", content["diagnostic.txt"])
        self.assertIn("Rejected: terraform show failed", content["exception.txt"])
        self.assertIn("pipeline.py", content["exception.txt"])
        self.assertNotIn("abc.def", "".join(content.values()))
        self.assertIn("`plan-transcript`", self.summary)

    def test_bad_recipient_rejects_without_leaking(self):
        self.assertEqual(self.invoke("plan", PLAN_AGE_RECIPIENT="nope"), 1)
        self.assertIn("warning: plan-transcript unavailable\n", self.out)
        self.assertEqual(list(self.root.glob("*.age")), [])
        self.assertNotIn("`plan-transcript`", self.summary)

    def test_plan_uses_the_live_wireguard_source_not_the_stored_one(self):
        self.assertEqual(self.invoke("plan"), 0, self.out)
        self.assertEqual(self.world.plan_tfvars["wireguard"]["operator_public_cidrs"], ["203.0.113.9/32"])
        self.assertIn("operator_source=live-nsg-rule\n", self.out)
        self.assertNotIn("203.0.113.9", self.out)
        self.assertNotIn("198.51.100.1", self.out)

    def test_first_deploy_keeps_the_stored_wireguard_source(self):
        self.world.live = None
        self.assertEqual(self.invoke("plan"), 0, self.out)
        self.assertEqual(self.world.plan_tfvars["wireguard"]["operator_public_cidrs"], ["198.51.100.1/32"])
        self.assertIn("operator_source=tfvars\n", self.out)

    def test_unacceptable_live_rule_stops_before_terraform(self):
        self.world.live = Rejected("live WireGuard source is not a specific IPv4 range")
        self.assertEqual(self.invoke("plan"), 1)
        self.assertEqual([c for c in self.world.commands if c[0] == "terraform"], [])

    def test_wrong_tfvars_target_never_reaches_terraform(self):
        self.assertEqual(self.invoke("plan", FOUNDATION_TFVARS_JSON="{}"), 1)
        self.assertIn("code=target-mismatch\n", self.out)
        self.assertEqual([c for c in self.world.commands if c[0] == "terraform"], [])

    def test_reruns_are_rejected_before_anything(self):
        self.assertEqual(self.invoke("plan", GITHUB_RUN_ATTEMPT="2"), 1)
        self.assertIn("code=untrusted-run\nstage=workflow-context\n", self.out)
        self.assertEqual(self.world.blobs, {})


class ApplyTests(Harness):
    CLAIM = ("consumption", "foundation/123/1/consumed.json")

    def assert_refused(self, code, command="apply", **env):
        self.assertEqual(self.invoke(command, **env), 1, self.out)
        self.assertIn(f"code={code}\n", self.out)
        self.assertNotIn("apply", self.world.events)

    def test_applies_the_saved_plan_once_after_claiming(self):
        self.planned()
        self.assertEqual(self.invoke("apply"), 0, self.out)
        events = self.world.events
        self.assertEqual(events[0], "environment foundation-apply")
        self.assertLess(events.index("create consumption/foundation/123/1/consumed.json"), events.index("apply"))
        command = next(c for c in self.world.commands if "apply" in c)
        self.assertEqual(command[-1], str(self.root / ".runtime" / "plan.tfplan"))
        self.assertIn("status=applied\n", self.out)
        self.assertIn(("plans", "foundation/123/1/archive-apply.tar"), self.world.blobs)
        self.world.events.clear()
        self.assert_refused("plan-already-used")

    def test_destroy_apply_uses_the_destroy_plan_only(self):
        self.planned("destroy-plan")
        self.assert_refused("intent-mismatch", "apply")
        self.assertEqual(self.invoke("destroy-apply"), 0, self.out)

    def test_ordinary_plan_cannot_be_used_to_destroy(self):
        self.planned()
        self.assert_refused("intent-mismatch", "destroy-apply")

    def test_each_refusal_happens_before_the_claim(self):
        def tamper(key, value):
            manifest = json.loads(self.world.blobs[("plans", "foundation/123/1/manifest.json")])
            manifest[key] = value
            self.world.blobs[("plans", "foundation/123/1/manifest.json")] = canonical(manifest)

        def expire():
            past = datetime.now(timezone.utc) - timedelta(days=2)
            tamper("created_at", past.isoformat())
            tamper("expires_at", (past + timedelta(hours=1)).isoformat())

        cases = {
            "digest-mismatch": lambda: self.world.blobs.update({("plans", "foundation/123/1/plan.tfplan"): b"other"}),
            "target-mismatch": lambda: tamper("target_sha256", "0" * 64),
            "plan-run-mismatch": lambda: tamper("run_id", "124"),
            "plan-expired": expire,
            "stale-commit": lambda: setattr(self.world, "head", "c" * 40),
            "provenance-mismatch": lambda: self.world.run.update(path=".github/workflows/other.yml"),
            "plan-job-not-successful": lambda: self.world.jobs[0].update(conclusion="failure"),
            "retention-write": lambda: setattr(self.world, "locked", 0),
        }
        for code, arrange in cases.items():
            with self.subTest(code):
                self.world = World()
                self.planned()
                arrange()
                self.assert_refused(code)
                self.assertNotIn(self.CLAIM, self.world.blobs)

    def test_toolchain_change_and_other_checkout_are_refused(self):
        self.planned()
        self.assert_refused("stale-commit", GITHUB_SHA="c" * 40)
        (self.root / "toolchain.json").write_text("changed")
        self.assert_refused("digest-mismatch")
        self.assertNotIn(self.CLAIM, self.world.blobs)

    def test_unusable_recipient_blocks_claim_and_apply(self):
        self.planned()
        self.assert_refused("invalid-configuration", PLAN_AGE_RECIPIENT="nope")
        self.world.fail = {"age"}
        self.assert_refused("invalid-configuration")
        self.assertNotIn(self.CLAIM, self.world.blobs)

    def test_terraform_failure_is_reported_and_stays_consumed(self):
        self.planned()
        self.world.fail = {"apply"}
        self.assertEqual(self.invoke("apply"), 1)
        self.assertIn("code=terraform-apply-failed\n", self.out)
        self.assertIn(self.CLAIM, self.world.blobs)
        self.assertIn("apply.log", self.transcript("apply"))
        self.assertIn(("plans", "foundation/123/1/archive-apply.tar"), self.world.blobs)

    def test_missing_saved_plan_fails_closed(self):
        self.assert_refused("remote-failure")
        self.assertIn("http_status: 404", self.transcript("apply")["diagnostic.txt"])


class ModuleCheckoutTests(unittest.TestCase):
    def test_existing_workspace_and_moved_tag_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            lock = {"schema_version": 1, "modules": {n: {"version": "v0.1.0", "commit": COMMIT} for n in pipeline.MODULES}}
            (root / "modules.lock.json").write_text(json.dumps(lock))
            with patch.object(pipeline, "ROOT", root), patch.object(pipeline, "run", return_value=b"c" * 40):
                with self.assertRaisesRegex(Rejected, "module tag commit mismatch"):
                    pipeline.checkout_modules(root / "log")
                for name in pipeline.MODULES:
                    (root.parent / name).mkdir()
                with self.assertRaisesRegex(Rejected, "module workspace must be clean"):
                    pipeline.checkout_modules(root / "log")

    def test_child_output_goes_to_the_log_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            log, out = Path(tmp) / "log", io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaisesRegex(Rejected, "terraform plan failed"):
                pipeline.run([sys.executable, "-c", "import sys; print('PRIVATE'); sys.exit(1)"], log, "terraform plan failed")
            self.assertEqual(out.getvalue(), "")
            self.assertIn(b"PRIVATE", log.read_bytes())


if __name__ == "__main__":
    unittest.main()
