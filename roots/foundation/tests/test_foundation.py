"""Credential-free checks: verified archive safety and real Terraform cloud-init rendering.

TF_BIN may point to the project-pinned Terraform binary. No Azure provider is used
by the isolated rendering harness, and no guest commands are executed.
"""
import importlib.util
import io
import hashlib
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("extract_bundle", ROOT / "templates/extract-bundle.py")
extractor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(extractor)
download_spec = importlib.util.spec_from_file_location("download_bundle", ROOT / "templates/download-bundle.py")
downloader = importlib.util.module_from_spec(download_spec)
download_spec.loader.exec_module(downloader)
FILES = ["bin/bootstrap-runner.sh", "bin/helm", "src/enrollment.py", "src/bundle.py",
         "charts/controller.tgz", "charts/runners.tgz", "manifest.json"]


class BundleSafety(unittest.TestCase):
    def archive(self, root, extra=()):
        path = root / "bundle.tgz"
        with tarfile.open(path, "w:gz") as archive:
            for name in FILES:
                info = tarfile.TarInfo(name)
                info.size = 4
                info.mode = 0o644
                archive.addfile(info, io.BytesIO(b"test"))
            for info in extra:
                archive.addfile(info)
        return path

    def test_complete_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            extractor.extract(self.archive(root), root / "dest")
            self.assertEqual((root / "dest/bin/helm").stat().st_mode & 0o777, 0o755)

    def test_unsafe_members_rejected_before_writes(self):
        cases = [("../escape", tarfile.REGTYPE), ("/escape", tarfile.REGTYPE),
                 ("link", tarfile.SYMTYPE), ("hardlink", tarfile.LNKTYPE),
                 ("device", tarfile.CHRTYPE), ("./bin/helm", tarfile.REGTYPE)]
        for name, kind in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                member = tarfile.TarInfo(name)
                member.type = kind
                member.linkname = "../escape"
                with self.assertRaises(ValueError):
                    extractor.extract(self.archive(root, [member]), root / "dest")
                self.assertEqual(list((root / "dest").iterdir()), [])
                self.assertFalse((root / "escape").exists())

    def test_stale_destination_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "dest"
            dest.mkdir()
            (dest / "old").symlink_to(root)
            with self.assertRaises(ValueError):
                extractor.extract(self.archive(root), dest)

    def test_unexpected_python_module_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            injected = tarfile.TarInfo("src/json.py")
            with self.assertRaises(ValueError):
                extractor.extract(self.archive(root, [injected]), root / "dest")
            self.assertEqual(list((root / "dest").iterdir()), [])

    def test_identical_bundle_can_retry_but_tampering_cannot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = self.archive(root)
            dest = root / "dest"
            extractor.extract(archive, dest)
            extractor.extract(archive, dest)
            (dest / "src/enrollment.py").write_bytes(b"evil")
            with self.assertRaisesRegex(ValueError, "bytes differ"):
                extractor.extract(archive, dest)
            (dest / "src/enrollment.py").write_bytes(b"test")
            (dest / "src/extra.py").write_text("unexpected")
            with self.assertRaisesRegex(ValueError, "file set differs"):
                extractor.extract(archive, dest)
            (dest / "src/extra.py").unlink()
            (dest / "src/enrollment.py").chmod(0o666)
            with self.assertRaisesRegex(ValueError, "permissions are unsafe"):
                extractor.extract(archive, dest)


class ArtifactAuthentication(unittest.TestCase):
    class Response(io.BytesIO):
        headers = {}

    class Opener:
        def __init__(self, config, payload):
            self.config, self.payload, self.requests = config, payload, []

        def open(self, request, timeout):
            self.requests.append(request)
            if len(self.requests) == 1:
                claims = base64.urlsafe_b64encode(json.dumps({"tid": self.config["tenant_id"]}).encode()).decode().rstrip("=")
                token = {"access_token": "header." + claims + ".signature", "resource": "https://storage.azure.com/"}
                return ArtifactAuthentication.Response(json.dumps(token).encode())
            return ArtifactAuthentication.Response(self.payload)

    def test_selected_uami_and_verified_atomic_download(self):
        config = json.loads(fixture()["runner_bootstrap"]["config_json"])
        opener = self.Opener(config, b"verified fixture")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "artifact"
            downloader.download(config, "https://stfixture.blob.core.windows.net/bootstrap-artifacts/archive.tgz",
                                hashlib.sha256(b"verified fixture").hexdigest(), "stfixture", "bootstrap-artifacts", target, opener)
            self.assertEqual(target.read_bytes(), b"verified fixture")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertTrue(opener.requests[0].full_url.startswith("http://169.254.169.254/metadata/identity/oauth2/token?"))
        self.assertIn("client_id=" + config["enrollment_client_id"], opener.requests[0].full_url)
        self.assertEqual(opener.requests[0].get_header("Metadata"), "true")
        self.assertTrue(opener.requests[1].get_header("Authorization").startswith("Bearer "))

    def test_checksum_failure_and_url_rejected(self):
        config = json.loads(fixture()["runner_bootstrap"]["config_json"])
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "artifact"
            with self.assertRaises(ValueError):
                downloader.download(config, "https://stfixture.blob.core.windows.net/bootstrap-artifacts/archive.tgz",
                                    "a" * 64, "stfixture", "bootstrap-artifacts", target, self.Opener(config, b"bad bytes"))
            self.assertFalse(target.exists())
            self.assertEqual(list(target.parent.iterdir()), [])
            for url in ("https://attacker.invalid/archive.tgz", "https://stfixture.blob.core.windows.net/bootstrap-artifacts/a?sig=secret",
                        "https://stfixture.blob.core.windows.net/bootstrap-artifacts/subdir/a"):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    downloader.download(config, url, "a" * 64, "stfixture", "bootstrap-artifacts", target)
        with self.assertRaises(ValueError):
            downloader.NoRedirect().redirect_request(None, None, None, None, None, None)


def fixture():
    tenant = "11111111-1111-4111-8111-111111111111"
    subscription = "22222222-2222-4222-8222-222222222222"
    client = "33333333-3333-4333-8333-333333333333"
    base = f"/subscriptions/{subscription}/resourceGroups/rg-test"
    config = dict(schema_version=1, tenant_id=tenant, enrollment_client_id=client,
                  vault_uri="https://kv-fixture.vault.azure.net", secret_name="arc-github-app",
                  secret_version="a" * 32, github_owner="idejon-lab", execution_repository="platform-execution",
                  controller_namespace="arc-systems", runner_namespace="arc-runners", pool_name="alz-mgmt-dev",
                  controller_image="ghcr.io/actions/gha-runner-scale-set-controller:fixture@sha256:" + "c" * 64,
                  runner_image="ghcr.io/idejon-lab/terraform-runner@sha256:" + "d" * 64, source_commit="e" * 40)
    return dict(tenant_id=tenant, subscription_id=subscription,
                management_resource_group=dict(name="rg-test", id=base),
                bootstrap_vault=dict(id=base + "/providers/Microsoft.KeyVault/vaults/kv-fixture",
                                     name="kv-fixture", uri=config["vault_uri"] + "/", arc_secret_name="arc-github-app"),
                enrollment_identity=dict(id=base + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/enroll",
                                         client_id=client, principal_id="44444444-4444-4444-8444-444444444444"),
                admin=dict(username="laboperator", ssh_public_key="ssh-ed25519 " + "A" * 44),
                image=dict(publisher="Canonical", offer="ubuntu-24_04-lts", sku="server", version="24.04.202601010"),
                wireguard=dict(operator_public_cidrs=["192.0.2.1/32"], client_public_key="A" * 43 + "="),
                k3s=dict(version="v1.99.1+k3s1", sha256="a" * 64),
                bootstrap_artifacts=dict(account_name="stfixture", container_name="bootstrap-artifacts"),
                runner_bootstrap=dict(bundle_url="https://stfixture.blob.core.windows.net/bootstrap-artifacts/fixture.tgz", bundle_sha256="b" * 64,
                                      config_json=json.dumps(config)), connected_network_inventory_confirmed=True)


class NvaFirewall(unittest.TestCase):
    rules = (ROOT / "templates/nftables.tftpl").read_text()

    def test_tunnel_client_may_query_dns_only_from_its_own_address_on_wg0(self):
        for protocol in ("udp", "tcp"):
            self.assertIn(f'iifname "wg0" ip saddr 172.30.240.2 {protocol} dport 53 accept', self.rules)
        # No unrestricted DNS rule, and the default-drop policy stays.
        for line in self.rules.splitlines():
            if "dport 53" in line:
                self.assertIn("ip saddr", line)
        self.assertIn("policy drop", self.rules)

    def test_dns_rules_sit_in_the_input_chain(self):
        input_chain = self.rules.split("chain input")[1].split("chain forward")[0]
        self.assertEqual(input_chain.count("dport 53 accept"), 4)


class RenderedCloudInit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.harness = Path(cls.temp.name)
        cls.tf = os.environ.get("TF_BIN", "terraform")
        # Use the actual variables, locals/templates and lifecycle guards, with only
        # terraform_data (the built-in provider). No Azure resources/data/backends.
        for filename in ("variables.tf", "cloud-init.tf"):
            shutil.copy(ROOT / filename, cls.harness / filename)
        shutil.copytree(ROOT / "templates", cls.harness / "templates")
        main = (ROOT / "main.tf").read_text()
        guard = main[main.index('resource "terraform_data"'):main.index('module "network"')]
        (cls.harness / "main.tf").write_text('locals {\n nva_ip = "10.64.0.4"\n runner_ip = "10.64.1.4"\n}\n' + guard)
        result = cls.run_tf("init", "-backend=false", "-input=false", "-no-color")
        if result.returncode:
            raise RuntimeError(result.stderr + result.stdout)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    @classmethod
    def run_tf(cls, *args, stdin=None):
        return subprocess.run([cls.tf, f"-chdir={cls.harness}", *args], text=True,
                              input=stdin, capture_output=True, timeout=60)

    def write_fixture(self, values):
        (self.harness / "fixture.tfvars.json").write_text(json.dumps(values))

    def test_render_and_shell_syntax(self):
        self.write_fixture(fixture())
        result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                             stdin='jsonencode({nva=yamldecode(local.nva_cloud_init),runner=yamldecode(local.runner_cloud_init)})\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        rendered = json.loads(json.loads(result.stdout))
        for config in rendered.values():
            for item in config["write_files"]:
                if item["content"].startswith("#!/bin/sh"):
                    syntax = subprocess.run(["/bin/sh", "-n"], input=item["content"], text=True, capture_output=True)
                    self.assertEqual(syntax.returncode, 0, syntax.stderr)
        files = {item["path"]: item for item in rendered["runner"]["write_files"]}
        k3s = files["/etc/rancher/k3s/config.yaml"]["content"]
        self.assertIn('"secrets-encryption": true', k3s)
        self.assertIn('"write-kubeconfig-mode": "0600"', k3s)
        self.assertNotIn('"bind-address"', k3s)  # Preserve loopback for local kubectl.
        self.assertIn("python3", rendered["runner"]["packages"])
        self.assertLess(len(json.dumps(rendered["runner"]).encode()), 65536)

    def test_k3s_only_then_enrollment_preserves_vm_custom_data(self):
        results = []
        for enabled in (False, True):
            values = fixture()
            if not enabled:
                values["runner_bootstrap"] = None
            self.write_fixture(values)
            result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                                 stdin='jsonencode({custom_data=local.runner_cloud_init,extension=local.runner_ready_script})\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            rendered = json.loads(json.loads(result.stdout))
            syntax = subprocess.run(["/bin/sh", "-n"], input=rendered["extension"], text=True, capture_output=True)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)
            results.append(rendered)
        self.assertEqual(results[0]["custom_data"], results[1]["custom_data"])
        self.assertNotIn("python3 /usr/local/sbin/idejon-download-bundle.py", results[0]["extension"])
        self.assertIn("python3 /usr/local/sbin/idejon-download-bundle.py", results[1]["extension"])
        self.assertIn("ConditionPathExists=!/var/lib/idejon-lab/enrollment.json", results[0]["custom_data"])

    # SHA-256 of the custom data rendered by unmodified main (fixture above, runner_bootstrap null or enabled)
    # and of the NVA custom data. Computed by rendering main's roots/foundation with this harness.
    MAIN_RUNNER_CUSTOM_DATA_SHA256 = "e6355d4a56801a8fe7e93113e15fdad5d2de612975b9183b5c2f55f33bc51809"
    MAIN_NVA_CUSTOM_DATA_SHA256 = "333c9b13a4c2daed2d1c785a1df9baf31877ffc7e9545631f19ae66862da9191"

    def render(self, generation=None, enrollment=True):
        values = fixture()
        if not enrollment:
            values["runner_bootstrap"] = None
        if generation is not None:
            values["runner_rebuild_generation"] = generation
        self.write_fixture(values)
        result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                             stdin='jsonencode({runner=local.runner_cloud_init,nva=local.nva_cloud_init})\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(json.loads(result.stdout))

    @staticmethod
    def digest(text):
        return hashlib.sha256(text.encode()).hexdigest()

    def test_empty_generation_renders_main_runner_custom_data_byte_for_byte(self):
        for enrollment in (False, True):
            for generation in (None, ""):
                with self.subTest(enrollment=enrollment, generation=generation):
                    rendered = self.render(generation, enrollment)
                    self.assertEqual(self.digest(rendered["runner"]), self.MAIN_RUNNER_CUSTOM_DATA_SHA256)
                    self.assertNotIn("rebuild-generation", rendered["runner"])

    def test_nva_custom_data_is_identical_for_every_generation(self):
        for generation in (None, "", "drill-1", "drill-2", "a" * 32):
            with self.subTest(generation=generation):
                rendered = self.render(generation)
                self.assertEqual(self.digest(rendered["nva"]), self.MAIN_NVA_CUSTOM_DATA_SHA256)

    def test_non_empty_generation_changes_runner_custom_data_only(self):
        default = self.render()["runner"]
        one = self.render("drill-1")["runner"]
        two = self.render("drill-2")["runner"]
        self.assertNotEqual(one, default)
        self.assertNotEqual(two, default)
        self.assertNotEqual(one, two)
        self.assertEqual(one.count("/etc/idejon-lab/rebuild-generation"), 1)
        self.assertNotIn("/etc/idejon-lab/rebuild-generation", default)
        self.assertIn("drill-1", one)
        self.assertIn("drill-2", two)

    def test_invalid_generation_is_rejected_at_plan(self):
        for value in ("bad value", "x" * 33, "semi;colon"):
            with self.subTest(value=value):
                values = fixture()
                values["runner_rebuild_generation"] = value
                self.write_fixture(values)
                result = self.run_tf("plan", "-refresh=false", "-input=false", "-no-color", "-var-file=fixture.tfvars.json")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Use up to 32 letters", result.stderr)

    def test_invalid_public_input_fails_without_azure(self):
        for update, expected in [(dict(connected_network_inventory_confirmed=False), "Confirm the address allocation"),
                                 (dict(k3s=dict(version="latest", sha256="a" * 64)), "exact K3s release")]:
            with self.subTest(update=update):
                values = fixture()
                values.update(update)
                self.write_fixture(values)
                result = self.run_tf("plan", "-refresh=false", "-input=false", "-no-color", "-var-file=fixture.tfvars.json")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
        values = fixture()
        config = json.loads(values["runner_bootstrap"]["config_json"])
        config["github_app_private_key"] = "not-allowed"
        values["runner_bootstrap"]["config_json"] = json.dumps(config)
        self.write_fixture(values)
        result = self.run_tf("plan", "-refresh=false", "-input=false", "-no-color", "-var-file=fixture.tfvars.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unknown fields", result.stderr)
        values = fixture()
        values["runner_bootstrap"]["bundle_url"] = "https://example.invalid/archive';touch /tmp/unsafe;#"
        self.write_fixture(values)
        result = self.run_tf("plan", "-refresh=false", "-input=false", "-no-color", "-var-file=fixture.tfvars.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HTTPS URL", result.stderr)


class K3sReadinessScripts(unittest.TestCase):
    """Run the real rendered scripts against stubs on a fake clock. No Kubernetes, root or cloud."""

    # Mirrors kubectl: a duration flag without a unit is rejected before anything else.
    K3S = """#!/bin/sh
if [ "$1" = secrets-encrypt ]; then echo 'Encryption Status: Enabled'; exit 0; fi
if [ "$2" = get ]; then echo 'FIXTURE-NODE-LIST'; exit 0; fi
for arg in "$@"; do
  case "$arg" in
    --timeout=*) echo "${arg#--timeout=}" | grep -Eq '^[0-9]+(ms|s|m|h)$' ||
      { echo 'error: time: missing unit in duration' >&2; exit 1; } ;;
  esac
done
n=$(($(cat "$FIXTURE/calls") + 1)); echo $n > "$FIXTURE/calls"
[ "$n" -ge "$READY_AT" ] && exit 0
echo 'error: no matching resources found' >&2; exit 1
"""

    @classmethod
    def setUpClass(cls):
        RenderedCloudInit.setUpClass.__func__(cls)

    tearDownClass = RenderedCloudInit.__dict__["tearDownClass"]
    run_tf = RenderedCloudInit.__dict__["run_tf"]
    write_fixture = RenderedCloudInit.write_fixture

    def scripts(self):
        values = fixture()
        values["runner_bootstrap"] = None
        self.write_fixture(values)
        result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                             stdin='jsonencode({init=yamldecode(local.runner_cloud_init),ready=local.runner_ready_script})\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        rendered = json.loads(json.loads(result.stdout))
        init = next(f["content"] for f in rendered["init"]["write_files"] if f["path"] == "/usr/local/sbin/idejon-k3s-init")
        return {"k3s-init": init, "k3s-ready": rendered["ready"]}

    def execute(self, script, ready_at):
        """Return (result, kubectl wait calls, fake seconds elapsed)."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "calls").write_text("0")
            (tmp / "clock").write_text("0")
            (tmp / "k3s-ready").write_text("")
            stubs = {
                "k3s": self.K3S,
                "date": '#!/bin/sh\ncat "$FIXTURE/clock"\n',
                "sleep": '#!/bin/sh\necho $(($(cat "$FIXTURE/clock") + $1)) > "$FIXTURE/clock"\n',
                "timeout": '#!/bin/sh\nshift\nexec "$@"\n',
                "stat": "#!/bin/sh\necho 600:root\n",
            }
            stubs.update({name: "#!/bin/sh\nexit 0\n" for name in
                          ("cloud-init", "systemctl", "curl", "sha256sum", "install", "rm", "touch")})
            for name, body in stubs.items():
                (tmp / name).write_text(body)
                (tmp / name).chmod(0o755)
            for old, new in (("/usr/local/bin/k3s", str(tmp / "k3s")), ("/usr/bin/timeout", "timeout"),
                             ("/var/lib/idejon-lab", str(tmp))):
                script = script.replace(old, new)
            env = os.environ | {"PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}",
                                "FIXTURE": str(tmp), "READY_AT": str(ready_at)}
            result = subprocess.run(["/bin/sh"], input=script, text=True, capture_output=True, timeout=60, env=env)
            return result, int((tmp / "calls").read_text()), int((tmp / "clock").read_text())

    def test_ready_node_succeeds(self):
        for name, script in self.scripts().items():
            with self.subTest(name):
                result, calls, _ = self.execute(script, ready_at=1)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, 1)

    def test_waits_while_no_node_is_registered(self):
        for name, script in self.scripts().items():
            with self.subTest(name):
                result, calls, _ = self.execute(script, ready_at=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, 30)

    def test_gives_up_after_six_minutes_and_explains(self):
        for name, script in self.scripts().items():
            with self.subTest(name):
                result, _, elapsed = self.execute(script, ready_at=10**6)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(360 <= elapsed <= 370, elapsed)
                self.assertIn("no matching resources found", result.stderr)
                self.assertIn("FIXTURE-NODE-LIST", result.stderr)


if __name__ == "__main__":
    unittest.main()
