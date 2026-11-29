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


if __name__ == "__main__":
    unittest.main()
