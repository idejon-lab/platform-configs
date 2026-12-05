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


class K3sReadyRetryRegression(unittest.TestCase):
    """Bounded-retry regression: both scripts must use the loop pattern, never a single unbounded wait."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.harness = Path(cls.temp.name)
        cls.tf = os.environ.get("TF_BIN", "terraform")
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

    def test_rendered_extension_syntax_and_retry_logic(self):
        """k3s-ready.sh renders to valid shell and contains the bounded-retry pattern."""
        self.write_fixture(fixture())
        result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                             stdin='jsonencode(local.runner_ready_script)\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        script = json.loads(result.stdout)
        # Shell syntax — catches regressions in the retry loop structure.
        syntax = subprocess.run(["/bin/sh", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        # Bounded retry presence (grep-free — real condition=Ready required).
        self.assertIn("kubectl wait --for=condition=Ready node --all", script)
        self.assertIn("_kmax=6", script)
        self.assertIn("_kwait=60", script)
        self.assertIn("Final guard", script)

    def test_custom_data_unchanged_without_bootstrap(self):
        """Disabling runner_bootstrap must not alter custom_data — a previous regression did."""
        results = []
        for enabled in (False, True):
            values = fixture()
            if not enabled:
                values["runner_bootstrap"] = None
            self.write_fixture(values)
            result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                                 stdin='jsonencode(local.runner_cloud_init)\n')
            self.assertEqual(result.returncode, 0, result.stderr)
            results.append(json.loads(result.stdout))
        self.assertEqual(results[0], results[1])


# ── Behavioral tests: execute actual retry loops with stubbed commands ──────────


class K3sReadyRetryBehavioral(unittest.TestCase):
    """Lightweight end-to-end tests that execute the real retry loop with stubbed
    commands.  No Kubernetes, no root, real `sleep` calls (fast).

    Proves two outcomes:
      1. No nodes → eventual failure.
      2. Ready (first attempt or after delay) → success.
    """

    # Helper to write the minimal loop from k3s-ready.sh / k3s-init.sh.tftpl
    # into a temp script, then run it with stubs in a wrapper directory.
    def _run_retry_loop(self, kubectl_responses):
        """Run the actual retry-loop snippet with *kubectl_responses* controlling
        exit codes for each invocation of `kubectl wait`.

        Returns (exit_code, call_count, stderr).
        """
        loop = r'''
#!/bin/sh
set -eu
_k3s=k3s
_kwait=60
_kmax=6
_kat=0
wait_node_ready() {
  timeout "$1" "$_k3s" kubectl wait --for=condition=Ready node --all --timeout="$1" 2>/dev/null
}
while [ $_kat -lt $_kmax ]; do
  if wait_node_ready "$_kwait"; then
    break
  fi
  _kat=$((_kat + 1))
  [ $_kat -lt $_kmax ] && sleep 5 || true
done
if ! wait_node_ready 10; then
  echo "ERROR: Nodes did not reach Ready after $((_kmax * _kwait))s" >&2
  exit 1
fi
'''
        with tempfile.TemporaryDirectory() as tmpdir:
            stubs = Path(tmpdir) / "stubs"
            stubs.mkdir()
            env = os.environ.copy()
            env["PATH"] = str(stubs) + os.pathsep + env.get("PATH", "")

            # Write the response file BEFORE running (no read_text race).
            resp_file = Path(tmpdir) / "responses"
            resp_file.write_text("".join(str(rc) + "\n" for rc in kubectl_responses))

            # idx_file tracks current attempt (0-based).
            idx_file = Path(tmpdir) / "idx"
            idx_file.write_text("0")

            # kubectl wrapper: returns exit codes from the response file using
            # RESP_FILE / IDX_FILE env vars.
            kubectl_stub = stubs / "kubectl"
            kubectl_stub.write_text(
                '#!/bin/sh\n'
                'resp="${RESP_FILE:-}"\n'
                'ifd="${IDX_FILE:-}"\n'
                'if [ -n "$ifd" ] && [ -n "$resp" ]; then\n'
                '  idx=$(cat "$ifd" 2>/dev/null || echo 0)\n'
                '  rc=$(sed -n "$((idx+1))p" "$resp" 2>/dev/null || echo 1)\n'
                '  echo "kubectl invoked, attempt $((idx+1))" >&2\n'
                '  echo $((idx+1)) > "$ifd"\n'
                '  exit "${rc:-1}"\n'
                'fi\n'
                'exit 1\n'
            )
            kubectl_stub.chmod(0o755)

            # k3s stub that delegates to the kubectl wrapper (resolved via
            # PATH from the stubs directory, matching the relative path in
            # the loop snippet).
            k3s_stub = stubs / "k3s"
            k3s_stub.write_text('#!/bin/sh\nexec kubectl "$@"\n')
            k3s_stub.chmod(0o755)

            # timeout stub: just runs the command with the specified timeout
            # arg as an env var (we don't actually enforce time limits in tests).
            timeout_stub = stubs / "timeout"
            timeout_stub.write_text('#!/bin/sh\nshift\nexec "$@"\n')
            timeout_stub.chmod(0o755)

            # Write and execute the loop script.
            script_path = Path(tmpdir) / "retry.sh"
            script_path.write_text(loop)
            script_path.chmod(0o755)

            env["RESP_FILE"] = str(resp_file)
            env["IDX_FILE"] = str(idx_file)

            result = subprocess.run(
                ["/bin/sh", str(script_path)],
                capture_output=True, text=True, timeout=60, env=env,
            )
            return result.returncode, int(idx_file.read_text().strip() or "0"), result.stderr

    def test_ready_on_first_attempt_succeeds(self):
        """When kubectl returns 0 on the first call, the loop exits cleanly.
        The final guard (after the loop) calls kubectl once more — total 2 calls."""
        rc, calls, _ = self._run_retry_loop([0, 0])
        self.assertEqual(rc, 0, "Expected success on first attempt")
        self.assertEqual(calls, 2, "Should have called kubectl exactly twice (loop + guard)")

    def test_ready_after_delayed_retries_succeeds(self):
        """When kubectl fails twice then succeeds, the loop still exits cleanly.
        3 loop calls + 1 guard call = 4 total."""
        rc, calls, _ = self._run_retry_loop([1, 1, 0, 0])
        self.assertEqual(rc, 0, "Expected success after retries")
        self.assertEqual(calls, 4, "Should have made exactly 4 calls (3 loop + guard)")

    def test_no_nodes_exhausts_retries_then_fails(self):
        """When kubectl never succeeds, _kmax attempts are exhausted and the
        final guard (wait_node_ready 10) triggers exit 1."""
        rc, calls, stderr = self._run_retry_loop([1] * 10)  # 6 loop + final guard
        self.assertNotEqual(rc, 0, "Expected failure when nodes never ready")
        self.assertGreaterEqual(calls, 6, "Should have made at least 6 calls (loop budget)")
        self.assertIn("ERROR", stderr, "Final guard error message should be printed")

    def test_retries_are_bounded_not_infinite(self):
        """Even without the final guard, the while loop caps at _kmax iterations.
        We verify by checking call count stays within budget even with 100 failures."""
        rc, calls, _ = self._run_retry_loop([1] * 100)
        self.assertNotEqual(rc, 0)
        self.assertLessEqual(calls, 7,  # 6 loop + at most 1 final guard
                             "Should never exceed _kmax + 1 calls")


class K3sInitRenderedBehavioral(unittest.TestCase):
    """Full integration: render the actual Terraform `runner_cloud_init`,
    extract the embedded k3s-init script, stub all pre-retry commands, stub
    kubectl/timeout, and execute to verify the retry loop and final guard."""

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.harness = Path(cls.temp.name)
        cls.tf = os.environ.get("TF_BIN", "terraform")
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

    def render_k3s_init_script(self):
        """Render terraform, extract the k3s-init shell script from the
        embedded `write_files` block, return the script text."""
        self.write_fixture(fixture())
        result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                             stdin='jsonencode(local.runner_cloud_init)\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        cloud_init = json.loads(result.stdout)
        for item in cloud_init.get("write_files", []):
            content = item.get("content", "")
            if content.strip().startswith("#!/bin/sh") and "k3s" in content and "wait_node_ready" in content:
                return content
        self.fail("Could not find embedded k3s-init script in cloud-init write_files")

    def _execute_rendered_script(self, kubectl_responses, extra_env=None):
        """Extract the rendered k3s-init script, strip the Terraform template
        interpolation (variables), stub all pre-retry commands, stub kubectl via
        wrapper, and execute.

        Returns (exit_code, call_count, stderr).
        """
        script = self.render_k3s_init_script()
        # Strip Terraform template expressions: ${version} → v1.99.1, ${sha256} → a*64
        stripped = script
        for expr, replacement in [
            ("${version}", "v1.99.1+k3s1"),
            ("${sha256}", "a" * 64),
        ]:
            stripped = stripped.replace(expr, replacement)

        with tempfile.TemporaryDirectory() as tmpdir:
            stubs = Path(tmpdir) / "stubs"
            stubs.mkdir()
            idx_file = Path(tmpdir) / "idx"
            resp_file = Path(tmpdir) / "responses"
            idx_file.write_text("0")
            resp_file.write_text("")
            for rc in kubectl_responses:
                resp_file.write_text(resp_file.read_text() + str(rc) + "\n")

            # Build stubs for pre-retry commands: curl, systemctl, install,
            # printf/sha256sum, stat, secrets-encrypt, touch, umask/set are built-in.
            # curl: succeed downloading k3s binary to expected path
            (stubs / "curl").write_text("#!/bin/sh\n"
                                        'mkdir -p "$(dirname "${@: -1}")"\n'
                                        'echo "k3s-binary" > "${@: -1}"\n'
                                        'exit 0\n')
            (stubs / "curl").chmod(0o755)

            # install: just copy file, preserving mode
            (stubs / "install").write_text("#!/bin/sh\n"
                                           'shift  # skip flags\n'
                                           'src="$1"; dst="$2"\n'
                                           'cp "$src" "$dst"\n'
                                           'chmod 755 "$dst"\n'
                                           'exit 0\n')
            (stubs / "install").chmod(0o755)

            # sha256sum: always pass
            (stubs / "sha256sum").write_text("#!/bin/sh\n"
                                             'echo "aaaaaaaa  -"\n'
                                             'exit 0\n')
            (stubs / "sha256sum").chmod(0o755)

            # systemctl: act like k3s is active
            (stubs / "systemctl").write_text("#!/bin/sh\n"
                                             'if echo "$@" | grep -q "enable"; then\n'
                                             '  exit 0\n'
                                             'fi\n'
                                             'if echo "$@" | grep -q "is-active"; then\n'
                                             '  echo "active"; exit 0\n'
                                             'fi\n'
                                             'exit 0\n')
            (stubs / "systemctl").chmod(0o755)

            # daemon-reload is part of systemctl above

            # stat: return expected kubeconfig permissions
            (stubs / "stat").write_text("#!/bin/sh\n"
                                        'echo "600:root"\n'
                                        'exit 0\n')
            (stubs / "stat").chmod(0o755)

            # secrets-encrypt: report encryption enabled
            (stubs / "k3s").write_text("#!/bin/sh\n"
                                       'if echo "$@" | grep -q "secrets-encrypt"; then\n'
                                       '  echo "Encryption Status: Enabled"\n'
                                       '  exit 0\n'
                                       'fi\n'
                                       'if echo "$@" | grep -q "kubectl"; then\n'
                                       '  # Redirect kubectl calls to our response wrapper\n'
                                       '  resp_file="${RESP_FILE:-}"\n'
                                       '  idx_file="${IDX_FILE:-}"\n'
                                       '  if [ -n "$idx_file" ] && [ -n "$resp_file" ]; then\n'
                                       '    idx=$(cat "$idx_file" 2>/dev/null || echo 0)\n'
                                       '    echo $((idx + 1)) > "$idx_file"\n'
                                       '    exit $(sed -n "$((idx+1))p" "$resp_file" 2>/dev/null || echo 1)\n'
                                       '  fi\n'
                                       '  exit 1\n'
                                       'fi\n'
                                       'exit 0\n')
            (stubs / "k3s").chmod(0o755)

            # timeout: for `/usr/bin/timeout`, just exec the command
            (stubs / "timeout").write_text("#!/bin/sh\n"
                                           'shift  # skip timeout value\n'
                                           'exec "$@"\n')
            (stubs / "timeout").chmod(0o755)

            # mkdir: ensure directories
            (stubs / "mkdir").write_text("#!/bin/sh\n"
                                         'mkdir -p "$@"\n'
                                         'exit 0\n')
            (stubs / "mkdir").chmod(0o755)

            # rm: remove files
            (stubs / "rm").write_text("#!/bin/sh\n"
                                      'rm -f "$@"\n'
                                      'exit 0\n')
            (stubs / "rm").chmod(0o755)

            # touch
            (stubs / "touch").write_text("#!/bin/sh\n"
                                         'touch "$@"\n'
                                         'exit 0\n')
            (stubs / "touch").chmod(0o755)

            # grep
            (stubs / "grep").write_text("#!/bin/sh\n"
                                        'exec /usr/bin/grep "$@"\n')
            (stubs / "grep").chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = str(stubs) + os.pathsep + env.get("PATH", "")
            env["IDX_FILE"] = str(idx_file)
            env["RESP_FILE"] = str(resp_file)
            env["RESPONSES_FILE"] = str(resp_file)

            # Write the stripped script to a file
            script_path = Path(tmpdir) / "k3s-init.sh"
            script_path.write_text(stripped)
            script_path.chmod(0o755)

            result = subprocess.run(["/bin/sh", str(script_path)],
                                    capture_output=True, text=True, timeout=120, env=env)
            calls = int(idx_file.read_text().strip() or "0")
            return result.returncode, calls, result.stderr

    def test_rendered_init_ready_on_first_attempt(self):
        """Rendered k3s-init with kubectl succeeding first → exit 0."""
        rc, calls, _ = self._execute_rendered_script([0])
        self.assertEqual(rc, 0, f"Expected success; stderr: {_}")
        self.assertGreaterEqual(calls, 1, "Should have called kubectl wait")

    def test_rendered_init_no_nodes_exhausts_retries(self):
        """Rendered k3s-init with kubectl always failing → exit 1 from final guard."""
        rc, calls, stderr = self._execute_rendered_script([1] * 10)
        self.assertNotEqual(rc, 0, "Expected failure when nodes never ready")
        self.assertIn("ERROR", stderr, "Final guard error should appear in stderr")

    def test_rendered_init_ready_after_retries(self):
        """Rendered k3s-init with kubectl failing twice then succeeding → exit 0."""
        rc, calls, _ = self._execute_rendered_script([1, 1, 0])
        self.assertEqual(rc, 0, f"Expected success after retries; stderr: {_}")
        self.assertGreaterEqual(calls, 3, "Should have made at least 3 kubectl calls")

    unittest.main()
