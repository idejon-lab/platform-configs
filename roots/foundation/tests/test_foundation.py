"""Credential-free checks: verified archive safety and real Terraform cloud-init rendering.

TF_BIN may point to the project-pinned Terraform binary. No Azure provider is used
by the isolated rendering harness, and no guest commands are executed.
"""
import importlib.util
import io
import ipaddress
import hashlib
import base64
import json
import os
import re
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
        # The environment list, without the Azure resource that follows it.
        environments = (ROOT / "environment_network.tf").read_text()
        (cls.harness / "environments.tf").write_text(environments[:environments.index('resource "')])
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


class NvaEnvironmentFirewall(unittest.TestCase):
    """The ruleset the NVA extension installs, and the script that installs it. nft is never run here."""

    WORKLOADS = "10.65.1.0/24"
    RULE = re.compile(r'(?:iifname "(\w+)" )?ip saddr (\S+) ip daddr (!= @internal_v4|\S+) (tcp|udp) dport (?:\{ ([\d, ]+) \}|(\d+)) accept')

    @classmethod
    def setUpClass(cls):
        RenderedCloudInit.setUpClass.__func__(cls)
        (cls.harness / "fixture.tfvars.json").write_text(json.dumps(fixture()))
        result = cls.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                            stdin='jsonencode({nva=yamldecode(local.nva_cloud_init),raw=local.nva_cloud_init,ready=local.nva_ready_script})\n')
        if result.returncode:
            raise RuntimeError(result.stderr)
        rendered = json.loads(json.loads(result.stdout))
        cls.custom_data = rendered["raw"]
        cls.script = rendered["ready"]
        cls.base = next(f["content"] for f in rendered["nva"]["write_files"] if f["path"] == "/etc/nftables.conf")
        cls.readiness = (ROOT / "templates/nva-ready.sh").read_text()
        cls.update = cls.script[len(cls.readiness):]
        cls.rules = cls.update.split("<<'IDEJON_NFTABLES'\n")[1].split("IDEJON_NFTABLES\n")[0]

    tearDownClass = RenderedCloudInit.__dict__["tearDownClass"]
    run_tf = RenderedCloudInit.__dict__["run_tf"]

    @staticmethod
    def chain(rules, table, name):
        body = rules.split(f"table {table} {{")[1].split(f" chain {name} {{\n")[1].split("\n }\n")[0]
        return [line.strip() for line in body.splitlines()]

    def forwarded(self, rules, interface, source, destination, protocol, port):
        """Verdict for the first packet of a connection crossing the NVA."""
        table = rules.split("table inet idejon_filter {")[1].split("table ip idejon_nat")[0]
        internal = [ipaddress.ip_network(n) for n in re.search(r"set internal_v4 \{.*elements = \{ (.*?) \}", table).group(1).split(", ")]
        lines = self.chain(rules, "inet idejon_filter", "forward")
        self.assertEqual(lines[:3], ["type filter hook forward priority 0; policy drop;",
                                     "ct state established,related accept", "ct state invalid drop"])
        source, destination = ipaddress.ip_address(source), ipaddress.ip_address(destination)
        for line in lines[3:]:
            match = self.RULE.fullmatch(line)
            self.assertIsNotNone(match, f"unreviewed rule shape: {line}")
            iif, saddr, daddr, proto, ports, single = match.groups()
            to = not any(destination in n for n in internal) if daddr.startswith("!=") else destination in ipaddress.ip_network(daddr)
            if ((iif is None or iif == interface) and source in ipaddress.ip_network(saddr) and to and proto == protocol
                    and port in [int(p) for p in (ports or single).split(",")]):
                return "accept"
        return "drop"

    def test_custom_data_is_unchanged_and_carries_no_environment_rule(self):
        self.assertEqual(hashlib.sha256(self.custom_data.encode()).hexdigest(), RenderedCloudInit.MAIN_NVA_CUSTOM_DATA_SHA256)
        self.assertNotIn("10.65.", self.custom_data)
        self.assertNotIn("10.64.0.0/12", self.custom_data)
        self.assertEqual(self.base.count("elements = { 10.64.0.0/16, 172.30.240.0/24 }"), 2)
        self.assertEqual(self.forwarded(self.base, "eth0", "10.65.1.4", "1.1.1.1", "tcp", 443), "drop")

    def test_extension_changes_and_keeps_the_readiness_checks(self):
        self.assertTrue(self.script.startswith(self.readiness))
        self.assertNotEqual(self.script, self.readiness)
        syntax = subprocess.run(["/bin/sh", "-n"], input=self.script, text=True, capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertLess(self.update.index('nft -c -f "$new"'), self.update.index('mv -f "$new" "$conf"'))
        self.assertLess(self.update.index('mv -f "$new" "$conf"'), self.update.rindex('nft -f "$conf"'))
        self.assertNotIn("${", self.script)
        self.assertNotIn("%{", self.script)

    def test_ruleset_differs_from_custom_data_only_by_the_environment_rules(self):
        self.assertEqual(self.rules.count("elements = { 10.64.0.0/12, 172.30.240.0/24 }"), 2)
        added = [line.strip() for line in self.rules.splitlines() if line not in self.base.splitlines()]
        self.assertEqual(added, [
            "set internal_v4 { type ipv4_addr; flags interval; elements = { 10.64.0.0/12, 172.30.240.0/24 }; }",
            'iifname "wg0" ip saddr 172.30.240.2 ip daddr 10.65.1.0/24 tcp dport { 22, 443, 6443 } accept',
            "ip saddr 10.65.1.0/24 ip daddr != @internal_v4 tcp dport { 80, 443 } accept",
            "ip saddr 10.65.1.0/24 ip daddr != @internal_v4 udp dport 123 accept",
            "set internal_v4 { type ipv4_addr; flags interval; elements = { 10.64.0.0/12, 172.30.240.0/24 }; }",
            "ip saddr 10.65.1.0/24 ip daddr != @internal_v4 masquerade",
        ])
        removed = [line.strip() for line in self.base.splitlines() if line not in self.rules.splitlines()]
        self.assertEqual(removed, ["set internal_v4 { type ipv4_addr; flags interval; elements = { 10.64.0.0/16, 172.30.240.0/24 }; }"] * 2)
        # Input chain, and with it NVA DNS and SSH, is exactly as before: nothing admits dev01.
        self.assertEqual(self.chain(self.rules, "inet idejon_filter", "input"), self.chain(self.base, "inet idejon_filter", "input"))
        self.assertIn("policy drop", self.chain(self.rules, "inet idejon_filter", "input")[0])
        self.assertNotIn("10.65.", "\n".join(self.chain(self.rules, "inet idejon_filter", "input")))
        self.assertEqual(self.chain(self.rules, "ip idejon_nat", "postrouting")[1:], [
            "ip saddr 10.64.1.0/24 ip daddr != @internal_v4 masquerade",
            "ip saddr 10.65.1.0/24 ip daddr != @internal_v4 masquerade"])

    def test_no_environments_installs_the_custom_data_ruleset_again(self):
        path = self.harness / "environments.tf"
        original = path.read_text()
        emptied = re.sub(r"environments = \{.*?\n  \}", "environments = {}", original, flags=re.S)
        self.assertNotEqual(emptied, original)
        self.assertNotIn("10.65.", emptied)
        try:
            path.write_text(emptied)
            result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color", stdin="jsonencode(local.nva_ready_script)\n")
        finally:
            path.write_text(original)
        self.assertEqual(result.returncode, 0, result.stderr)
        script = json.loads(json.loads(result.stdout))
        self.assertEqual(script.split("<<'IDEJON_NFTABLES'\n")[1].split("IDEJON_NFTABLES\n")[0], self.base)
        self.assertNotIn("10.65.", script)
        self.assertNotIn("10.64.0.0/12", script)

    def test_allowed_flows(self):
        for flow in [("wg0", "172.30.240.2", "10.65.1.4", "tcp", 22), ("wg0", "172.30.240.2", "10.65.1.4", "tcp", 443),
                     ("wg0", "172.30.240.2", "10.65.1.4", "tcp", 6443), ("eth0", "10.65.1.4", "1.1.1.1", "tcp", 80),
                     ("eth0", "10.65.1.4", "1.1.1.1", "tcp", 443), ("eth0", "10.65.1.4", "20.60.0.1", "udp", 123),
                     # Unchanged: the tunnel into management and runner egress.
                     ("wg0", "172.30.240.2", "10.64.1.4", "tcp", 6443), ("eth0", "10.64.1.4", "1.1.1.1", "tcp", 443),
                     ("eth0", "10.64.1.4", "20.60.0.1", "udp", 123)]:
            with self.subTest(flow=flow):
                self.assertEqual(self.forwarded(self.rules, *flow), "accept")

    def test_everything_else_from_or_to_dev01_meets_the_drop_policy(self):
        for flow in [("eth0", "10.65.1.4", "10.64.2.4", "tcp", 443), ("eth0", "10.65.1.4", "10.64.2.5", "tcp", 443),
                     ("eth0", "10.65.1.4", "10.64.1.4", "tcp", 22), ("eth0", "10.65.1.4", "10.64.1.4", "tcp", 6443),
                     ("eth0", "10.65.1.4", "10.64.3.4", "tcp", 443), ("eth0", "10.65.1.4", "10.66.1.4", "tcp", 443),
                     ("eth0", "10.65.1.4", "10.79.255.254", "tcp", 443), ("eth0", "10.65.1.4", "172.30.240.2", "tcp", 443),
                     ("eth0", "10.65.1.4", "1.1.1.1", "tcp", 25), ("eth0", "10.65.1.4", "1.1.1.1", "tcp", 22),
                     ("eth0", "10.65.1.4", "1.1.1.1", "udp", 53), ("eth0", "10.65.1.4", "1.1.1.1", "udp", 443),
                     # Only the workloads subnet, only the tunnel client, only three ports.
                     ("eth0", "10.65.2.4", "1.1.1.1", "tcp", 443), ("wg0", "172.30.240.2", "10.65.2.4", "tcp", 443),
                     ("wg0", "172.30.240.2", "10.65.1.4", "tcp", 80), ("wg0", "172.30.240.3", "10.65.1.4", "tcp", 22),
                     ("eth0", "172.30.240.2", "10.65.1.4", "tcp", 22), ("wg0", "172.30.240.2", "10.66.1.4", "tcp", 22),
                     # The runner cannot use the NVA to reach dev01 or any other pool address.
                     ("eth0", "10.64.1.4", "10.65.1.4", "tcp", 443), ("eth0", "10.64.1.4", "10.66.1.4", "tcp", 443)]:
            with self.subTest(flow=flow):
                self.assertEqual(self.forwarded(self.rules, *flow), "drop")

    # Lists only the set or chain asked for, from the ruleset last loaded, as nft does.
    NFT = """#!/usr/bin/python3
import os, shutil, sys
from pathlib import Path
fixture, args = Path(os.environ["FIXTURE"]), sys.argv[1:]
with open(fixture / "nft.log", "a") as log:
    log.write(" ".join(args) + "\\n")
if args[0] == "-c":
    sys.exit(1 if os.environ["NFT_CHECK_FAILS"] else 0)
if args[0] == "-f":
    if os.environ["NFT_LOAD_FAILS"]:
        sys.exit(1)
    # A fault in the first load only, so that the reload of the restored file is a faithful one.
    lost = os.environ["NFT_LOAD_LOSES"] if not (fixture / "lost").exists() else ""
    (fixture / "lost").touch()
    lines = Path(args[1]).read_text().splitlines(keepends=True)
    (fixture / "loaded").write_text("".join(line for line in lines if not lost or lost not in line))
    sys.exit(0)
kind, family, table, name = args[1:5]
body = (fixture / "loaded").read_text().split(f"table {family} {table} {{\\n")[1].split("\\n}\\n")[0]
if os.environ["NFT_LIST_STALE"]:
    sys.exit(0)
if kind == "set":
    print(next(line for line in body.splitlines() if line.startswith(f" set {name} ")))
else:
    print(f" chain {name} {{\\n" + body.split(f" chain {name} {{\\n")[1].split("\\n }")[0] + "\\n }")
"""
    MV = """#!/bin/sh
case "$MV_FAILS:$2" in 1:*.idejon-new) exit 1 ;; esac
exec /bin/mv "$@"
"""

    def install(self, tmp, **failures):
        for name, body in (("nft", self.NFT), ("mv", self.MV), ("systemctl", "#!/bin/sh\nexit 0\n")):
            (tmp / name).write_text(body)
            (tmp / name).chmod(0o755)
        script = self.update.replace("/etc/nftables.conf", str(tmp / "nftables.conf"))
        env = os.environ | {"PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}", "FIXTURE": str(tmp), "NFT_CHECK_FAILS": "",
                            "NFT_LOAD_FAILS": "", "NFT_LOAD_LOSES": "", "NFT_LIST_STALE": "", "MV_FAILS": ""} | failures
        return subprocess.run(["/bin/sh"], input=script, text=True, capture_output=True, timeout=60, env=env)

    def state(self, tmp):
        return {path.name: path.read_text() for path in tmp.iterdir() if path.name.startswith(("nftables.conf", "loaded"))}

    def started(self, tmp, conf, previous=None):
        (tmp / "nftables.conf").write_text(conf)
        (tmp / "loaded").write_text(conf)
        if previous is not None:
            (tmp / "nftables.conf.idejon-previous").write_text(previous)
        return {"nftables.conf": conf, "loaded": conf} | ({} if previous is None else {"nftables.conf.idejon-previous": previous})

    def test_installs_once_and_reruns_without_change(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            self.started(tmp, self.base)
            result = self.install(tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = {"nftables.conf": self.rules, "nftables.conf.idejon-previous": self.base, "loaded": self.rules}
            self.assertEqual(self.state(tmp), expected)
            self.assertEqual((tmp / "nftables.conf").stat().st_mode & 0o777, 0o644)
            # The verification asked for each set and chain by family, table and name.
            listed = [line for line in (tmp / "nft.log").read_text().splitlines() if line.startswith("list")]
            self.assertEqual(listed, ["list set inet idejon_filter internal_v4", "list set ip idejon_nat internal_v4",
                                      "list chain inet idejon_filter forward", "list chain ip idejon_nat postrouting",
                                      "list chain inet idejon_filter input"])
            again = self.install(tmp)
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(self.state(tmp), expected)

    def test_every_failure_leaves_the_file_and_ruleset_this_run_started_with(self):
        # An older previous copy must survive, and must never be what gets restored.
        cases = [("NFT_CHECK_FAILS", "1", "unchanged"), ("MV_FAILS", "1", "unchanged"), ("NFT_LOAD_FAILS", "1", "unchanged"),
                 ("NFT_LIST_STALE", "1", "restored"),
                 # Each object is checked on its own: a rule missing from one chain is not hidden by another.
                 ("NFT_LOAD_LOSES", "masquerade", "restored"), ("NFT_LOAD_LOSES", "ip daddr 10.65.1.0/24", "restored"),
                 ("NFT_LOAD_LOSES", "udp dport 123", None)]
        for start in (self.base, self.rules):
            for failure, value, message in cases:
                with self.subTest(failure=failure, value=value, rerun=start is self.rules), tempfile.TemporaryDirectory() as directory:
                    tmp = Path(directory)
                    expected = self.started(tmp, start, previous="older generation\n")
                    result = self.install(tmp, **{failure: value})
                    if message is None:  # Not a rule the verification looks for; shown so the limit is plain.
                        self.assertEqual(result.returncode, 0, result.stderr)
                        continue
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                    self.assertEqual(self.state(tmp), expected)
                    if failure == "NFT_CHECK_FAILS":
                        self.assertEqual((tmp / "nft.log").read_text().splitlines(), [f"-c -f {tmp}/nftables.conf.idejon-new"])

    def test_missing_ruleset_file_stops_before_anything_is_written(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            result = self.install(tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.state(tmp), {})
            self.assertFalse((tmp / "nft.log").exists())

    # SHA-256 of main's hub_nva rule map (fixture above), as sorted JSON. Computed by evaluating main's security.tf.
    MAIN_HUB_NVA_RULES_SHA256 = "3914de6a5419a38c2fe6eb0381372ca0e0a4f6bb76ce966b157a767154061d51"

    def nsg_rules(self, empty):
        """hub_nva rules and the other subnets' rules, evaluated from the real security.tf locals."""
        source = (ROOT / "security.tf").read_text()
        (self.harness / "security.tf").write_text('locals {\n vpn_cidr = "172.30.240.0/24"\n}\n' + source[:source.index('module "nsg"')])
        path = self.harness / "environments.tf"
        original = path.read_text()
        try:
            if empty:
                path.write_text(re.sub(r"environments = \{.*?\n  \}", "environments = {}", original, flags=re.S))
            result = self.run_tf("console", "-var-file=fixture.tfvars.json", "-no-color",
                                 stdin="jsonencode({rules=local.nsg_rules,environments=length(local.environments)})\n")
        finally:
            path.write_text(original)
            (self.harness / "security.tf").unlink()
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(json.loads(result.stdout))

    def test_no_environments_leaves_exactly_the_rules_main_has(self):
        empty, dev01 = self.nsg_rules(True), self.nsg_rules(False)
        self.assertEqual((empty["environments"], dev01["environments"]), (0, 1))
        digest = hashlib.sha256(json.dumps(empty["rules"]["hub_nva"], sort_keys=True).encode()).hexdigest()
        self.assertEqual(digest, self.MAIN_HUB_NVA_RULES_SHA256)
        self.assertNotIn("10.65.", json.dumps(empty["rules"]))
        added = {name: rule for name, rule in dev01["rules"]["hub_nva"].items() if name not in empty["rules"]["hub_nva"]}
        self.assertEqual(sorted(added), ["dev01_recovery_out", "dev01_time_transit", "dev01_web_transit"])
        self.assertEqual({name: rule for name, rule in dev01["rules"]["hub_nva"].items() if name not in added}, empty["rules"]["hub_nva"])
        self.assertEqual({k: v for k, v in dev01["rules"].items() if k != "hub_nva"}, {k: v for k, v in empty["rules"].items() if k != "hub_nva"})
        # The peering follows the same map. This reads the source; it does not plan the resource.
        self.assertIn('resource "azurerm_virtual_network_peering" "environment" {\n  for_each                     = local.environments\n',
                      (ROOT / "environment_network.tf").read_text())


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


class SessionEndpoints(unittest.TestCase):
    """The private endpoints belong to scripts/session.py. This root keeps only what they attach to."""
    @classmethod
    def setUpClass(cls):
        cls.sources = {path.name: path.read_text() for path in ROOT.glob("*.tf")}
        # Comments dropped, and runs of spaces collapsed so that fmt padding never decides a test.
        cls.code = {name: "\n".join(re.sub(r" +", " ", line) for line in text.splitlines() if not line.lstrip().startswith("#"))
                    for name, text in cls.sources.items()}

    def test_no_private_endpoint_is_defined_or_referenced(self):
        self.assertTrue({"main.tf", "environment_state.tf", "outputs.tf"} <= set(self.code))
        for name, text in self.code.items():
            with self.subTest(name=name):
                self.assertNotIn("azurerm_private_endpoint", text)
                self.assertNotIn("private_service_connection", text)
                self.assertNotIn("is_manual_connection", text)

    def test_no_output_names_an_endpoint(self):
        outputs = re.findall(r'^output "([^"]+)"', self.code["outputs.tf"], re.M)
        self.assertTrue({"network", "nva", "runner"} <= set(outputs))
        for name in outputs:
            self.assertNotRegex(name, "endpoint")

    def test_the_runner_waits_for_routing_only(self):
        runner = self.code["main.tf"].split('module "runner" {')[1].split("\n}\n")[0]
        self.assertEqual(re.findall(r"depends_on = (\[.*\])", runner), ["[azurerm_subnet_route_table_association.runners]"])

    def test_the_subnet_and_both_zones_the_session_grants_name_are_still_here(self):
        main, state = self.code["main.tf"], self.code["environment_state.tf"]
        self.assertIn('private_endpoints = { name = "snet-private-endpoints", address_prefixes = ["10.64.2.0/24"]', main)
        vault_zone = main.split('module "vault_dns" {')[1].split("\n}\n")[0]
        self.assertIn('zone_name = "privatelink.vaultcore.azure.net"', vault_zone)
        self.assertIn("networks = { management = { id = module.network.id } }", vault_zone)
        self.assertEqual(re.findall(r'^resource "([a-z_]+)" "([a-z_]+)"', state, re.M),
                         [("azurerm_private_dns_zone", "blob"), ("azurerm_private_dns_zone_virtual_network_link", "blob")])
        zone, link = state.split('resource "azurerm_private_dns_zone_virtual_network_link" "blob" {')
        self.assertIn('name = "privatelink.blob.core.windows.net"', zone)
        self.assertIn("private_dns_zone_name = azurerm_private_dns_zone.blob.name", link)
        self.assertIn("virtual_network_id = module.network.id", link)
        self.assertIn('resolution_policy = "NxDomainRedirect"', link)

    def test_the_three_foundry_zones_are_linked_to_the_management_network_and_nothing_else(self):
        # platform-bootstrap grants the session identity a join on exactly these three, as `<key>_dns_zone`.
        text = self.code["foundry_dns.tf"]
        zones = dict(re.findall(r'^ ([a-z]+) = "([^"]+)"$', text.split("foundry_zones = {")[1].split("}")[0], re.M))
        self.assertEqual(zones, {"cognitive": "privatelink.cognitiveservices.azure.com",
                                 "openai": "privatelink.openai.azure.com",
                                 "foundry": "privatelink.services.ai.azure.com"})
        self.assertEqual(re.findall(r'^(resource|module|data|output|variable) "([^"]+)"', text, re.M), [("module", "foundry_dns")])
        module = text.split('module "foundry_dns" {')[1].split("\n}\n")[0] + "\n"
        self.assertEqual(sorted(line.strip() for line in module.splitlines() if line.strip() and line.strip() != "}"),
                         sorted(["for_each = local.foundry_zones", 'source = "../../../tf-module-private-dns-zone"',
                                 "context = local.context", "zone_name = each.value",
                                 "networks = { management = { id = module.network.id } }"]))
        # The zones exist once: no other file names them or the module.
        for name, other in self.code.items():
            if name != "foundry_dns.tf":
                with self.subTest(name=name):
                    self.assertNotIn("foundry", other)
                    for zone in zones.values():
                        self.assertNotIn(zone, other)

    def test_the_session_addresses_are_in_the_private_endpoints_subnet(self):
        source = (ROOT.parents[1] / "scripts/session.py").read_text()
        # Every address in the endpoint table: one per required member of each endpoint's target.
        table = source.split("\nENDPOINTS = {\n")[1].split("\n}\n")[0]
        addresses = re.findall(r'"[a-z]+": "([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)"', table)
        self.assertEqual(sorted(addresses), ["10.64.2.4", "10.64.2.5", "10.64.2.6", "10.64.2.7", "10.64.2.8"])
        self.assertEqual(re.findall(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", source.replace(table, "")), [])
        subnet = ipaddress.ip_network("10.64.2.0/24")
        # Azure keeps the first four addresses and the last one of every subnet.
        usable = list(subnet.hosts())[3:]
        for address in addresses:
            self.assertIn(ipaddress.ip_address(address), usable)


if __name__ == "__main__":
    unittest.main()
