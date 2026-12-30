import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cloud
import protocol
import session
from cloud import Azure, AzureTokenFailure, RemoteHTTPFailure, oidc_claim_checks, validate_environment
from protocol import Rejected

SUB = "/subscriptions/22222222-2222-2222-2222-222222222222"
MGMT = SUB + "/resourceGroups/rg-fixture-management"
BOOT = SUB + "/resourceGroups/rg-fixture-bootstrap"
VNET = MGMT + "/providers/Microsoft.Network/virtualNetworks/vnet-fixture"
SUBNET = VNET + "/subnets/snet-private-endpoints"
ZONES = MGMT + "/providers/Microsoft.Network/privateDnsZones/"
VAULT = BOOT + "/providers/Microsoft.KeyVault/vaults/kv-fixture"
STATE = BOOT + "/providers/Microsoft.Storage/storageAccounts/fixtureenvstate"
OTHER = BOOT + "/providers/Microsoft.Storage/storageAccounts/fixtureother"
ENDPOINTS = MGMT + "/providers/Microsoft.Network/privateEndpoints"
STATE_ENDPOINT = ENDPOINTS + "/pe-idejon-lab-environment-state"
VAULT_ENDPOINT = ENDPOINTS + "/pe-idejon-lab-seed-vault"
ENVRG = SUB + "/resourceGroups/rg-fixture-dev01"
FOUNDRY = ENVRG + "/providers/Microsoft.CognitiveServices/accounts/aif-fixture"
FOUNDRY_ENDPOINT = ENDPOINTS + "/pe-idejon-lab-foundry"
FOUNDRY_GROUP = FOUNDRY_ENDPOINT + "/privateDnsZoneGroups/account"
FOUNDRY_ZONES = {"cognitive_dns_zone": "privatelink.cognitiveservices.azure.com", "openai_dns_zone": "privatelink.openai.azure.com",
                 "foundry_dns_zone": "privatelink.services.ai.azure.com"}
FOUNDRY_ADDRESSES = "10.64.2.6,10.64.2.7,10.64.2.8"
PRIVATE = re.compile(r"/subscriptions/|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-|fixtureenvstate|kv-fixture|aif-fixture|rg-fixture|[{}]")
UP, UP_VAULT = session.SETS["up"], session.SETS["up-vault"]
ENV = {"GITHUB_REPOSITORY": "idejon-lab/platform-configs", "GITHUB_REF": "refs/heads/main",
       "GITHUB_EVENT_NAME": "workflow_dispatch", "PLATFORM_DEPLOYMENT_ENABLED": "true"}


def receipt():
    target = lambda name, ident: {"name": name, "id": ident, "present_at_review": True, "grant_deferred": False}
    return {"schema_version": 1, "project": "idejon-lab", "tenant_id": "11111111-1111-1111-1111-111111111111",
            "subscription_id": SUB.rsplit("/", 1)[1], "region": "northcentralus",
            "resource_groups": {"bootstrap": {"name": "rg-fixture-bootstrap", "id": BOOT},
                                "management": {"name": "rg-fixture-management", "id": MGMT}},
            "identities": {"foundation_plan": {"client_id": "33333333-3333-3333-3333-333333333333"}},
            "environments": {"dev01": {"state": {"storage_account_name": "fixtureenvstate", "storage_account_id": STATE}}},
            "vault": {"id": VAULT, "name": "kv-fixture"},
            "session_grants": {"environment": "foundation-session",
                               "identity": {"id": BOOT + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-fixture-session",
                                            "client_id": "44444444-4444-4444-4444-444444444444",
                                            "principal_id": "55555555-5555-5555-5555-555555555555"},
                               "foundation_targets": {
                                   "private_endpoints_subnet": target("snet-private-endpoints", SUBNET),
                                   "vault_dns_zone": target("privatelink.vaultcore.azure.net", ZONES + "privatelink.vaultcore.azure.net"),
                                   "blob_dns_zone": target("privatelink.blob.core.windows.net", ZONES + "privatelink.blob.core.windows.net")}}}


def foundry_receipt():
    """A receipt saved after the Foundry bootstrap: the account record, the role and the three zone targets."""
    config = receipt()
    target = lambda name: {"name": name, "id": ZONES + name, "present_at_review": True, "grant_deferred": False}
    config["environments"]["dev01"].update(resource_group={"name": "rg-fixture-dev01", "id": ENVRG},
                                           foundry={"account_name": "aif-fixture", "account_id": FOUNDRY, "developer_assignment_ids": []})
    config["session_grants"]["foundation_targets"].update({key: target(name) for key, name in FOUNDRY_ZONES.items()})
    config["session_grants"]["role_definitions"] = {key: {"name": "idejon-lab-session-" + key} for key in ("endpoints", "link", "foundry")}
    return config


class FakeArm:
    """Azure as the script sees it: endpoints, their interfaces and zone groups, and the targets."""
    def __init__(self, foundry=False):
        # As Azure reports them: a storage account always lists its connections, a vault without any may not.
        self.resources = {VAULT: {"name": "kv-fixture", "properties": {}},
                          STATE: {"name": "fixtureenvstate", "properties": {"privateEndpointConnections": []}},
                          OTHER: {"name": "fixtureother", "properties": {"privateEndpointConnections": []}}}
        self.calls = []
        self.approval = "Approved"       # what the target answers to an automatic connection
        self.given_address = None        # set to make Azure hand out a different address
        self.interface_group = None      # set to put the interface in another resource group
        self.next_link = False
        self.refuse_delete = ()          # endpoint IDs whose delete Azure refuses
        self.failing = 0                 # how many of the next endpoint creates Azure ends as Failed
        self.failure_fields = {"azure_operation": "Failed", "azure_error_code": "InternalServerError"}
        if foundry:
            self.create_account()

    def create_account(self):
        """What the environment pipeline does: the Foundry account exists and, like a storage account, lists its connections."""
        self.resources[FOUNDRY] = {"name": "aif-fixture", "kind": "AIServices", "properties": {"privateEndpointConnections": []}}

    @property
    def writes(self):
        return [(method, resource) for method, resource in self.calls if method not in ("GET", "OPERATION")]

    def get(self, resource, version):
        self.calls.append(("GET", resource))
        return copy.deepcopy(self.resources.get(resource))

    def list(self, resource, version):
        self.calls.append(("GET", resource))
        if self.next_link:
            raise Rejected("session listing is incomplete")
        return [copy.deepcopy(value) for key, value in self.resources.items() if key.startswith(resource + "/") and "/" not in key[len(resource) + 1:]]

    def put(self, resource, version, body):
        self.calls.append(("PUT", resource))
        stored = copy.deepcopy(body)
        stored["name"] = resource.rsplit("/", 1)[1]
        stored.setdefault("properties", {})["provisioningState"] = "Succeeded"
        if "/privateDnsZoneGroups/" not in resource:
            if self.failing:
                self.failing -= 1
                stored["properties"]["provisioningState"] = "Failed"
            self.attach(resource, stored)
        self.resources[resource] = stored

    def failure(self, resource, sleep=None):
        self.calls.append(("OPERATION", resource))
        return dict(self.failure_fields)

    def attach(self, resource, stored, status=None):
        """Give an endpoint its interface and record its connection on the target."""
        found = stored["properties"]
        for link in found.get("privateLinkServiceConnections", []) + found.get("manualPrivateLinkServiceConnections", []):
            link["properties"]["privateLinkServiceConnectionState"] = {"status": status or self.approval}
            target = self.resources[link["properties"]["privateLinkServiceId"]]["properties"].setdefault("privateEndpointConnections", [])
            target.append({"properties": {"privateEndpoint": {"id": resource}, "privateLinkServiceConnectionState": {"status": status or self.approval}}})
        wanted = [item["properties"]["privateIPAddress"] for item in found.get("ipConfigurations", [])]
        interface = resource.replace("/privateEndpoints/", "/networkInterfaces/") + "-nic"
        if self.interface_group:
            interface = interface.replace("rg-fixture-management", self.interface_group)
        given = [self.given_address] if self.given_address else wanted or ["10.64.2.4"]
        self.resources[interface] = {"properties": {"ipConfigurations": [{"properties": {"privateIPAddress": address}} for address in given]}}
        found["networkInterfaces"] = [{"id": interface}]

    def delete(self, resource, version):
        self.calls.append(("DELETE", resource))
        if resource in self.refuse_delete:
            raise RemoteHTTPFailure(409, None, "AnotherOperationInProgress")
        for key in [key for key in self.resources if key == resource or key.startswith(resource + "/")]:
            del self.resources[key]
        self.resources.pop(resource.replace("/privateEndpoints/", "/networkInterfaces/") + "-nic", None)
        for target in (VAULT, STATE, FOUNDRY):
            if target not in self.resources:
                continue
            kept = [item for item in self.resources[target]["properties"].get("privateEndpointConnections", []) if item["properties"]["privateEndpoint"]["id"] != resource]
            self.resources[target]["properties"]["privateEndpointConnections"] = kept

    def terraform_endpoint(self, resource, target, group, address=None):
        """An endpoint as the foundation root made it: manual connection, no session tag."""
        stored = {"name": resource.rsplit("/", 1)[1], "location": "northcentralus", "tags": {"managed_by": "terraform"},
                  "properties": {"provisioningState": "Succeeded", "subnet": {"id": SUBNET},
                                 "manualPrivateLinkServiceConnections": [{"name": group, "properties": {"privateLinkServiceId": target, "groupIds": [group]}}],
                                 "ipConfigurations": [{"properties": {"groupId": group, "memberName": group, "privateIPAddress": address}}] if address else []}}
        self.attach(resource, stored, status="Approved")
        self.resources[resource] = stored

    def foreign_connection(self, target):
        self.resources[target]["properties"].setdefault("privateEndpointConnections", []).append({"properties": {
            "privateEndpoint": {"id": "/subscriptions/99999999-9999-9999-9999-999999999999/resourceGroups/elsewhere/providers/Microsoft.Network/privateEndpoints/pe-other"},
            "privateLinkServiceConnectionState": {"status": "Approved"}}})


REAL_SETTLE = session.settle


def ticking():
    """A clock that moves a second per reading, so a wait that never settles fails instead of hanging."""
    ticks = iter(range(10 ** 9))
    return lambda: next(ticks)


def no_wait(arm):
    return lambda resource, version, gone=False: session.settle(arm, resource, version, gone=gone, sleep=lambda seconds: None, clock=ticking())


class Fixture(unittest.TestCase):
    def setUp(self):
        self.config = receipt()
        self.ids = session.layout(self.config)
        self.arm = FakeArm()

    def run_command(self, command, vault=False):
        keys = (UP_VAULT if vault else UP) if command == "up" else ()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fields = session.run(command, keys, self.arm, self.config, self.ids, no_wait(self.arm))
        return fields, out.getvalue()


class ReceiptTests(unittest.TestCase):
    def test_ids_come_from_the_receipt(self):
        ids = session.layout(receipt())
        self.assertEqual(ids, {"management": MGMT, "vault": VAULT, "state": STATE, "subnet": SUBNET,
                               "vault_dns_zone": ZONES + "privatelink.vaultcore.azure.net",
                               "blob_dns_zone": ZONES + "privatelink.blob.core.windows.net"})

    def test_a_receipt_without_session_grants_is_refused(self):
        for change in (lambda r: r.pop("session_grants"), lambda r: r["session_grants"].update(environment="foundation-plan"),
                       lambda r: r["session_grants"].pop("foundation_targets"), lambda r: r.pop("environments"), lambda r: r.pop("vault")):
            config = receipt()
            change(config)
            with self.subTest(config=sorted(config)), self.assertRaisesRegex(Rejected, "no session grants"):
                session.layout(config)

    def test_a_deferred_grant_is_refused(self):
        for value in (True, None, "false"):
            config = receipt()
            config["session_grants"]["foundation_targets"]["blob_dns_zone"]["grant_deferred"] = value
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "deferred"):
                session.layout(config)

    def test_targets_outside_the_subscription_or_of_the_wrong_type_are_refused(self):
        other = "/subscriptions/99999999-9999-9999-9999-999999999999/resourceGroups/rg-fixture-bootstrap"
        changes = {
            "vault elsewhere": lambda r: r["vault"].update(id=VAULT.replace(SUB, other.split("/resourceGroups")[0])),
            "vault is a storage account": lambda r: r["vault"].update(id=STATE),
            "state is a vault": lambda r: r["environments"]["dev01"]["state"].update(storage_account_id=VAULT),
            "two state accounts": lambda r: r["environments"].update(dev02={"state": {"storage_account_id": STATE + "2"}}),
            "subnet outside management": lambda r: r["session_grants"]["foundation_targets"]["private_endpoints_subnet"].update(id=SUBNET.replace(MGMT, BOOT)),
            "zone outside management": lambda r: r["session_grants"]["foundation_targets"]["vault_dns_zone"].update(id=BOOT + "/providers/Microsoft.Network/privateDnsZones/x"),
            "query in an id": lambda r: r["vault"].update(id=VAULT + "?x=1"),
            "state account in another group": lambda r: r["environments"]["dev01"]["state"].update(storage_account_id=STATE.replace("rg-fixture-bootstrap", "rg-fixture-management")),
            "vault nested under a storage account": lambda r: r["vault"].update(id=STATE + "/providers/Microsoft.KeyVault/vaults/kv-fixture"),
            "state is a child resource": lambda r: r["environments"]["dev01"]["state"].update(storage_account_id=STATE + "/blobServices/default"),
            "zone is a link": lambda r: r["session_grants"]["foundation_targets"]["blob_dns_zone"].update(id=ZONES + "privatelink.blob.core.windows.net/virtualNetworkLinks/x"),
            "subnet is a network": lambda r: r["session_grants"]["foundation_targets"]["private_endpoints_subnet"].update(id=VNET),
            "dot segment": lambda r: r["vault"].update(id=BOOT + "/providers/Microsoft.KeyVault/vaults/.."),
            "management is not a group": lambda r: r["resource_groups"]["management"].update(id=VAULT),
            "region": lambda r: r.update(region="North Central US"),
        }
        for name, change in changes.items():
            config = receipt()
            change(config)
            with self.subTest(name=name), self.assertRaisesRegex(Rejected, "session target mismatch"):
                session.layout(config)


class DefinitionTests(Fixture):
    def test_state_endpoint_request_is_exact(self):
        wanted = session.definitions(self.config, self.ids, ("state",))
        self.assertEqual([want["key"] for want in wanted], ["state"])
        self.assertEqual(wanted[0]["id"], STATE_ENDPOINT)
        self.assertEqual(wanted[0]["body"], {
            "location": "northcentralus",
            "tags": {"project": "idejon-lab", "managed_by": "session.py", "lifecycle": "session"},
            "properties": {"subnet": {"id": SUBNET},
                           "privateLinkServiceConnections": [{"name": "environment-state", "properties": {"privateLinkServiceId": STATE, "groupIds": ["blob"]}}],
                           "ipConfigurations": [{"name": "blob", "properties": {"groupId": "blob", "memberName": "blob", "privateIPAddress": "10.64.2.5"}}]}})
        self.assertEqual(wanted[0]["zone_group"], {"id": STATE_ENDPOINT + "/privateDnsZoneGroups/blob", "body": {"properties": {"privateDnsZoneConfigs": [
            {"name": "privatelink.blob.core.windows.net", "properties": {"privateDnsZoneId": ZONES + "privatelink.blob.core.windows.net"}}]}}})

    def test_vault_endpoint_only_on_request_and_at_its_fixed_address(self):
        wanted = session.definitions(self.config, self.ids, UP_VAULT)
        self.assertEqual([want["key"] for want in wanted], ["state", "vault"])
        vault = wanted[1]
        self.assertEqual(vault["id"], VAULT_ENDPOINT)
        self.assertEqual(vault["body"]["properties"]["privateLinkServiceConnections"], [{"name": "seed-vault", "properties": {"privateLinkServiceId": VAULT, "groupIds": ["vault"]}}])
        self.assertEqual(vault["body"]["properties"]["ipConfigurations"], [{"name": "vault", "properties": {"groupId": "vault", "memberName": "default", "privateIPAddress": "10.64.2.4"}}])
        self.assertEqual(vault["zone_group"]["body"]["properties"]["privateDnsZoneConfigs"][0]["properties"]["privateDnsZoneId"], ZONES + "privatelink.vaultcore.azure.net")

    def test_no_definition_ever_asks_for_manual_approval(self):
        for want in session.definitions(self.config, self.ids, UP_VAULT):
            self.assertNotIn("manualPrivateLinkServiceConnections", want["body"]["properties"])
            self.assertNotIn("requestMessage", json.dumps(want["body"]))


class UpTests(Fixture):
    def test_up_creates_the_state_endpoint_then_its_zone_group(self):
        fields, _ = self.run_command("up")
        self.assertEqual(self.arm.writes, [("PUT", STATE_ENDPOINT), ("PUT", STATE_ENDPOINT + "/privateDnsZoneGroups/blob")])
        self.assertEqual(fields["written"], "pe-idejon-lab-environment-state:endpoint,pe-idejon-lab-environment-state:zone-group")
        self.assertEqual((fields["endpoints"], fields["session_endpoints"]), (1, 1))
        self.assertNotIn(VAULT_ENDPOINT, self.arm.resources)

    def test_up_with_vault_creates_both(self):
        self.run_command("up", vault=True)
        self.assertEqual([resource for method, resource in self.arm.writes],
                         [STATE_ENDPOINT, STATE_ENDPOINT + "/privateDnsZoneGroups/blob", VAULT_ENDPOINT, VAULT_ENDPOINT + "/privateDnsZoneGroups/vault"])

    def test_a_second_up_writes_nothing(self):
        self.run_command("up", vault=True)
        before = len(self.arm.writes)
        fields, _ = self.run_command("up", vault=True)
        self.assertEqual(len(self.arm.writes), before)
        self.assertEqual(fields["written"], "nothing")

    def test_up_after_up_with_vault_leaves_the_vault_endpoint(self):
        self.run_command("up", vault=True)
        before = len(self.arm.writes)
        self.run_command("up")
        self.assertEqual(len(self.arm.writes), before)
        self.assertIn(VAULT_ENDPOINT, self.arm.resources)

    def test_a_missing_zone_group_is_completed_without_touching_the_endpoint(self):
        self.run_command("up")
        del self.arm.resources[STATE_ENDPOINT + "/privateDnsZoneGroups/blob"]
        self.arm.calls.clear()
        fields, _ = self.run_command("up")
        self.assertEqual(self.arm.writes, [("PUT", STATE_ENDPOINT + "/privateDnsZoneGroups/blob")])
        self.assertEqual(fields["written"], "pe-idejon-lab-environment-state:zone-group")

    def test_the_foundation_endpoint_is_refused_and_left_alone(self):
        self.arm.terraform_endpoint(STATE_ENDPOINT, STATE, "blob", "10.64.2.5")
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(str(failure.exception), "session endpoint differs from its definition")
        self.assertEqual(failure.exception.fields, {"endpoint": "pe-idejon-lab-environment-state", "differs": "approval,tag,target"})
        self.assertEqual(self.arm.writes, [])

    def test_each_difference_is_refused(self):
        def edit(path, value):
            def change(endpoint):
                node = endpoint
                for part in path[:-1]:
                    node = node[part]
                node[path[-1]] = value
            return change
        changes = {
            "tag": edit(("tags", "lifecycle"), "permanent"),
            "location": edit(("location",), "eastus"),
            "subnet": edit(("properties", "subnet", "id"), SUBNET + "-other"),
            "target": edit(("properties", "privateLinkServiceConnections", 0, "properties", "privateLinkServiceId"), VAULT),
            "address": edit(("properties", "ipConfigurations", 0, "properties", "privateIPAddress"), "10.64.2.9"),
            "approval": lambda endpoint: endpoint["properties"].update(manualPrivateLinkServiceConnections=[{"properties": {}}]),
        }
        for name, change in changes.items():
            self.arm = FakeArm()
            self.run_command("up")
            change(self.arm.resources[STATE_ENDPOINT])
            self.arm.calls.clear()
            with self.subTest(name=name), self.assertRaises(session.SessionFailure) as failure:
                self.run_command("up")
            self.assertEqual(failure.exception.fields["differs"], name)
            self.assertEqual(self.arm.writes, [])

    def test_group_and_member_are_part_of_the_target_and_address(self):
        self.run_command("up")
        self.arm.resources[STATE_ENDPOINT]["properties"]["privateLinkServiceConnections"][0]["properties"]["groupIds"] = ["file"]
        self.arm.resources[STATE_ENDPOINT]["properties"]["ipConfigurations"][0]["properties"]["memberName"] = "file"
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(failure.exception.fields["differs"], "address,target")

    def test_an_endpoint_azure_did_not_approve_is_a_failure(self):
        self.arm.approval = "Pending"
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(str(failure.exception), "session endpoint was not approved at creation")
        self.assertEqual(failure.exception.fields, {"endpoint": "pe-idejon-lab-environment-state", "connection": "Pending"})
        self.assertEqual(self.arm.writes, [("PUT", STATE_ENDPOINT)])

    def test_an_interface_at_another_address_is_a_failure(self):
        self.arm.given_address = "10.64.2.7"
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(failure.exception.fields["differs"], "interface-address")

    def test_an_interface_outside_the_management_group_is_not_read(self):
        self.arm.interface_group = "rg-other"
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(failure.exception.fields["differs"], "interface-address")
        self.assertEqual([resource for method, resource in self.arm.calls if "rg-other" in resource], [])

    def test_a_failed_session_endpoint_is_replaced_once(self):
        self.arm.failing = 1
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(self.arm.resources[STATE_ENDPOINT]["properties"]["provisioningState"], "Failed")
        self.arm.calls.clear()
        fields, out = self.run_command("up")
        self.assertEqual(self.arm.writes, [("DELETE", STATE_ENDPOINT), ("PUT", STATE_ENDPOINT), ("PUT", STATE_ENDPOINT + "/privateDnsZoneGroups/blob")])
        self.assertEqual(fields["written"], "pe-idejon-lab-environment-state:failed-endpoint-delete,pe-idejon-lab-environment-state:endpoint,pe-idejon-lab-environment-state:zone-group")
        self.assertIn("provisioning=Succeeded approval=automatic connection=Approved address=10.64.2.5", out)
        self.assertEqual(len(self.arm.resources[STATE]["properties"]["privateEndpointConnections"]), 1)

    def test_the_replacement_is_created_only_after_the_failed_endpoint_is_gone(self):
        self.arm.failing = 1
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        real_get, real_put, real_delete, pending = self.arm.get, self.arm.put, self.arm.delete, []
        def delete(resource, version):       # Azure accepts the delete and finishes it a few reads later
            self.arm.calls.append(("DELETE", resource))
            pending.extend([resource] * 3)
        def get(resource, version):
            if resource in pending:
                pending.remove(resource)
                if resource not in pending:
                    real_delete(resource, version)
                    self.arm.calls.pop()
            return real_get(resource, version)
        def put(resource, version, body):
            self.assertNotIn(STATE_ENDPOINT, pending)
            real_put(resource, version, body)
        self.arm.delete, self.arm.get, self.arm.put = delete, get, put
        fields, _ = self.run_command("up")
        self.assertEqual(fields["written"].split(",")[0], "pe-idejon-lab-environment-state:failed-endpoint-delete")
        self.assertEqual(self.arm.resources[STATE_ENDPOINT]["properties"]["provisioningState"], "Succeeded")

    def test_a_replacement_that_fails_too_stops_and_says_why(self):
        self.arm.failing = 2
        for _ in range(2):
            self.arm.calls.clear()
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(session.SessionFailure) as failure:
                session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(str(failure.exception), "session endpoint failed to provision")
        self.assertEqual(failure.exception.fields, {"azure_operation": "Failed", "azure_error_code": "InternalServerError"})
        self.assertEqual(self.arm.writes, [("DELETE", STATE_ENDPOINT), ("PUT", STATE_ENDPOINT)])
        self.assertIn("provisioning=Failed", out.getvalue())

    def test_only_a_session_endpoint_is_ever_replaced(self):
        self.arm.terraform_endpoint(STATE_ENDPOINT, STATE, "blob", "10.64.2.5")
        for state in ("Failed", "Canceled", "Updating"):
            self.arm.resources[STATE_ENDPOINT]["properties"]["provisioningState"] = state
            self.arm.calls.clear()
            with self.subTest(state=state), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure) as failure:
                session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
            self.assertEqual(str(failure.exception), "session endpoint differs from its definition")
            self.assertEqual(self.arm.writes, [])

    def test_a_session_endpoint_still_being_created_is_waited_for_not_replaced(self):
        self.run_command("up")
        self.arm.resources[STATE_ENDPOINT]["properties"]["provisioningState"] = "Updating"
        self.arm.calls.clear()
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(session.SessionFailure, "did not finish in time"):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(self.arm.writes, [])

    def fail_zone_groups(self, times):
        real_put, left = self.arm.put, [times]
        def put(resource, version, body):
            real_put(resource, version, body)
            if "/privateDnsZoneGroups/" in resource and left[0]:
                left[0] -= 1
                self.arm.resources[resource]["properties"]["provisioningState"] = "Failed"
        self.arm.put = put

    def test_a_failed_zone_group_is_reported_then_replaced_by_the_next_up(self):
        group = STATE_ENDPOINT + "/privateDnsZoneGroups/blob"
        self.fail_zone_groups(1)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure) as failure:
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual((str(failure.exception), failure.exception.fields["azure_error_code"]), ("session endpoint failed to provision", "InternalServerError"))
        self.assertEqual([call for call in self.arm.calls if call[0] == "OPERATION"], [("OPERATION", group)])
        self.arm.calls.clear()
        fields, _ = self.run_command("up")
        self.assertEqual(self.arm.writes, [("DELETE", group), ("PUT", group)])
        self.assertEqual(fields["written"], "pe-idejon-lab-environment-state:failed-zone-group-delete,pe-idejon-lab-environment-state:zone-group")
        self.assertEqual(self.arm.resources[group]["properties"]["provisioningState"], "Succeeded")

    def test_the_new_zone_group_is_written_only_after_the_failed_one_is_gone(self):
        group = STATE_ENDPOINT + "/privateDnsZoneGroups/blob"
        self.fail_zone_groups(1)
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        real_get, real_put, real_delete, pending = self.arm.get, self.arm.put, self.arm.delete, []
        def delete(resource, version):       # Azure accepts the delete and finishes it a few reads later
            self.arm.calls.append(("DELETE", resource))
            pending.extend([resource] * 3)
        def get(resource, version):
            if resource in pending:
                pending.remove(resource)
                if resource not in pending:
                    real_delete(resource, version)
                    self.arm.calls.pop()
            return real_get(resource, version)
        def put(resource, version, body):
            self.assertNotIn(group, pending)
            real_put(resource, version, body)
        self.arm.delete, self.arm.get, self.arm.put = delete, get, put
        self.run_command("up")
        self.assertEqual(self.arm.resources[group]["properties"]["provisioningState"], "Succeeded")

    def test_a_zone_group_that_fails_twice_stops_the_run(self):
        self.fail_zone_groups(2)
        for _ in range(2):
            self.arm.calls.clear()
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(session.SessionFailure, "failed to provision"):
                session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        group = STATE_ENDPOINT + "/privateDnsZoneGroups/blob"
        self.assertEqual(self.arm.writes, [("DELETE", group), ("PUT", group)])

    def test_an_existing_zone_group_must_read_succeeded(self):
        self.run_command("up")
        self.arm.resources[STATE_ENDPOINT + "/privateDnsZoneGroups/blob"]["properties"]["provisioningState"] = "Updating"
        self.arm.calls.clear()
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(session.SessionFailure, "did not finish in time"):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(self.arm.writes, [])

    def test_up_vault_replaces_a_failed_vault_endpoint_and_leaves_the_good_one(self):
        self.run_command("up")
        self.arm.failing = 1
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure):
            session.run("up", UP_VAULT, self.arm, self.config, self.ids, no_wait(self.arm))
        self.arm.calls.clear()
        fields, _ = self.run_command("up", vault=True)
        self.assertEqual(self.arm.writes, [("DELETE", VAULT_ENDPOINT), ("PUT", VAULT_ENDPOINT), ("PUT", VAULT_ENDPOINT + "/privateDnsZoneGroups/vault")])
        self.assertEqual(fields["session_endpoints"], 2)

    def test_nothing_is_created_when_the_failed_endpoint_cannot_be_removed(self):
        self.arm.failing = 1
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.arm.refuse_delete = (STATE_ENDPOINT,)
        self.arm.calls.clear()
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RemoteHTTPFailure):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(self.arm.writes, [("DELETE", STATE_ENDPOINT)])
        self.assertNotIn("wrote=", out.getvalue())
        # Azure accepts the delete but never finishes it: the delete is shown, and still nothing is created.
        self.arm.refuse_delete = ()
        self.arm.delete = lambda resource, version: self.arm.calls.append(("DELETE", resource))
        self.arm.calls.clear()
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaisesRegex(session.SessionFailure, "did not finish in time"):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(self.arm.writes, [("DELETE", STATE_ENDPOINT)])
        self.assertIn("wrote=pe-idejon-lab-environment-state:failed-endpoint-delete\n", out.getvalue())

    def test_a_failed_session_endpoint_that_also_differs_is_replaced_by_the_defined_one(self):
        self.arm.failing = 1
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(session.SessionFailure):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.arm.resources[STATE_ENDPOINT]["properties"]["subnet"]["id"] = SUBNET + "-other"
        self.run_command("up")
        self.assertEqual(self.arm.resources[STATE_ENDPOINT]["properties"]["subnet"]["id"], SUBNET)

    def test_a_session_endpoint_mid_creation_is_not_refused_for_what_azure_fills_in_late(self):
        self.run_command("up")
        stored = self.arm.resources[STATE_ENDPOINT]["properties"]
        late = {"ipConfigurations": stored.pop("ipConfigurations"), "provisioningState": "Succeeded"}
        stored["provisioningState"] = "Updating"
        real_get, reads = self.arm.get, [0]
        def get(resource, version):
            if resource == STATE_ENDPOINT:
                reads[0] += 1
                if reads[0] == 3:
                    stored.update(late)
            return real_get(resource, version)
        self.arm.get = get
        fields, _ = self.run_command("up")
        self.assertEqual(fields["written"], "nothing")

    def test_an_endpoint_created_between_the_read_and_the_write_is_overwritten_and_becomes_a_session_endpoint(self):
        # Known and documented: there is no precondition on the write, so the session workflow's
        # one-run-at-a-time rule is the only guard, and it covers this workflow alone.
        real_get = self.arm.get
        def get(resource, version):
            found = real_get(resource, version)
            if resource == STATE_ENDPOINT and found is None:
                self.arm.terraform_endpoint(STATE_ENDPOINT, STATE, "blob", "10.64.2.5")
            return found
        self.arm.get = get
        self.run_command("up")
        self.assertEqual(self.arm.resources[STATE_ENDPOINT]["tags"]["lifecycle"], "session")

    def test_a_failed_up_still_shows_what_it_wrote_and_what_exists(self):
        self.arm.approval = "Pending"
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(session.SessionFailure):
            session.run("up", UP_VAULT, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertIn("wrote=pe-idejon-lab-environment-state:endpoint\n", out.getvalue())
        self.assertIn("endpoint=pe-idejon-lab-environment-state session=true provisioning=Succeeded approval=automatic connection=Pending address=10.64.2.5", out.getvalue())
        self.assertNotIn(VAULT_ENDPOINT, self.arm.resources)

    def test_a_zone_group_on_another_zone_is_refused(self):
        self.run_command("up")
        group = self.arm.resources[STATE_ENDPOINT + "/privateDnsZoneGroups/blob"]
        group["properties"]["privateDnsZoneConfigs"][0]["properties"]["privateDnsZoneId"] = ZONES + "privatelink.vaultcore.azure.net"
        self.arm.calls.clear()
        with self.assertRaisesRegex(session.SessionFailure, "zone group differs"):
            self.run_command("up")
        self.assertEqual(self.arm.writes, [])

    def test_ids_are_compared_without_case(self):
        self.run_command("up")
        endpoint = self.arm.resources[STATE_ENDPOINT]
        endpoint["properties"]["subnet"]["id"] = SUBNET.upper()
        endpoint["location"] = "North Central US"
        self.arm.calls.clear()
        self.run_command("up")
        self.assertEqual(self.arm.writes, [])


class DownTests(Fixture):
    def test_down_removes_tagged_endpoints_and_only_those(self):
        self.run_command("up", vault=True)
        untagged = ENDPOINTS + "/pe-made-by-hand"
        self.arm.terraform_endpoint(untagged, OTHER, "blob")
        self.arm.calls.clear()
        fields, out = self.run_command("down")
        self.assertEqual(sorted(self.arm.writes), [("DELETE", STATE_ENDPOINT), ("DELETE", VAULT_ENDPOINT)])
        self.assertEqual(fields["removed"], "pe-idejon-lab-environment-state,pe-idejon-lab-seed-vault")
        self.assertIn(untagged, self.arm.resources)
        self.assertIn("endpoint=other session=false", out)
        self.assertIn("deleted=pe-idejon-lab-environment-state\ndeleted=pe-idejon-lab-seed-vault\n", out)
        self.assertEqual((fields["endpoints"], fields["session_endpoints"]), (1, 0))

    def test_one_refused_delete_does_not_stop_the_other(self):
        self.run_command("up", vault=True)
        self.arm.refuse_delete = (STATE_ENDPOINT,)
        self.arm.calls.clear()
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RemoteHTTPFailure) as failure:
            session.run("down", (), self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(failure.exception.arm_code, "AnotherOperationInProgress")
        self.assertEqual(sorted(self.arm.writes), [("DELETE", STATE_ENDPOINT), ("DELETE", VAULT_ENDPOINT)])
        self.assertNotIn(VAULT_ENDPOINT, self.arm.resources)
        self.assertIn(STATE_ENDPOINT, self.arm.resources)
        self.assertIn("deleted=pe-idejon-lab-seed-vault\n", out.getvalue())
        self.assertIn("endpoint=pe-idejon-lab-environment-state session=true", out.getvalue())

    def test_a_tagged_endpoint_with_another_name_is_removed_but_not_named(self):
        self.arm.put(ENDPOINTS + "/kv-fixture", "v", session.definitions(self.config, self.ids, ("state",))[0]["body"])
        self.arm.resources[ENDPOINTS + "/kv-fixture"]["properties"]["privateLinkServiceConnections"][0]["properties"]["privateLinkServiceId"] = OTHER
        self.arm.resources[STATE]["properties"]["privateEndpointConnections"] = []
        fields, out = self.run_command("down")
        self.assertEqual(fields["removed"], "other")
        self.assertNotIn(ENDPOINTS + "/kv-fixture", self.arm.resources)
        self.assertIsNone(PRIVATE.search(out), out)

    def test_a_second_down_writes_nothing(self):
        self.run_command("up")
        self.run_command("down")
        self.arm.calls.clear()
        fields, _ = self.run_command("down")
        self.assertEqual(self.arm.writes, [])
        self.assertEqual(fields["removed"], "nothing")

    def test_down_leaves_the_foundation_endpoints(self):
        self.arm.terraform_endpoint(STATE_ENDPOINT, STATE, "blob", "10.64.2.5")
        self.arm.terraform_endpoint(VAULT_ENDPOINT, VAULT, "vault")
        self.run_command("down")
        self.assertEqual(self.arm.writes, [])

    def test_down_is_not_decided_from_a_partial_list(self):
        self.run_command("up")
        self.arm.next_link = True
        self.arm.calls.clear()
        with self.assertRaisesRegex(Rejected, "listing is incomplete"):
            self.run_command("down")
        self.assertEqual(self.arm.writes, [])

    def test_down_builds_the_delete_path_from_a_checked_name(self):
        self.run_command("up")
        self.arm.resources[STATE_ENDPOINT]["name"] = "../../../resourceGroups/other"
        self.arm.calls.clear()
        with self.assertRaisesRegex(Rejected, "unexpected resource path"):
            self.run_command("down")
        self.assertEqual(self.arm.writes, [])


class ForeignConnectionTests(Fixture):
    def test_up_writes_nothing_while_a_foreign_connection_exists(self):
        for target in (VAULT, STATE):
            self.arm = FakeArm()
            self.arm.foreign_connection(target)
            with self.subTest(target=target), self.assertRaises(session.SessionFailure) as failure:
                self.run_command("up")
            self.assertEqual(str(failure.exception), "connection from outside the lab found")
            self.assertEqual(sum(failure.exception.fields.values()), 1)
            self.assertEqual(self.arm.writes, [])

    def test_down_still_removes_then_fails(self):
        self.run_command("up")
        self.arm.foreign_connection(VAULT)
        self.arm.calls.clear()
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("down")
        self.assertEqual(failure.exception.fields, {"foreign_state": 0, "foreign_vault": 1})
        self.assertEqual(self.arm.writes, [("DELETE", STATE_ENDPOINT)])

    def test_status_fails_and_lab_connections_do_not(self):
        self.arm.terraform_endpoint(STATE_ENDPOINT, STATE, "blob", "10.64.2.5")
        self.arm.terraform_endpoint(VAULT_ENDPOINT, VAULT, "vault")
        fields, out = self.run_command("status")
        self.assertEqual((fields["endpoints"], fields["session_endpoints"]), (2, 0))
        self.assertIn("target=state connections=1 foreign=0", out)
        self.assertIn("target=vault connections=1 foreign=0", out)
        self.arm.foreign_connection(STATE)
        with self.assertRaises(session.SessionFailure):
            self.run_command("status")

    def test_an_untagged_endpoint_to_a_target_is_foreign_too(self):
        self.arm.terraform_endpoint(ENDPOINTS + "/pe-made-by-hand", STATE, "blob")
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("status")
        self.assertEqual(failure.exception.fields, {"foreign_state": 1, "foreign_vault": 0})

    def test_a_lab_named_endpoint_in_another_group_is_foreign(self):
        self.arm.resources[STATE]["properties"]["privateEndpointConnections"] = [{"properties": {"privateEndpoint": {
            "id": STATE_ENDPOINT.replace("rg-fixture-management", "rg-other")}}}]
        with self.assertRaises(session.SessionFailure):
            self.run_command("status")

    def test_a_lab_endpoint_on_the_other_target_is_foreign(self):
        self.arm.resources[VAULT]["properties"]["privateEndpointConnections"] = [{"properties": {"privateEndpoint": {"id": STATE_ENDPOINT}}}]
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(failure.exception.fields, {"foreign_state": 0, "foreign_vault": 1})
        self.assertEqual(self.arm.writes, [])

    def test_a_connection_without_a_source_is_foreign(self):
        for item in ({}, {"properties": {}}, {"properties": {"privateEndpoint": {"id": None}}}):
            self.arm = FakeArm()
            self.arm.resources[STATE]["properties"]["privateEndpointConnections"] = [item]
            with self.subTest(item=item), self.assertRaises(session.SessionFailure):
                self.run_command("status")

    def test_the_state_account_must_report_its_connection_list(self):
        self.arm.resources[STATE]["properties"]["privateEndpointConnections"] = []
        self.arm.resources[VAULT]["properties"].pop("privateEndpointConnections", None)
        fields, _ = self.run_command("status")
        self.assertEqual(fields["endpoints"], 0)
        for target, value in ((STATE, None), (STATE, {}), (STATE, ["x"]), (VAULT, "none"), (VAULT, [None])):
            self.arm = FakeArm()
            self.arm.resources[STATE]["properties"]["privateEndpointConnections"] = []
            if value is None:
                del self.arm.resources[target]["properties"]["privateEndpointConnections"]
            else:
                self.arm.resources[target]["properties"]["privateEndpointConnections"] = value
            with self.subTest(target=target, value=value), self.assertRaisesRegex(Rejected, "connections are unreadable"):
                self.run_command("up")
            self.assertEqual(self.arm.writes, [])

    def test_a_missing_target_is_a_mismatch(self):
        del self.arm.resources[VAULT]
        with self.assertRaisesRegex(Rejected, "session target mismatch"):
            self.run_command("status")


class StatusTests(Fixture):
    def test_status_writes_nothing_and_describes_both_kinds(self):
        self.arm.terraform_endpoint(VAULT_ENDPOINT, VAULT, "vault")
        self.run_command("up")
        self.arm.calls.clear()
        _, out = self.run_command("status")
        self.assertEqual(self.arm.writes, [])
        self.assertIn("endpoint=pe-idejon-lab-environment-state session=true provisioning=Succeeded approval=automatic connection=Approved address=10.64.2.5", out)
        self.assertIn("endpoint=pe-idejon-lab-seed-vault session=false provisioning=Succeeded approval=manual connection=Approved address=10.64.2.4", out)

    def test_output_holds_no_id_account_name_or_brace(self):
        self.arm.terraform_endpoint(ENDPOINTS + "/pe-odd", OTHER, "blob")
        for name in ("kv-fixture", "fixtureenvstate", "22222222-2222-2222-2222-222222222222"):
            self.arm.terraform_endpoint(ENDPOINTS + "/" + name, OTHER, "blob", "10.64.2.77")
        self.arm.resources[ENDPOINTS + "/pe-odd"]["name"] = "pe {odd} " + SUB
        self.arm.resources[ENDPOINTS + "/pe-odd"]["properties"]["provisioningState"] = "kv-fixture 22222222-2222"
        self.arm.resources[(ENDPOINTS + "/pe-odd-nic").replace("privateEndpoints", "networkInterfaces")]["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = "fixtureenvstate"
        for command in ("up", "status", "down"):
            _, out = self.run_command(command, vault=command == "up")
            self.assertIsNone(PRIVATE.search(out), out)
        self.assertIn("endpoint=other session=false provisioning=unknown approval=manual connection=Approved address=other", out)
        self.assertEqual(out.count("endpoint=other session=false provisioning=Succeeded approval=manual connection=Approved address=other"), 3)
        self.assertNotIn("10.64.2.77", out)


class FoundryReceiptTests(unittest.TestCase):
    def test_the_foundry_ids_come_from_the_receipt(self):
        ids = session.layout(foundry_receipt())
        self.assertEqual(ids, {"management": MGMT, "vault": VAULT, "state": STATE, "subnet": SUBNET,
                               "vault_dns_zone": ZONES + "privatelink.vaultcore.azure.net",
                               "blob_dns_zone": ZONES + "privatelink.blob.core.windows.net",
                               "foundry": FOUNDRY, **{key: ZONES + name for key, name in FOUNDRY_ZONES.items()}})
        self.assertEqual(session.foundry_layout(foundry_receipt(), MGMT)[1], None)

    PARTIAL = {
        "no account record": lambda r: r["environments"]["dev01"].pop("foundry"),
        "no role definitions": lambda r: r["session_grants"].pop("role_definitions"),
        "no foundry role": lambda r: r["session_grants"]["role_definitions"].pop("foundry"),
        "role definitions are not a record": lambda r: r["session_grants"].update(role_definitions=["foundry"]),
        **{"no " + key: (lambda key: lambda r: r["session_grants"]["foundation_targets"].pop(key))(key) for key in FOUNDRY_ZONES},
        "only the account record": lambda r: (r["session_grants"].pop("role_definitions"),
                                              [r["session_grants"]["foundation_targets"].pop(key) for key in FOUNDRY_ZONES]),
        "only the zone targets": lambda r: (r["session_grants"].pop("role_definitions"), r["environments"]["dev01"].pop("foundry")),
        "only the role": lambda r: (r["environments"]["dev01"].pop("foundry"),
                                    [r["session_grants"]["foundation_targets"].pop(key) for key in FOUNDRY_ZONES]),
    }

    def test_a_receipt_from_before_the_foundry_bootstrap_has_no_foundry_ids(self):
        old = receipt()
        self.assertEqual(session.foundry_layout(old, MGMT), (None, "not-in-receipt"))
        self.assertFalse([key for key in session.layout(old) if "foundry" in key or key in FOUNDRY_ZONES])
        # With other role definitions present too, as in a real receipt from before the Foundry bootstrap.
        old["session_grants"]["role_definitions"] = {"endpoints": {}, "link": {}}
        self.assertEqual(session.foundry_layout(old, MGMT), (None, "not-in-receipt"))

    def test_a_receipt_with_only_part_of_the_foundry_record_is_refused_for_up_and_ignored_otherwise(self):
        # The bootstrap writes the account record, the role and the three zone targets together, or none of them.
        for name, change in self.PARTIAL.items():
            config = foundry_receipt()
            change(config)
            with self.subTest(name=name):
                with self.assertRaisesRegex(Rejected, "session target mismatch"):
                    session.foundry_layout(config, MGMT)
                with self.assertRaisesRegex(Rejected, "session target mismatch"):
                    session.layout(config)
                # Removing, listing and the vault session go on without the Foundry IDs.
                self.assertEqual(session.layout(config, foundry=False), session.layout(receipt()))

    def test_a_wrong_foundry_value_is_ignored_unless_the_command_creates_the_foundry_endpoint(self):
        config = foundry_receipt()
        config["environments"]["dev01"]["foundry"]["account_id"] = FOUNDRY.replace("rg-fixture-dev01", "rg-fixture-management")
        with self.assertRaisesRegex(Rejected, "session target mismatch"):
            session.layout(config)
        self.assertEqual(session.layout(config, foundry=False), session.layout(receipt()))
        # A good record is used whatever the command, so `status` and `down` still check the account's connections.
        self.assertEqual(session.layout(foundry_receipt(), foundry=False), session.layout(foundry_receipt()))
        self.assertIn("foundry", session.layout(foundry_receipt(), foundry=False))

    def test_a_deferred_foundry_zone_grant_is_a_skip_and_never_a_refusal(self):
        for key in FOUNDRY_ZONES:
            config = foundry_receipt()
            config["session_grants"]["foundation_targets"][key]["grant_deferred"] = True
            with self.subTest(key=key):
                self.assertEqual(session.layout(config), session.layout(receipt()))
                self.assertEqual(session.foundry_layout(config, MGMT), (None, "grant-deferred"))

    def test_the_original_targets_are_checked_as_before_with_a_foundry_receipt(self):
        config = foundry_receipt()
        config["session_grants"]["foundation_targets"]["blob_dns_zone"]["grant_deferred"] = True
        with self.assertRaisesRegex(Rejected, "deferred"):
            session.layout(config)
        config = foundry_receipt()
        config["vault"]["id"] = STATE
        with self.assertRaisesRegex(Rejected, "session target mismatch"):
            session.layout(config)

    def test_foundry_values_that_are_present_but_wrong_are_refused(self):
        elsewhere = "/subscriptions/99999999-9999-9999-9999-999999999999"
        zone = lambda r, key="openai_dns_zone": r["session_grants"]["foundation_targets"][key]
        account = lambda r: r["environments"]["dev01"]["foundry"]
        changes = {
            "account in another subscription": lambda r: (account(r).update(account_id=FOUNDRY.replace(SUB, elsewhere)),
                                                          r["environments"]["dev01"]["resource_group"].update(id=ENVRG.replace(SUB, elsewhere))),
            "account outside its environment group": lambda r: account(r).update(account_id=FOUNDRY.replace("rg-fixture-dev01", "rg-fixture-bootstrap")),
            "account is a storage account": lambda r: account(r).update(account_id=ENVRG + "/providers/Microsoft.Storage/storageAccounts/aiffixture"),
            "account is a child resource": lambda r: account(r).update(account_id=FOUNDRY + "/projects/labs"),
            "account id with a query": lambda r: account(r).update(account_id=FOUNDRY + "?x=1"),
            "account id is not text": lambda r: account(r).update(account_id=None),
            "account id missing": lambda r: account(r).pop("account_id"),
            "account record is not a record": lambda r: r["environments"]["dev01"].update(foundry="aif-fixture"),
            "environment group missing": lambda r: r["environments"]["dev01"].pop("resource_group"),
            "environment group is not a group": lambda r: r["environments"]["dev01"]["resource_group"].update(id=FOUNDRY),
            "two accounts": lambda r: r["environments"].update(dev02={"state": {"storage_account_id": STATE}, "resource_group": {"id": ENVRG + "2"},
                                                                     "foundry": {"account_id": FOUNDRY.replace("dev01", "dev012")}}),
            "zone outside management": lambda r: zone(r).update(id=BOOT + "/providers/Microsoft.Network/privateDnsZones/privatelink.openai.azure.com"),
            "zone is a link": lambda r: zone(r).update(id=zone(r)["id"] + "/virtualNetworkLinks/x"),
            "zone id missing": lambda r: zone(r).pop("id"),
            "zone target is not a record": lambda r: r["session_grants"]["foundation_targets"].update(openai_dns_zone="x"),
            "deferral unknown": lambda r: zone(r).pop("grant_deferred"),
            "deferral is null": lambda r: zone(r).update(grant_deferred=None),
            "deferral is text": lambda r: zone(r, "foundry_dns_zone").update(grant_deferred="false"),
            "a wrong zone that is also deferred": lambda r: zone(r).update(id=BOOT + "/providers/Microsoft.Network/privateDnsZones/x", grant_deferred=True),
        }
        for name, change in changes.items():
            config = foundry_receipt()
            change(config)
            with self.subTest(name=name), self.assertRaisesRegex(Rejected, "session target mismatch"):
                session.layout(config)


class FoundryFixture(Fixture):
    def setUp(self):
        self.config = foundry_receipt()
        self.ids = session.layout(self.config)
        self.arm = FakeArm(foundry=True)


class FoundryDefinitionTests(FoundryFixture):
    def test_the_sets_are_exactly_these(self):
        self.assertEqual(session.SETS, {"up": ("state", "foundry"), "up-vault": ("state", "vault")})
        self.assertEqual(session.COMMANDS, ("status", "up", "up-vault", "down"))
        self.assertEqual([key for key, spec in session.ENDPOINTS.items() if spec.get("optional")], ["foundry"])
        addresses = [address for spec in session.ENDPOINTS.values() for address in spec["members"].values()]
        self.assertEqual(sorted(addresses), ["10.64.2.4", "10.64.2.5", "10.64.2.6", "10.64.2.7", "10.64.2.8"])
        self.assertEqual(len({spec["name"] for spec in session.ENDPOINTS.values()}), 3)

    def test_foundry_endpoint_request_is_exact(self):
        wanted = session.definitions(self.config, self.ids, UP)
        self.assertEqual([want["key"] for want in wanted], ["state", "foundry"])
        foundry = wanted[1]
        self.assertEqual(foundry["id"], FOUNDRY_ENDPOINT)
        configuration = lambda member, address: {"name": "account-" + member, "properties": {"groupId": "account", "memberName": member, "privateIPAddress": address}}
        self.assertEqual(foundry["body"], {
            "location": "northcentralus",
            "tags": {"project": "idejon-lab", "managed_by": "session.py", "lifecycle": "session"},
            "properties": {"subnet": {"id": SUBNET},
                           "privateLinkServiceConnections": [{"name": "foundry", "properties": {"privateLinkServiceId": FOUNDRY, "groupIds": ["account"]}}],
                           "ipConfigurations": [configuration("default", "10.64.2.6"), configuration("secondary", "10.64.2.7"), configuration("third", "10.64.2.8")]}})
        self.assertEqual(foundry["zone_group"], {"id": FOUNDRY_GROUP, "body": {"properties": {"privateDnsZoneConfigs": [
            {"name": name, "properties": {"privateDnsZoneId": ZONES + name}} for name in FOUNDRY_ZONES.values()]}}})
        self.assertNotIn("manualPrivateLinkServiceConnections", foundry["body"]["properties"])

    def test_the_first_two_definitions_are_what_they_were(self):
        old = session.definitions(receipt(), session.layout(receipt()), UP_VAULT)
        new = session.definitions(self.config, self.ids, UP_VAULT)
        self.assertEqual([(want["body"], want["zone_group"]) for want in old], [(want["body"], want["zone_group"]) for want in new])
        self.assertEqual([want["addresses"] for want in new], [["10.64.2.5"], ["10.64.2.4"]])


class FoundryUpTests(FoundryFixture):
    def test_up_creates_the_state_endpoint_then_the_foundry_endpoint(self):
        fields, out = self.run_command("up")
        self.assertEqual(self.arm.writes, [("PUT", STATE_ENDPOINT), ("PUT", STATE_ENDPOINT + "/privateDnsZoneGroups/blob"),
                                           ("PUT", FOUNDRY_ENDPOINT), ("PUT", FOUNDRY_GROUP)])
        self.assertEqual(fields["written"], "pe-idejon-lab-environment-state:endpoint,pe-idejon-lab-environment-state:zone-group,"
                                            "pe-idejon-lab-foundry:endpoint,pe-idejon-lab-foundry:zone-group")
        self.assertEqual((fields["skipped"], fields["endpoints"], fields["session_endpoints"]), ("nothing", 2, 2))
        self.assertNotIn("skip=", out)
        self.assertIn("wrote=pe-idejon-lab-foundry:endpoint\nwrote=pe-idejon-lab-foundry:zone-group\n", out)
        self.assertIn("endpoint=pe-idejon-lab-foundry session=true provisioning=Succeeded approval=automatic connection=Approved address=" + FOUNDRY_ADDRESSES + "\n", out)
        self.assertIn("target=foundry connections=1 foreign=0\ntarget=state connections=1 foreign=0\ntarget=vault connections=0 foreign=0\n", out)
        self.assertIsNone(PRIVATE.search(out), out)

    def test_a_second_up_writes_nothing(self):
        self.run_command("up")
        self.arm.calls.clear()
        fields, out = self.run_command("up")
        self.assertEqual(self.arm.writes, [])
        self.assertEqual((fields["written"], fields["skipped"]), ("nothing", "nothing"))
        self.assertNotIn("wrote=", out)

    def test_up_vault_neither_creates_nor_mentions_the_foundry_endpoint(self):
        fields, out = self.run_command("up", vault=True)
        self.assertEqual([resource for method, resource in self.arm.writes],
                         [STATE_ENDPOINT, STATE_ENDPOINT + "/privateDnsZoneGroups/blob", VAULT_ENDPOINT, VAULT_ENDPOINT + "/privateDnsZoneGroups/vault"])
        self.assertNotIn("skipped", fields)
        self.assertNotIn("skip=", out)
        self.assertNotIn("pe-idejon-lab-foundry", out)
        # Each creating command leaves the other's endpoints alone.
        self.run_command("up")
        self.arm.calls.clear()
        fields, _ = self.run_command("up", vault=True)
        self.assertEqual(self.arm.writes, [])
        self.assertEqual(fields["session_endpoints"], 3)

    def expect_skip(self, reason, reads_account):
        fields, out = self.run_command("up")
        self.assertEqual(self.arm.writes, [("PUT", STATE_ENDPOINT), ("PUT", STATE_ENDPOINT + "/privateDnsZoneGroups/blob")])
        self.assertEqual((fields["skipped"], fields["session_endpoints"]), ("foundry:" + reason, 1))
        # Said before anything is written, so a run that fails later still shows it.
        self.assertTrue(out.startswith("skip=foundry:" + reason + "\nwrote=pe-idejon-lab-environment-state:endpoint\n"), out)
        self.assertNotIn("target=foundry", out)
        self.assertNotIn("pe-idejon-lab-foundry", out)
        self.assertEqual(("GET", FOUNDRY) in self.arm.calls, reads_account)
        self.assertIsNone(PRIVATE.search(out), out)

    def test_a_receipt_from_before_the_foundry_bootstrap_skips_foundry_and_still_creates_the_state_endpoint(self):
        self.config.clear()
        self.config.update(receipt())
        self.ids = session.layout(self.config)
        self.expect_skip("not-in-receipt", reads_account=False)

    def test_a_deferred_zone_grant_skips_foundry_and_still_creates_the_state_endpoint(self):
        for key in FOUNDRY_ZONES:
            self.setUp()
            self.config["session_grants"]["foundation_targets"][key]["grant_deferred"] = True
            self.ids = session.layout(self.config)
            with self.subTest(key=key):
                self.expect_skip("grant-deferred", reads_account=False)

    def test_an_account_that_does_not_exist_yet_skips_foundry_and_the_next_up_creates_it(self):
        self.arm = FakeArm()
        self.expect_skip("target-absent", reads_account=True)
        _, out = self.run_command("status")
        self.assertNotIn("foundry", out)
        self.arm.create_account()
        self.arm.calls.clear()
        fields, out = self.run_command("up")
        self.assertEqual(self.arm.writes, [("PUT", FOUNDRY_ENDPOINT), ("PUT", FOUNDRY_GROUP)])
        self.assertEqual((fields["skipped"], fields["session_endpoints"]), ("nothing", 2))

    def test_an_account_that_cannot_be_read_is_a_refusal_and_nothing_is_written(self):
        real_get = self.arm.get
        def get(resource, version):
            if resource == FOUNDRY:
                self.arm.calls.append(("GET", resource))
                raise RemoteHTTPFailure(403, None, "AuthorizationFailed", ("Microsoft.CognitiveServices/accounts/read",))
            return real_get(resource, version)
        self.arm.get = get
        for command in ("up", "status"):
            with self.subTest(command=command), contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(RemoteHTTPFailure) as failure:
                session.run(command, UP if command == "up" else (), self.arm, self.config, self.ids, no_wait(self.arm))
            self.assertEqual(failure.exception.status, 403)
            self.assertEqual(self.arm.writes, [])
            self.assertNotIn("skip=", out.getvalue())

    def test_the_account_is_read_with_its_own_api_version(self):
        versions = {}
        real_get = self.arm.get
        def get(resource, version):
            versions[resource] = version
            return real_get(resource, version)
        self.arm.get = get
        self.run_command("status")
        self.assertEqual((versions[FOUNDRY], versions[STATE], versions[VAULT]), ("2024-10-01", "2023-05-01", "2023-07-01"))

    def test_the_account_must_report_its_connection_list(self):
        for value in (None, {}, ["x"], "none"):
            self.setUp()
            if value is None:
                del self.arm.resources[FOUNDRY]["properties"]["privateEndpointConnections"]
            else:
                self.arm.resources[FOUNDRY]["properties"]["privateEndpointConnections"] = value
            with self.subTest(value=value), self.assertRaisesRegex(Rejected, "connections are unreadable"):
                self.run_command("up")
            self.assertEqual(self.arm.writes, [])

    def test_a_foreign_connection_on_the_account_is_a_refusal_not_a_skip(self):
        self.arm.foreign_connection(FOUNDRY)
        for command in ("up", "status"):
            with self.subTest(command=command), self.assertRaises(session.SessionFailure) as failure:
                self.run_command(command)
            self.assertEqual(str(failure.exception), "connection from outside the lab found")
            self.assertEqual(failure.exception.fields, {"foreign_foundry": 1, "foreign_state": 0, "foreign_vault": 0})
            self.assertEqual(self.arm.writes, [])

    def test_another_lab_endpoint_on_the_account_is_foreign(self):
        self.arm.resources[FOUNDRY]["properties"]["privateEndpointConnections"] = [{"properties": {"privateEndpoint": {"id": STATE_ENDPOINT}}}]
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(failure.exception.fields["foreign_foundry"], 1)
        self.assertEqual(self.arm.writes, [])

    def test_the_foundry_endpoint_must_be_approved_at_creation(self):
        self.arm = FakeArm()
        self.run_command("up")                 # the state endpoint exists and is approved
        self.arm.create_account()
        self.arm.approval = "Pending"
        self.arm.calls.clear()
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(str(failure.exception), "session endpoint was not approved at creation")
        self.assertEqual(failure.exception.fields, {"endpoint": "pe-idejon-lab-foundry", "connection": "Pending"})
        self.assertEqual(self.arm.writes, [("PUT", FOUNDRY_ENDPOINT)])

    def test_each_foundry_difference_is_refused_and_nothing_is_written(self):
        configurations = lambda endpoint: endpoint["properties"]["ipConfigurations"]
        changes = {
            "tag": lambda e: e["tags"].update(lifecycle="permanent"),
            "subnet": lambda e: e["properties"]["subnet"].update(id=SUBNET + "-other"),
            "target": lambda e: e["properties"]["privateLinkServiceConnections"][0]["properties"].update(privateLinkServiceId=FOUNDRY + "2"),
            "approval": lambda e: e["properties"].update(manualPrivateLinkServiceConnections=[{"properties": {}}]),
        }
        addresses = {
            "a member at another address": lambda e: configurations(e)[1]["properties"].update(privateIPAddress="10.64.2.9"),
            "a member missing": lambda e: configurations(e).pop(),
            "a member renamed": lambda e: configurations(e)[2]["properties"].update(memberName="fourth"),
            "two members swapped": lambda e: (configurations(e)[0]["properties"].update(privateIPAddress="10.64.2.7"),
                                              configurations(e)[1]["properties"].update(privateIPAddress="10.64.2.6")),
            "one member three times": lambda e: e["properties"].update(ipConfigurations=[configurations(e)[0]] * 3),
            "a fourth configuration": lambda e: configurations(e).append({"properties": {"groupId": "account", "memberName": "fourth", "privateIPAddress": "10.64.2.9"}}),
            "another group": lambda e: configurations(e)[0]["properties"].update(groupId="blob"),
        }
        for name, change in {**changes, **{name: change for name, change in addresses.items()}}.items():
            self.setUp()
            self.run_command("up")
            change(self.arm.resources[FOUNDRY_ENDPOINT])
            self.arm.calls.clear()
            with self.subTest(name=name), self.assertRaises(session.SessionFailure) as failure:
                self.run_command("up")
            self.assertEqual(str(failure.exception), "session endpoint differs from its definition")
            self.assertEqual(failure.exception.fields, {"endpoint": "pe-idejon-lab-foundry", "differs": name if name in changes else "address"})
            self.assertEqual(self.arm.writes, [])

    def test_the_zone_group_must_hold_exactly_the_three_zones(self):
        zones = lambda: self.arm.resources[FOUNDRY_GROUP]["properties"]["privateDnsZoneConfigs"]
        changes = {
            "a zone missing": lambda: zones().pop(),
            "a zone replaced": lambda: zones()[0]["properties"].update(privateDnsZoneId=ZONES + "privatelink.blob.core.windows.net"),
            "one zone three times": lambda: self.arm.resources[FOUNDRY_GROUP]["properties"].update(privateDnsZoneConfigs=[zones()[0]] * 3),
            "a fourth zone": lambda: zones().append({"properties": {"privateDnsZoneId": ZONES + "privatelink.blob.core.windows.net"}}),
            "a zone without an id": lambda: zones()[1]["properties"].pop("privateDnsZoneId"),
        }
        for name, change in changes.items():
            self.setUp()
            self.run_command("up")
            change()
            self.arm.calls.clear()
            with self.subTest(name=name), self.assertRaises(session.SessionFailure) as failure:
                self.run_command("up")
            self.assertEqual((str(failure.exception), failure.exception.fields), ("session zone group differs from its definition", {"endpoint": "pe-idejon-lab-foundry"}))
            self.assertEqual(self.arm.writes, [])
        # Order and letter case are Azure's to choose.
        self.setUp()
        self.run_command("up")
        self.arm.resources[FOUNDRY_GROUP]["properties"]["privateDnsZoneConfigs"] = [
            {"properties": {"privateDnsZoneId": item["properties"]["privateDnsZoneId"].upper()}} for item in reversed(zones())]
        self.arm.calls.clear()
        self.run_command("up")
        self.assertEqual(self.arm.writes, [])

    def test_the_interface_must_hold_exactly_the_three_addresses(self):
        interface = FOUNDRY_ENDPOINT.replace("/privateEndpoints/", "/networkInterfaces/") + "-nic"
        configurations = lambda: self.arm.resources[interface]["properties"]["ipConfigurations"]
        changes = {
            "an address missing": lambda: configurations().pop(),
            "another address": lambda: configurations()[0]["properties"].update(privateIPAddress="10.64.2.9"),
            "an address without a value": lambda: configurations()[0]["properties"].pop("privateIPAddress"),
            "no addresses": lambda: configurations().clear(),
        }
        for name, change in changes.items():
            self.setUp()
            self.run_command("up")
            change()
            with self.subTest(name=name), self.assertRaises(session.SessionFailure) as failure:
                self.run_command("up")
            self.assertEqual(failure.exception.fields, {"endpoint": "pe-idejon-lab-foundry", "differs": "interface-address"})
        self.setUp()
        self.run_command("up")
        configurations().reverse()
        self.run_command("up")

    def test_a_failed_foundry_endpoint_is_replaced_once_and_the_state_endpoint_is_left(self):
        self.arm = FakeArm()
        self.run_command("up")
        self.arm.create_account()
        self.arm.failing = 1
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(session.SessionFailure, "failed to provision"):
            session.run("up", UP, self.arm, self.config, self.ids, no_wait(self.arm))
        self.arm.calls.clear()
        fields, _ = self.run_command("up")
        self.assertEqual(self.arm.writes, [("DELETE", FOUNDRY_ENDPOINT), ("PUT", FOUNDRY_ENDPOINT), ("PUT", FOUNDRY_GROUP)])
        self.assertEqual(fields["written"], "pe-idejon-lab-foundry:failed-endpoint-delete,pe-idejon-lab-foundry:endpoint,pe-idejon-lab-foundry:zone-group")
        self.assertEqual(len(self.arm.resources[FOUNDRY]["properties"]["privateEndpointConnections"]), 1)

    def test_a_foundry_endpoint_made_by_hand_is_refused_and_left_alone(self):
        self.arm.terraform_endpoint(FOUNDRY_ENDPOINT, FOUNDRY, "account", "10.64.2.6")
        with self.assertRaises(session.SessionFailure) as failure:
            self.run_command("up")
        self.assertEqual(str(failure.exception), "session endpoint differs from its definition")
        self.assertEqual(failure.exception.fields, {"endpoint": "pe-idejon-lab-foundry", "differs": "address,approval,tag,target"})
        # The state endpoint comes first in the set and is made; the endpoint made by hand is not touched, and `down` leaves it.
        self.assertEqual(self.arm.writes, [("PUT", STATE_ENDPOINT), ("PUT", STATE_ENDPOINT + "/privateDnsZoneGroups/blob")])
        self.run_command("down")
        self.assertIn(FOUNDRY_ENDPOINT, self.arm.resources)


class FoundryDownAndStatusTests(FoundryFixture):
    def test_down_removes_all_three_session_endpoints(self):
        self.run_command("up")
        self.run_command("up", vault=True)
        self.arm.calls.clear()
        fields, out = self.run_command("down")
        self.assertEqual(sorted(self.arm.writes), [("DELETE", STATE_ENDPOINT), ("DELETE", FOUNDRY_ENDPOINT), ("DELETE", VAULT_ENDPOINT)])
        self.assertEqual(fields["removed"], "pe-idejon-lab-environment-state,pe-idejon-lab-foundry,pe-idejon-lab-seed-vault")
        self.assertEqual((fields["endpoints"], fields["session_endpoints"]), (0, 0))
        self.assertNotIn("skipped", fields)
        self.assertIn("target=foundry connections=0 foreign=0", out)
        self.assertIsNone(PRIVATE.search(out), out)

    def test_down_removes_the_foundry_endpoint_whatever_the_receipt_says(self):
        # A tagged endpoint is removed by its tag: an older receipt, or an account that has been deleted, changes nothing.
        self.run_command("up")
        for change in (lambda: self.config.update(receipt()), lambda: self.arm.resources.pop(FOUNDRY)):
            change()
            self.ids = session.layout(self.config)
        fields, out = self.run_command("down")
        self.assertEqual(fields["removed"], "pe-idejon-lab-environment-state,pe-idejon-lab-foundry")
        self.assertNotIn(FOUNDRY_ENDPOINT, self.arm.resources)
        self.assertNotIn("target=foundry", out)

    def test_status_lists_the_foundry_endpoint_and_its_target(self):
        self.run_command("up")
        self.arm.calls.clear()
        fields, out = self.run_command("status")
        self.assertEqual(self.arm.writes, [])
        self.assertNotIn("skipped", fields)
        self.assertIn("endpoint=pe-idejon-lab-foundry session=true provisioning=Succeeded approval=automatic connection=Approved address=" + FOUNDRY_ADDRESSES, out)
        self.assertIn("target=foundry connections=1 foreign=0", out)

    def test_a_foundry_endpoint_with_other_addresses_does_not_print_them(self):
        self.run_command("up")
        interface = FOUNDRY_ENDPOINT.replace("/privateEndpoints/", "/networkInterfaces/") + "-nic"
        self.arm.resources[interface]["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.64.2.77"
        _, out = self.run_command("status")
        self.assertIn("endpoint=pe-idejon-lab-foundry session=true provisioning=Succeeded approval=automatic connection=Approved address=other", out)
        self.assertNotIn("10.64.2.77", out)
        # Two of the three is not the defined set either.
        self.arm.resources[interface]["properties"]["ipConfigurations"].pop(0)
        _, out = self.run_command("status")
        self.assertIn("pe-idejon-lab-foundry session=true provisioning=Succeeded approval=automatic connection=Approved address=other", out)


class SettleTests(unittest.TestCase):
    class Scripted:
        def __init__(self, answers):
            self.answers, self.reads = list(answers), 0
        def get(self, resource, version):
            self.reads += 1
            return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        def failure(self, resource, sleep):
            sleep(0)   # the caller's sleep, never the real one
            return {"azure_error_code": "Fixture", "asked_about": resource}

    def settle(self, answers, gone=False, ticks=None):
        arm, naps = self.Scripted(answers), []
        clock = iter(ticks or range(0, 10_000, 5))
        result = session.settle(arm, STATE_ENDPOINT, "v", gone=gone, sleep=naps.append, clock=lambda: next(clock))
        return result, arm.reads, naps

    def state(self, value):
        return {"properties": {"provisioningState": value}}

    def test_waits_until_succeeded(self):
        result, reads, naps = self.settle([None, self.state("Updating"), self.state("Updating"), self.state("Succeeded")])
        self.assertEqual((result, reads, naps), (self.state("Succeeded"), 4, [5, 5, 5]))

    def test_failed_and_canceled_stop_at_once(self):
        for value in ("Failed", "Canceled"):
            with self.subTest(value=value), self.assertRaisesRegex(session.SessionFailure, "failed to provision") as failure:
                self.settle([self.state("Updating"), self.state(value)])
            self.assertEqual(failure.exception.fields, {"azure_error_code": "Fixture", "asked_about": STATE_ENDPOINT})

    def test_waits_until_gone(self):
        result, reads, _ = self.settle([self.state("Deleting"), self.state("Deleting"), None], gone=True)
        self.assertEqual((result, reads), (None, 3))

    def test_gives_up_after_the_wait(self):
        for answers, gone in (([self.state("Updating")], False), ([self.state("Deleting")], True), ([None], False)):
            with self.subTest(gone=gone, answers=answers), self.assertRaisesRegex(session.SessionFailure, "did not finish in time"):
                self.settle(answers, gone=gone, ticks=[0, 100, 200, 300, 400])


class ArmTests(unittest.TestCase):
    class Tokens:
        def token(self, scope):
            return "fixture-token"

    def arm(self):
        return session.Arm(self.Tokens(), SUB.rsplit("/", 1)[1], ENDPOINTS)

    def test_calls_stay_inside_the_subscription_and_on_resource_paths(self):
        for resource in ("https://example.invalid/x", STATE_ENDPOINT + "?api-version=1", STATE_ENDPOINT + "/../x", None,
                         STATE_ENDPOINT.replace("22222222", "99999999"), "/subscriptions", STATE_ENDPOINT + "#x", STATE_ENDPOINT + " "):
            with self.subTest(resource=resource), patch("session.exchange") as request, self.assertRaisesRegex(Rejected, "unexpected resource path"):
                self.arm().get(resource, "2023-11-01")
            request.assert_not_called()

    def test_put_is_json_to_resource_manager_without_a_precondition(self):
        with patch("session.exchange", return_value=(b'{"name":"x"}', {})) as exchange:
            self.assertIsNone(self.arm().put(STATE_ENDPOINT, "2023-11-01", {"location": "x"}))
        args, kw = exchange.call_args
        self.assertEqual(args[0], "https://management.azure.com" + STATE_ENDPOINT + "?api-version=2023-11-01")
        self.assertEqual((kw["method"], json.loads(kw["data"])), ("PUT", {"location": "x"}))
        self.assertEqual(kw["headers"], {"Authorization": "Bearer fixture-token", "Content-Type": "application/json"})
        for status in (409, 412):
            with patch("session.exchange", side_effect=RemoteHTTPFailure(status)), self.assertRaises(RemoteHTTPFailure):
                self.arm().put(STATE_ENDPOINT, "v", {})

    OPERATION = "https://management.azure.com" + SUB + "/providers/Microsoft.Network/locations/northcentralus/operations/33333333-3333-3333-3333-333333333333?api-version=2023-11-01&t=638&c=MIIH%2Bx&s=a-b_c&h=d"

    def failure(self, header, *answers):
        """What `failure` reports after a PUT answered with `header`, when the operation then answers `answers`."""
        arm, self.naps = self.arm(), []
        replies = [(b"{}", {"Azure-AsyncOperation": header} if header is not None else {})] + list(answers)
        with patch("session.exchange", side_effect=replies) as exchange:
            arm.put(STATE_ENDPOINT, "v", {})
            return arm.failure(STATE_ENDPOINT, self.naps.append), exchange.call_args_list[1:]

    def test_a_failed_write_reports_azures_codes_and_never_its_message(self):
        body = {"status": "Failed", "error": {"code": "PrivateEndpointFailed", "message": "private " + STATE, "details": [
            {"code": "InnerB", "message": STATE}, {"code": "InnerA"}, {"code": "has space " + SUB}, {"code": 5}, "x", {"code": "InnerA"}]}}
        fields, calls = self.failure(self.OPERATION, (json.dumps(body).encode(), {}))
        self.assertEqual(fields, {"azure_operation": "Failed", "azure_error_code": "PrivateEndpointFailed", "azure_detail_codes": "InnerA,InnerB"})
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0].args[0], calls[0].kwargs), (self.OPERATION, {"headers": {"Authorization": "Bearer fixture-token"}}))
        self.assertIsNone(PRIVATE.search(" ".join(fields.values())))

    def test_each_resource_is_asked_about_its_own_last_write(self):
        arm, group = self.arm(), STATE_ENDPOINT + "/privateDnsZoneGroups/blob"
        first, second, third = (self.OPERATION.replace("33333333", digit * 8) for digit in "456")
        replies = [(b"{}", {"Azure-AsyncOperation": first}), (b"{}", {"Azure-AsyncOperation": second}), (b"{}", {"Azure-AsyncOperation": third}),
                   (b'{"status":"Failed"}', {}), (b'{"status":"Failed"}', {})]
        with patch("session.exchange", side_effect=replies) as exchange:
            arm.put(STATE_ENDPOINT, "v", {})
            arm.put(group, "v", {})
            arm.put(STATE_ENDPOINT, "v", {})
            arm.failure(group)
            arm.failure(STATE_ENDPOINT)
        self.assertEqual([call.args[0] for call in exchange.call_args_list[3:]], [second, third])

    def test_an_operation_without_a_usable_error_reports_only_its_state(self):
        for body, expected in ((b'{"status":"Failed"}', {"azure_operation": "Failed"}),
                               (b'{"status":"Failed","error":{"code":"not a code!","details":"x"}}', {"azure_operation": "Failed"}),
                               (b'{"status":"Canceled","error":["x"]}', {"azure_operation": "Canceled"}),
                               (b'{"status":"Succeeded"}', {"azure_operation": "Succeeded"})):
            with self.subTest(body=body):
                self.assertEqual(self.failure(self.OPERATION, (body, {}))[0], expected)
                self.assertEqual(self.naps, [])
        for answer in (Rejected("remote request rejected"), (b"not json", {}), (b"[]", {}), (b"null", {})):
            with self.subTest(answer=answer):
                self.assertEqual(self.failure(self.OPERATION, answer)[0], {"azure_operation": "unreadable"})
        self.assertEqual(self.failure(self.OPERATION, RemoteHTTPFailure(403))[0], {"azure_operation": "unreadable", "azure_operation_http_status": 403})

    def test_an_unfinished_operation_is_read_again_a_few_times(self):
        running, failed = (b'{"status":"InProgress"}', {}), (b'{"status":"Failed","error":{"code":"Late"}}', {})
        fields, calls = self.failure(self.OPERATION, running, failed)
        self.assertEqual((fields, len(calls), self.naps), ({"azure_operation": "Failed", "azure_error_code": "Late"}, 2, [5]))
        fields, calls = self.failure(self.OPERATION, running, (b'{"status":"In Progress " }', {}), running, failed)
        self.assertEqual((fields, len(calls), self.naps), ({"azure_operation": "InProgress"}, 3, [5, 5]))
        fields, calls = self.failure(self.OPERATION, running, RemoteHTTPFailure(429))
        self.assertEqual(fields, {"azure_operation": "unreadable", "azure_operation_http_status": 429})

    def test_a_real_write_is_followed_to_its_operation_through_settle(self):
        from email.message import Message
        headers = Message()
        headers["azure-asyncoperation"] = self.OPERATION     # real response headers are read without regard to case
        failed_endpoint = json.dumps({"properties": {"provisioningState": "Failed"}}).encode()
        operation = json.dumps({"status": "Failed", "error": {"code": "PrivateEndpointFailed", "message": STATE}}).encode()
        arm = self.arm()
        with patch("session.exchange", side_effect=[(b"{}", headers), (failed_endpoint, {}), (operation, {})]) as exchange:
            arm.put(STATE_ENDPOINT, "v", {})
            with self.assertRaises(session.SessionFailure) as failure:
                session.settle(arm, STATE_ENDPOINT, "v", sleep=lambda seconds: None, clock=ticking())
        self.assertEqual(failure.exception.fields, {"azure_operation": "Failed", "azure_error_code": "PrivateEndpointFailed"})
        self.assertEqual(exchange.call_args_list[2].args[0], self.OPERATION)

    def test_the_token_only_goes_to_an_operation_of_this_subscription_on_resource_manager(self):
        good = self.OPERATION
        self.assertEqual(self.failure(None), ({"azure_operation": "noheader"}, []))
        self.assertEqual(self.arm().failure(STATE_ENDPOINT), {"azure_operation": "noheader"})
        for header in (5, "", good.replace("https://", "http://"), good.replace("Network", "Networ\u212a"), good.replace("subscriptions", "\u017fubscriptions"), good.replace("management.azure.com", "management.azure.com.example.invalid"),
                       good.replace("management.azure.com/", "example.invalid/"), good.replace("22222222", "99999999"),
                       good.replace("Microsoft.Network", "Microsoft.Other"), good.replace("/operations/", "/operations/../"),
                       good + "#x", good + " ", good + "\nx", good.split("?")[0], good.replace("?", "/x?"), "https://management.azure.com@example.invalid/" + good.split(".com/")[1]):
            with self.subTest(header=header):
                fields, calls = self.failure(header)
                self.assertEqual((fields, calls), ({"azure_operation": "unrecognised"}, []))
        self.assertEqual(self.failure(good.replace("/subscriptions/", "/SUBSCRIPTIONS/"), (b'{"status":"Failed"}', {}))[0], {"azure_operation": "Failed"})

    def test_writes_only_go_below_the_endpoint_collection(self):
        interface = STATE_ENDPOINT.replace("/privateEndpoints/", "/networkInterfaces/")
        for resource in (VAULT, STATE, SUBNET, MGMT, ENDPOINTS, interface, ENDPOINTS + "-other/x", ENDPOINTS.replace("rg-fixture-management", "rg-other") + "/x"):
            for write in (lambda arm: arm.put(resource, "v", {}), lambda arm: arm.delete(resource, "v")):
                with self.subTest(resource=resource), patch("session.exchange") as request, self.assertRaisesRegex(Rejected, "unexpected resource path"):
                    write(self.arm())
                request.assert_not_called()
        with patch("session.exchange", return_value=(b"", {})) as request:
            self.arm().delete(STATE_ENDPOINT, "v")
            self.arm().put(STATE_ENDPOINT + "/privateDnsZoneGroups/blob", "v", {})
        self.assertEqual([call.kwargs["method"] for call in request.call_args_list], ["DELETE", "PUT"])
        with patch("session.exchange", return_value=(b"{}", {})):
            self.assertEqual(self.arm().get(VAULT, "v"), {})

    def test_absent_is_none_and_other_failures_are_not(self):
        with patch("session.exchange", side_effect=RemoteHTTPFailure(404)):
            self.assertIsNone(self.arm().get(STATE_ENDPOINT, "v"))
            self.arm().delete(STATE_ENDPOINT, "v")
        with patch("session.exchange", side_effect=RemoteHTTPFailure(403)):
            for call in (lambda: self.arm().get(STATE_ENDPOINT, "v"), lambda: self.arm().delete(STATE_ENDPOINT, "v")):
                with self.assertRaises(RemoteHTTPFailure):
                    call()

    def test_a_paged_or_malformed_list_is_refused(self):
        for body in (b'{"value":[],"nextLink":"https://management.azure.com/next"}', b'{}', b'{"value":{}}', b'[]', b'{"value":["x"]}', b'{"value":[null]}'):
            with self.subTest(body=body), patch("session.exchange", return_value=(body, {})), self.assertRaisesRegex(Rejected, "listing is incomplete"):
                self.arm().list(ENDPOINTS, "v")
        with patch("session.exchange", return_value=(b'{"value":[{"name":"a"}]}', {})):
            self.assertEqual(self.arm().list(ENDPOINTS, "v"), [{"name": "a"}])


class ContextTests(unittest.TestCase):
    def test_manual_and_scheduled_runs_of_main(self):
        with patch.dict("os.environ", ENV, clear=True):
            for command in ("status", "up", "down"):
                session.session_context(command)
        with patch.dict("os.environ", ENV | {"GITHUB_EVENT_NAME": "schedule"}, clear=True):
            session.session_context("down")

    def test_a_scheduled_run_may_only_remove(self):
        with patch.dict("os.environ", ENV | {"GITHUB_EVENT_NAME": "schedule"}, clear=True):
            for command in ("up", "status"):
                with self.subTest(command=command), self.assertRaisesRegex(Rejected, "scheduled runs may only remove"):
                    session.session_context(command)

    def test_other_contexts_are_refused(self):
        for key, value in {"GITHUB_REPOSITORY": "other/fork", "GITHUB_REF": "refs/heads/feature", "GITHUB_EVENT_NAME": "pull_request",
                           "PLATFORM_DEPLOYMENT_ENABLED": "false"}.items():
            with self.subTest(key=key), patch.dict("os.environ", ENV | {key: value}, clear=True), self.assertRaises(Rejected):
                session.session_context("down")


class MainTests(unittest.TestCase):
    def main(self, argv, arm=None, environment=None, **patches):
        arm = arm or FakeArm()
        defaults = {"verify_environment": lambda name: self.verified.append(name), "load_config": receipt,
                    "Azure": lambda config, identity: self.identities.append(identity), "Arm": lambda azure, subscription, writable: self.writable.append(writable) or arm,
                    "settle": lambda arm, resource, version, gone=False: REAL_SETTLE(arm, resource, version, gone=gone, sleep=lambda seconds: None, clock=ticking())}
        self.verified, self.identities, self.writable = [], [], []
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict("os.environ", environment or ENV, clear=True))
            for name, value in (defaults | patches).items():
                stack.enter_context(patch("session." + name, value))
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            code = session.main(argv)
        return code, out.getvalue(), arm

    def test_up_vault_is_up_with_the_vault(self):
        for argv in (["up-vault"], ["up", "--vault"]):
            code, out, arm = self.main(argv)
            self.assertEqual(code, 0, out)
            self.assertIn(VAULT_ENDPOINT, arm.resources)
            self.assertIn("status=session-up-ok", out)
            self.assertEqual((self.verified, self.identities, self.writable), (["foundation-session"], ["session"], [ENDPOINTS]))

    def test_vault_flag_only_applies_to_up(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.main(["down", "--vault"])

    def test_nothing_is_read_before_the_context_and_environment_checks_pass(self):
        code, out, arm = self.main(["down"], environment=ENV | {"GITHUB_REF": "refs/heads/feature"})
        self.assertEqual((code, arm.calls, self.verified), (1, [], []))
        self.assertIn("code=untrusted-run", out)
        def refuse(name):
            raise Rejected("environment branch policy must be main only")
        code, out, arm = self.main(["down"], verify_environment=refuse)
        self.assertEqual((code, arm.calls), (1, []))
        self.assertIn("code=environment-policy\nstage=environment-policy", out)

    def test_a_refused_create_names_the_azure_code_and_action_only(self):
        arm = FakeArm()
        def refuse(resource, version, body):
            raise RemoteHTTPFailure(403, None, "LinkedAuthorizationFailed", ("Microsoft.Storage/storageAccounts/PrivateEndpointConnectionsApproval/action",))
        arm.put = refuse
        code, out, _ = self.main(["up"], arm=arm)
        self.assertEqual(code, 1)
        self.assertEqual(out, "skip=foundry:not-in-receipt\ntarget=state connections=0 foreign=0\ntarget=vault connections=0 foreign=0\n"
                              "status=rejected\nazure_actions=Microsoft.Storage/storageAccounts/PrivateEndpointConnectionsApproval/action\n"
                              "azure_error_code=LinkedAuthorizationFailed\ncode=remote-failure\nhttp_status=403\nstage=up\n")

    def test_a_transport_failure_is_not_called_an_identity_failure(self):
        arm = FakeArm()
        def unreachable(resource, version, body):
            raise Rejected("remote request rejected")
        arm.put = unreachable
        code, out, _ = self.main(["up"], arm=arm)
        self.assertIn("status=rejected\ncode=remote-unreachable\nstage=up\n", out)
        code, out, _ = self.main(["status"], environment=ENV | {"PLATFORM_DEPLOYMENT_ENABLED": "false"})
        self.assertEqual(out, "status=rejected\ncode=untrusted-run\nstage=workflow-context\n")

    def test_a_token_failure_reports_safe_fields(self):
        def refuse(config, identity):
            raise AzureTokenFailure("entra-token-exchange", 400, "AADSTS70021", {"issuer": True, "subject": False})
        code, out, _ = self.main(["status"], Azure=refuse)
        self.assertEqual(code, 1)
        self.assertEqual(out, "status=rejected\nclaim_issuer=true\nclaim_subject=false\ncode=entra-token-exchange\nhttp_status=400\n"
                              "remote_error_code=AADSTS70021\nstage=configuration\n")

    def test_session_failures_have_public_codes_and_no_private_text(self):
        arm = FakeArm()
        arm.terraform_endpoint(STATE_ENDPOINT, STATE, "blob", "10.64.2.5")
        code, out, _ = self.main(["up"], arm=arm)
        self.assertEqual(code, 1)
        self.assertIn("code=endpoint-mismatch\ndiffers=approval,tag,target\nendpoint=pe-idejon-lab-environment-state\nstage=up\n", out)
        arm = FakeArm()
        arm.foreign_connection(VAULT)
        code, out, _ = self.main(["status"], arm=arm)
        self.assertIn("code=foreign-connection\nforeign_state=0\nforeign_vault=1\nstage=status\n", out)
        self.assertIsNone(PRIVATE.search(out), out)

    def test_a_failed_provisioning_prints_azures_codes(self):
        arm = FakeArm()
        arm.failing = 1
        arm.failure_fields = {"azure_operation": "Failed", "azure_error_code": "PrivateEndpointFailed", "azure_detail_codes": "InnerA,InnerB"}
        code, out, _ = self.main(["up"], arm=arm)
        self.assertEqual(code, 1)
        self.assertIn("wrote=pe-idejon-lab-environment-state:endpoint\n", out)
        self.assertTrue(out.endswith("status=rejected\nazure_detail_codes=InnerA,InnerB\nazure_error_code=PrivateEndpointFailed\nazure_operation=Failed\n"
                                     "code=provisioning-failed\nstage=up\n"), out)
        self.assertIsNone(PRIVATE.search(out), out)

    def test_an_unexpected_error_is_unknown_and_silent(self):
        def explode():
            raise RuntimeError("private detail " + SUB)
        code, out, _ = self.main(["status"], load_config=explode)
        self.assertEqual((code, out), (1, "status=rejected\ncode=unknown-error\nstage=configuration\n"))

    def test_every_session_message_has_a_code(self):
        source = (ROOT / "scripts/session.py").read_text()
        raised = set(re.findall(r'(?:Rejected|SessionFailure)\("([^"]+)"', source))
        self.assertEqual(raised - set(session.SESSION_REASONS), set())
        # The only messages taken over from cloud.py, to give them a reason that fits this script.
        self.assertEqual(set(session.SESSION_REASONS) - raised, {"remote request rejected", "redirects are forbidden"})
        self.assertTrue(set(session.SESSION_REASONS) - raised <= set(protocol._CODES))


class FoundryMainTests(unittest.TestCase):
    main = MainTests.main

    def test_up_with_the_foundry_receipt_prints_exactly_this(self):
        code, out, arm = self.main(["up"], arm=FakeArm(foundry=True), load_config=foundry_receipt)
        self.assertEqual(code, 0, out)
        self.assertEqual(out, "".join(line + "\n" for line in (
            "wrote=pe-idejon-lab-environment-state:endpoint", "wrote=pe-idejon-lab-environment-state:zone-group",
            "wrote=pe-idejon-lab-foundry:endpoint", "wrote=pe-idejon-lab-foundry:zone-group",
            "endpoint=pe-idejon-lab-environment-state session=true provisioning=Succeeded approval=automatic connection=Approved address=10.64.2.5",
            "endpoint=pe-idejon-lab-foundry session=true provisioning=Succeeded approval=automatic connection=Approved address=" + FOUNDRY_ADDRESSES,
            "target=foundry connections=1 foreign=0", "target=state connections=1 foreign=0", "target=vault connections=0 foreign=0",
            "status=session-up-ok", "endpoints=2", "session_endpoints=2", "skipped=nothing",
            "written=pe-idejon-lab-environment-state:endpoint,pe-idejon-lab-environment-state:zone-group,pe-idejon-lab-foundry:endpoint,pe-idejon-lab-foundry:zone-group")))
        self.assertEqual(self.writable, [ENDPOINTS])
        code, out, _ = self.main(["up"], arm=arm, load_config=foundry_receipt)
        self.assertIn("status=session-up-ok\nendpoints=2\nsession_endpoints=2\nskipped=nothing\nwritten=nothing\n", out)

    def test_up_says_why_foundry_was_skipped(self):
        deferred = foundry_receipt()
        deferred["session_grants"]["foundation_targets"]["openai_dns_zone"]["grant_deferred"] = True
        cases = {"not-in-receipt": (receipt, FakeArm(foundry=True)), "grant-deferred": (lambda: deferred, FakeArm(foundry=True)),
                 "target-absent": (foundry_receipt, FakeArm())}
        for reason, (config, arm) in cases.items():
            with self.subTest(reason=reason):
                code, out, _ = self.main(["up"], arm=arm, load_config=config)
                self.assertEqual(code, 0, out)
                self.assertTrue(out.startswith("skip=foundry:" + reason + "\nwrote=pe-idejon-lab-environment-state:endpoint\n"), out)
                self.assertTrue(out.endswith("status=session-up-ok\nendpoints=1\nsession_endpoints=1\nskipped=foundry:" + reason + "\n"
                                             "written=pe-idejon-lab-environment-state:endpoint,pe-idejon-lab-environment-state:zone-group\n"), out)
                self.assertNotIn(FOUNDRY_ENDPOINT, arm.resources)
                self.assertIsNone(PRIVATE.search(out), out)

    def test_the_other_commands_never_print_a_skip(self):
        for argv in (["status"], ["down"], ["up-vault"]):
            for config in (receipt, foundry_receipt):
                with self.subTest(argv=argv, config=config.__name__):
                    code, out, _ = self.main(argv, load_config=config)
                    self.assertEqual(code, 0, out)
                    self.assertNotIn("skip", out)

    def test_a_refused_account_read_names_the_azure_code_and_action_only(self):
        arm = FakeArm(foundry=True)
        real_get = arm.get
        def get(resource, version):
            if resource == FOUNDRY:
                raise RemoteHTTPFailure(403, None, "AuthorizationFailed", ("Microsoft.CognitiveServices/accounts/read",))
            return real_get(resource, version)
        arm.get = get
        code, out, _ = self.main(["up"], arm=arm, load_config=foundry_receipt)
        self.assertEqual((code, arm.writes), (1, []))
        self.assertEqual(out, "status=rejected\nazure_actions=Microsoft.CognitiveServices/accounts/read\nazure_error_code=AuthorizationFailed\n"
                              "code=remote-failure\nhttp_status=403\nstage=up\n")

    def test_a_wrong_foundry_value_stops_only_the_command_that_creates_the_foundry_endpoint(self):
        def wrong():
            config = foundry_receipt()
            config["environments"]["dev01"]["foundry"]["account_id"] = FOUNDRY.replace("rg-fixture-dev01", "rg-fixture-management")
            return config

        def partial():
            config = foundry_receipt()
            config["session_grants"]["foundation_targets"].pop("openai_dns_zone")
            return config
        for config in (wrong, partial):
            code, out, arm = self.main(["up"], load_config=config)
            self.assertEqual((code, arm.calls, out), (1, [], "status=rejected\ncode=target-mismatch\nstage=configuration\n"))
            # The nightly removal, listing and the vault session must not depend on a Foundry value.
            for argv, status in ((["status"], "session-status-ok"), (["down"], "session-down-ok"), (["up-vault"], "session-up-ok")):
                with self.subTest(config=config.__name__, argv=argv):
                    code, out, arm = self.main(argv, arm=FakeArm(foundry=True), load_config=config)
                    self.assertEqual(code, 0, out)
                    self.assertIn("status=" + status + "\n", out)
                    self.assertNotIn(("GET", FOUNDRY), arm.calls)
                    self.assertNotIn("target=foundry", out)

    def test_down_with_a_wrong_foundry_value_still_removes_the_foundry_endpoint(self):
        arm = FakeArm(foundry=True)
        self.assertEqual(self.main(["up"], arm=arm, load_config=foundry_receipt)[0], 0)

        def wrong():
            config = foundry_receipt()
            config["environments"]["dev01"]["foundry"]["account_id"] = FOUNDRY + "/projects/x"
            return config
        code, out, _ = self.main(["down"], arm=arm, load_config=wrong)
        self.assertEqual(code, 0, out)
        self.assertIn("removed=pe-idejon-lab-environment-state,pe-idejon-lab-foundry\n", out)
        self.assertIn("session_endpoints=0\n", out)

    def test_the_vault_session_never_reads_the_foundry_account(self):
        # Not even with a good receipt: `up-vault` does not create the Foundry endpoint, so a failed Foundry read cannot stop it.
        arm = FakeArm(foundry=True)
        code, out, arm = self.main(["up-vault"], arm=arm, load_config=foundry_receipt)
        self.assertEqual(code, 0, out)
        self.assertNotIn(("GET", FOUNDRY), arm.calls)
        self.assertNotIn("target=foundry", out)
        self.assertIn("target=state connections=1 foreign=0\ntarget=vault connections=1 foreign=0\n", out)
        # `status` and `down` do read it, so a connection from outside the lab is still found.
        for argv in (["status"], ["down"]):
            code, out, arm = self.main(argv, arm=FakeArm(foundry=True), load_config=foundry_receipt)
            self.assertEqual(code, 0, out)
            self.assertIn(("GET", FOUNDRY), arm.calls)
            self.assertIn("target=foundry connections=0 foreign=0\n", out)


class CloudTests(unittest.TestCase):
    def test_the_session_identity_is_read_from_session_grants(self):
        self.assertEqual(Azure(receipt(), "session").client, "44444444-4444-4444-4444-444444444444")
        self.assertEqual(Azure(receipt(), "foundation_plan").client, "33333333-3333-3333-3333-333333333333")
        for change in (lambda r: r.pop("session_grants"), lambda r: r["session_grants"].pop("identity"), lambda r: r.update(session_grants="x"),
                       lambda r: r["session_grants"].update(identity=["x"]),
                       lambda r: r["session_grants"]["identity"].update(client_id=None), lambda r: r["session_grants"]["identity"].update(client_id="x")):
            config = receipt()
            change(config)
            with self.assertRaisesRegex(Rejected, "identity not configured"):
                Azure(config, "session")

    def test_the_session_token_must_be_for_the_session_environment(self):
        def token(subject):
            claims = {"iss": "https://token.actions.githubusercontent.com", "sub": subject, "aud": "api://AzureADTokenExchange"}
            return "h." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".s"
        with patch.dict("os.environ", {"GITHUB_REPOSITORY_OWNER_ID": "123", "GITHUB_REPOSITORY_ID": "456"}, clear=True):
            self.assertTrue(all(oidc_claim_checks(token("repo:idejon-lab@123/platform-configs@456:environment:foundation-session"), "session").values()))
            for subject in ("repo:idejon-lab@123/platform-configs@456:environment:foundation-plan",
                            "repo:idejon-lab@123/platform-configs@456:ref:refs/heads/main",
                            "repo:idejon-lab@123/other@789:environment:foundation-session"):
                self.assertFalse(oidc_claim_checks(token(subject), "session")["subject"])

    def test_the_session_environment_needs_no_reviewer_but_keeps_the_branch_policy(self):
        self.assertIn("foundation-session", cloud.UNREVIEWED_ENVIRONMENTS)
        self.assertNotIn("foundation-apply", cloud.UNREVIEWED_ENVIRONMENTS)
        info = {"protection_rules": [{"type": "branch_policy"}], "can_admins_bypass": False,
                "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
        main_only = {"branch_policies": [{"name": "main", "type": "branch"}]}
        seen = []
        with patch("cloud.github", side_effect=lambda path: seen.append(path) or (
                {"private": False, "default_branch": "main"} if path.endswith("/platform-configs") else main_only if path.endswith("policies") else info)):
            cloud.verify_environment("foundation-session")
        self.assertEqual(seen[1:], ["/repos/idejon-lab/platform-configs/environments/foundation-session",
                                    "/repos/idejon-lab/platform-configs/environments/foundation-session/deployment-branch-policies"])
        for change in ({"can_admins_bypass": True}, {"deployment_branch_policy": None}):
            with self.subTest(change=change), self.assertRaises(Rejected):
                validate_environment(info | change, main_only, plan_only=True)
        with self.assertRaises(Rejected):
            validate_environment(info, {"branch_policies": []}, plan_only=True)

    def test_exchange_returns_the_response_headers_and_request_only_the_body(self):
        class Response:
            headers = {"Azure-AsyncOperation": "https://management.azure.com/x"}
            def read(self):
                return b"body"
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
        class Opener:
            def open(self, *args, **kwargs):
                return Response()
        with patch("cloud.urllib.request.build_opener", return_value=Opener()):
            self.assertEqual(cloud.exchange("https://management.azure.com/x"), (b"body", Response.headers))
            self.assertEqual(cloud.request("https://management.azure.com/x"), b"body")

    def test_resource_manager_failures_keep_only_the_code_and_action_names(self):
        import urllib.error
        message = ("The client '55555555-5555-5555-5555-555555555555' with object id '55555555-5555-5555-5555-555555555555' has permission to perform "
                   "action 'Microsoft.Network/privateEndpoints/write' on scope '" + STATE_ENDPOINT + "'; however, it does not have permission to perform "
                   "action(s) 'Microsoft.Storage/storageAccounts/PrivateEndpointConnectionsApproval/action' on the linked scope(s) '" + STATE + "'.")
        def opener(body):
            failure = urllib.error.HTTPError("https://management.azure.com/x", 403, "Forbidden", {}, io.BytesIO(json.dumps(body).encode()))
            self.addCleanup(failure.close)
            class Opener:
                def open(self, *args, **kwargs):
                    raise failure
            return patch("cloud.urllib.request.build_opener", return_value=Opener())
        with opener({"error": {"code": "LinkedAuthorizationFailed", "message": message}}), self.assertRaises(RemoteHTTPFailure) as caught:
            cloud.request("https://management.azure.com/x")
        error = caught.exception
        self.assertEqual((error.status, error.safe_code, error.arm_code), (403, None, "LinkedAuthorizationFailed"))
        self.assertEqual(error.arm_actions, ("Microsoft.Network/privateEndpoints/write", "Microsoft.Storage/storageAccounts/PrivateEndpointConnectionsApproval/action"))
        self.assertEqual(str(error), "remote HTTP request rejected")
        for body in ({"error": {"code": "has spaces " + SUB, "message": 5}}, {"error": "invalid_request", "error_codes": [70021]}, ["x"]):
            with self.subTest(body=body), opener(body), self.assertRaises(RemoteHTTPFailure) as caught:
                cloud.request("https://management.azure.com/x")
            self.assertEqual((caught.exception.arm_code, caught.exception.arm_actions), (None, ()))
        self.assertEqual(caught.exception.safe_code, None)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / ".github/workflows/session.yml").read_text()
        self.live = "\n".join(line for line in self.workflow.splitlines() if not line.lstrip().startswith("#"))

    def test_runs_only_in_the_session_environment_on_main(self):
        self.assertEqual(re.findall(r"environment: (\S+)", self.live), ["foundation-session"])
        self.assertIn("github.repository == 'idejon-lab/platform-configs' && github.ref == 'refs/heads/main' && vars.PLATFORM_DEPLOYMENT_ENABLED == 'true'", self.live)
        self.assertEqual(self.live.count("id-token: write"), 1)
        self.assertNotIn("FOUNDATION_TFVARS_JSON", self.live)
        self.assertNotIn("pull_request", self.live)
        self.assertIn("persist-credentials: false", self.live)

    def test_operations_are_a_fixed_choice_passed_through_the_environment(self):
        self.assertIn("options:\n          - status\n          - up\n          - up-vault\n          - down\n", self.live)
        self.assertNotIn("type: string", self.live)
        self.assertIn("SESSION_OPERATION: ${{ github.event.inputs.operation || 'down' }}", self.live)
        self.assertIn('run: python3 scripts/session.py "$SESSION_OPERATION"', self.live)
        self.assertEqual(self.live.count("${{ github.event"), 1)
        self.assertEqual(tuple(re.findall(r"- (status|up|up-vault|down)\n", self.live)), session.COMMANDS)

    def test_one_nightly_schedule_after_the_vm_shutdown_and_it_can_only_remove(self):
        self.assertEqual(re.findall(r"^  (\w+):$", self.live.split("permissions:")[0], re.MULTILINE), ["workflow_dispatch", "schedule"])
        self.assertEqual(re.findall(r'cron: "([^"]+)"', self.live), ["20 6 * * *"])
        # A scheduled run has no inputs: the operation falls back to down and nothing else.
        self.assertIn("SESSION_OPERATION: ${{ github.event.inputs.operation || 'down' }}", self.live)
        self.assertIn('python3 scripts/session.py "$SESSION_OPERATION"', self.live)
        for command in session.COMMANDS:
            with self.subTest(command=command), patch.dict("os.environ", ENV | {"GITHUB_EVENT_NAME": "schedule"}, clear=True):
                if command == "down":
                    session.session_context(command)
                else:
                    with self.assertRaisesRegex(Rejected, "scheduled runs may only remove"):
                        session.session_context(command)

    def test_one_run_at_a_time_and_never_cancelled(self):
        self.assertIn("concurrency:\n  group: session-endpoints\n  cancel-in-progress: false", self.live)


if __name__ == "__main__":
    unittest.main()
