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
PRIVATE = re.compile(r"/subscriptions/|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-|fixtureenvstate|kv-fixture|rg-fixture|[{}]")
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


class FakeArm:
    """Azure as the script sees it: endpoints, their interfaces and zone groups, and the two targets."""
    def __init__(self):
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

    @property
    def writes(self):
        return [(method, resource) for method, resource in self.calls if method != "GET"]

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
        if resource in self.resources:   # If-None-Match: * on something that exists
            return False
        stored = copy.deepcopy(body)
        stored["name"] = resource.rsplit("/", 1)[1]
        stored.setdefault("properties", {})["provisioningState"] = "Succeeded"
        if "/privateDnsZoneGroups/" not in resource:
            self.attach(resource, stored)
        self.resources[resource] = stored
        return True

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
        self.resources[interface] = {"properties": {"ipConfigurations": [{"properties": {"privateIPAddress": self.given_address or (wanted[0] if wanted else "10.64.2.4")}}]}}
        found["networkInterfaces"] = [{"id": interface}]

    def delete(self, resource, version):
        self.calls.append(("DELETE", resource))
        if resource in self.refuse_delete:
            raise RemoteHTTPFailure(409, None, "AnotherOperationInProgress")
        for key in [key for key in self.resources if key == resource or key.startswith(resource + "/")]:
            del self.resources[key]
        self.resources.pop(resource.replace("/privateEndpoints/", "/networkInterfaces/") + "-nic", None)
        for target in (VAULT, STATE):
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
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fields = session.run(command, vault, self.arm, self.config, self.ids, no_wait(self.arm))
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
        wanted = session.definitions(self.config, self.ids, vault=False)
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
        wanted = session.definitions(self.config, self.ids, vault=True)
        self.assertEqual([want["key"] for want in wanted], ["state", "vault"])
        vault = wanted[1]
        self.assertEqual(vault["id"], VAULT_ENDPOINT)
        self.assertEqual(vault["body"]["properties"]["privateLinkServiceConnections"], [{"name": "seed-vault", "properties": {"privateLinkServiceId": VAULT, "groupIds": ["vault"]}}])
        self.assertEqual(vault["body"]["properties"]["ipConfigurations"], [{"name": "vault", "properties": {"groupId": "vault", "memberName": "default", "privateIPAddress": "10.64.2.4"}}])
        self.assertEqual(vault["zone_group"]["body"]["properties"]["privateDnsZoneConfigs"][0]["properties"]["privateDnsZoneId"], ZONES + "privatelink.vaultcore.azure.net")

    def test_no_definition_ever_asks_for_manual_approval(self):
        for want in session.definitions(self.config, self.ids, vault=True):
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

    def test_an_endpoint_that_appears_between_the_read_and_the_write_is_compared_not_claimed(self):
        real_get = self.arm.get
        def get(resource, version):
            found = real_get(resource, version)
            if resource == STATE_ENDPOINT and found is None:   # Terraform creates it just after this read
                self.arm.terraform_endpoint(STATE_ENDPOINT, STATE, "blob", "10.64.2.5")
            return found
        self.arm.get = get
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(session.SessionFailure) as failure:
            session.run("up", False, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(failure.exception.fields["differs"], "approval,tag,target")
        self.assertNotIn("wrote=", out.getvalue())
        self.assertEqual(self.arm.resources[STATE_ENDPOINT]["tags"], {"managed_by": "terraform"})

    def test_a_failed_up_still_shows_what_it_wrote_and_what_exists(self):
        self.arm.approval = "Pending"
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(session.SessionFailure):
            session.run("up", True, self.arm, self.config, self.ids, no_wait(self.arm))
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
            session.run("down", False, self.arm, self.config, self.ids, no_wait(self.arm))
        self.assertEqual(failure.exception.arm_code, "AnotherOperationInProgress")
        self.assertEqual(sorted(self.arm.writes), [("DELETE", STATE_ENDPOINT), ("DELETE", VAULT_ENDPOINT)])
        self.assertNotIn(VAULT_ENDPOINT, self.arm.resources)
        self.assertIn(STATE_ENDPOINT, self.arm.resources)
        self.assertIn("deleted=pe-idejon-lab-seed-vault\n", out.getvalue())
        self.assertIn("endpoint=pe-idejon-lab-environment-state session=true", out.getvalue())

    def test_a_tagged_endpoint_with_another_name_is_removed_but_not_named(self):
        self.arm.put(ENDPOINTS + "/kv-fixture", "v", session.definitions(self.config, self.ids, False)[0]["body"])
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


class SettleTests(unittest.TestCase):
    class Scripted:
        def __init__(self, answers):
            self.answers, self.reads = list(answers), 0
        def get(self, resource, version):
            self.reads += 1
            return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]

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
            with self.subTest(value=value), self.assertRaisesRegex(session.SessionFailure, "failed to provision"):
                self.settle([self.state("Updating"), self.state(value)])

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
            with self.subTest(resource=resource), patch("session.request") as request, self.assertRaisesRegex(Rejected, "unexpected resource path"):
                self.arm().get(resource, "2023-11-01")
            request.assert_not_called()

    def test_put_is_create_only_json_to_resource_manager(self):
        with patch("session.request", return_value=b'{"name":"x"}') as request:
            self.assertIs(self.arm().put(STATE_ENDPOINT, "2023-11-01", {"location": "x"}), True)
        args, kw = request.call_args
        self.assertEqual(args[0], "https://management.azure.com" + STATE_ENDPOINT + "?api-version=2023-11-01")
        self.assertEqual((kw["method"], json.loads(kw["data"]), kw["headers"]["Content-Type"]), ("PUT", {"location": "x"}, "application/json"))
        self.assertEqual(kw["headers"]["If-None-Match"], "*")
        with patch("session.request", side_effect=RemoteHTTPFailure(412)):
            self.assertIs(self.arm().put(STATE_ENDPOINT, "v", {}), False)
        with patch("session.request", side_effect=RemoteHTTPFailure(409)), self.assertRaises(RemoteHTTPFailure):
            self.arm().put(STATE_ENDPOINT, "v", {})

    def test_writes_only_go_below_the_endpoint_collection(self):
        interface = STATE_ENDPOINT.replace("/privateEndpoints/", "/networkInterfaces/")
        for resource in (VAULT, STATE, SUBNET, MGMT, ENDPOINTS, interface, ENDPOINTS + "-other/x", ENDPOINTS.replace("rg-fixture-management", "rg-other") + "/x"):
            for write in (lambda arm: arm.put(resource, "v", {}), lambda arm: arm.delete(resource, "v")):
                with self.subTest(resource=resource), patch("session.request") as request, self.assertRaisesRegex(Rejected, "unexpected resource path"):
                    write(self.arm())
                request.assert_not_called()
        with patch("session.request", return_value=b"") as request:
            self.arm().delete(STATE_ENDPOINT, "v")
            self.arm().put(STATE_ENDPOINT + "/privateDnsZoneGroups/blob", "v", {})
        self.assertEqual([call.kwargs["method"] for call in request.call_args_list], ["DELETE", "PUT"])
        with patch("session.request", return_value=b"{}"):
            self.assertEqual(self.arm().get(VAULT, "v"), {})

    def test_absent_is_none_and_other_failures_are_not(self):
        with patch("session.request", side_effect=RemoteHTTPFailure(404)):
            self.assertIsNone(self.arm().get(STATE_ENDPOINT, "v"))
            self.arm().delete(STATE_ENDPOINT, "v")
        with patch("session.request", side_effect=RemoteHTTPFailure(403)):
            for call in (lambda: self.arm().get(STATE_ENDPOINT, "v"), lambda: self.arm().delete(STATE_ENDPOINT, "v")):
                with self.assertRaises(RemoteHTTPFailure):
                    call()

    def test_a_paged_or_malformed_list_is_refused(self):
        for body in (b'{"value":[],"nextLink":"https://management.azure.com/next"}', b'{}', b'{"value":{}}', b'[]', b'{"value":["x"]}', b'{"value":[null]}'):
            with self.subTest(body=body), patch("session.request", return_value=body), self.assertRaisesRegex(Rejected, "listing is incomplete"):
                self.arm().list(ENDPOINTS, "v")
        with patch("session.request", return_value=b'{"value":[{"name":"a"}]}'):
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
        self.assertEqual(out, "target=state connections=0 foreign=0\ntarget=vault connections=0 foreign=0\n"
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

    def test_the_schedule_is_not_enabled_yet(self):
        self.assertNotIn("schedule:", self.live)
        self.assertNotIn("cron:", self.live)
        self.assertIn('#   - cron: "20 6 * * *"', self.workflow)

    def test_one_run_at_a_time_and_never_cancelled(self):
        self.assertIn("concurrency:\n  group: session-endpoints\n  cancel-in-progress: false", self.live)


if __name__ == "__main__":
    unittest.main()
