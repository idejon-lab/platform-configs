#!/usr/bin/env python3
# BLAST RADIUS: resource
# TICKET: idejon-lab-session-endpoints
"""Session private endpoints: status, up, up-vault, down.

The endpoints exist only while the lab is in use. This script keeps no state: every ID is
built from the bootstrap receipt, an endpoint is recognised by its `lifecycle = session`
tag, and a second run of any command changes nothing.

This repository and its logs are public. Output is fixed key=value text that names
endpoints by their public names. It never prints an ID, a response body or a token.
"""
import argparse
import functools
import json
import os
import re
import sys
import time
from protocol import REASONS, REPOSITORY, Rejected, rejection_code
from cloud import ARM_CODE, Azure, AzureTokenFailure, RemoteHTTPFailure, exchange, load_config, verify_environment

ENVIRONMENT = "foundation-session"
API = {"endpoint": "2023-11-01", "interface": "2023-11-01", "vault": "2023-07-01", "state": "2023-05-01", "foundry": "2024-10-01"}
TAG, TAG_VALUE = "lifecycle", "session"
WAIT_SECONDS, POLL_SECONDS = 300, 5
FAILED = ("Failed", "Canceled")   # provisioning states Azure does not leave by itself
OPERATION_READS = 3               # how often a failed write's operation is read before reporting it unfinished
IDENTITY = ("tag", "location", "subnet", "target")   # the differences that never depend on how far creation has got
# The first two names are the ones the foundation used. The runner job network policy and the
# acceptance checks name these addresses, so all are fixed here. `members` maps each member the
# target requires to its address; `zones` are the receipt keys of the zones that get a record.
# An `optional` endpoint is skipped, not refused, while the receipt does not carry its grants
# or its target has not been created yet.
ENDPOINTS = {
    "state": {"name": "pe-{project}-environment-state", "connection": "environment-state", "group": "blob",
              "members": {"blob": "10.64.2.5"}, "zones": ("blob_dns_zone",)},
    "vault": {"name": "pe-{project}-seed-vault", "connection": "seed-vault", "group": "vault",
              "members": {"default": "10.64.2.4"}, "zones": ("vault_dns_zone",)},
    # A Foundry resource (Microsoft.CognitiveServices account of kind AIServices) in the environment's
    # resource group. Its one private link group has three required members and three zones.
    "foundry": {"name": "pe-{project}-foundry", "connection": "foundry", "group": "account", "optional": True,
                "members": {"default": "10.64.2.6", "secondary": "10.64.2.7", "third": "10.64.2.8"},
                "zones": ("cognitive_dns_zone", "openai_dns_zone", "foundry_dns_zone")},
}
# Which endpoints each creating command wants. `down` removes every session endpoint and `status` lists them all.
SETS = {"up": ("state", "foundry"), "up-vault": ("state", "vault")}
COMMANDS = ("status", "up", "up-vault", "down")
# Why an optional endpoint was skipped: fixed words, printed as `skip=<endpoint>:<why>`.
NOT_IN_RECEIPT, GRANT_DEFERRED, TARGET_ABSENT = "not-in-receipt", "grant-deferred", "target-absent"
# Every segment starts with a letter or digit, so "." and ".." can never be one.
SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"
GROUP = r"/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[A-Za-z0-9][A-Za-z0-9._()-]*"
ARM_ID = re.compile(GROUP + r"(?:/providers/[A-Za-z]+\.[A-Za-z.]+(?:/" + SEGMENT + r")+)?\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}\Z")
WORD = re.compile(r"[A-Za-z]{1,32}\Z")
# Where Azure reports how a write ended: {s} is the receipt's subscription. The query is Azure's and is never printed.
OPERATION = (r"https://management\.azure\.com/subscriptions/{s}/providers/Microsoft\.Network/locations/[A-Za-z0-9]{{3,40}}"
             r"/operations/[0-9a-fA-F-]{{36}}\?[A-Za-z0-9._~%&=+-]{{1,4000}}\Z")
# What each receipt ID must be, exactly: key -> the path after its resource group ({s} is one name).
SHAPES = {"management": "", "vault": "/providers/Microsoft.KeyVault/vaults/{s}",
          "state": "/providers/Microsoft.Storage/storageAccounts/{s}",
          "subnet": "/providers/Microsoft.Network/virtualNetworks/{s}/subnets/{s}",
          "vault_dns_zone": "/providers/Microsoft.Network/privateDnsZones/{s}",
          "blob_dns_zone": "/providers/Microsoft.Network/privateDnsZones/{s}",
          "foundry": "/providers/Microsoft.CognitiveServices/accounts/{s}",
          "cognitive_dns_zone": "/providers/Microsoft.Network/privateDnsZones/{s}",
          "openai_dns_zone": "/providers/Microsoft.Network/privateDnsZones/{s}",
          "foundry_dns_zone": "/providers/Microsoft.Network/privateDnsZones/{s}"}
# private message -> (public code, plain reason). Anything else falls back to protocol.REASONS.
SESSION_REASONS = {
    "trusted main session workflow required": ("untrusted-run", "Only a manual or scheduled run of main with deployment enabled is accepted."),
    "scheduled runs may only remove session endpoints": ("untrusted-run", "A scheduled run may only remove session endpoints."),
    "bootstrap receipt has no session grants": ("invalid-configuration", "The bootstrap receipt does not carry the session grants. Update BOOTSTRAP_RECEIPT_JSON in the foundation-session environment."),
    "session grant was deferred": ("invalid-configuration", "The bootstrap receipt records a session grant that was not made. Re-run the bootstrap plan."),
    "session target mismatch": ("target-mismatch", "A session target in the bootstrap receipt is missing, outside the receipt's subscription or of the wrong type."),
    "unexpected resource path": ("target-mismatch", "A resource path was outside the receipt's subscription or malformed."),
    "session listing is incomplete": ("listing-incomplete", "Azure returned a partial or malformed list of endpoints. Nothing was decided from it."),
    "session target connections are unreadable": ("target-unreadable", "A target did not report its private endpoint connections in the expected form."),
    "remote request rejected": ("remote-unreachable", "A request to GitHub or Azure did not complete. A write may or may not have happened: run status, then repeat the command."),
    "redirects are forbidden": ("remote-unreachable", "A request to GitHub or Azure was redirected and was not followed."),
    "deployment wiring has not been enabled": ("untrusted-run", "PLATFORM_DEPLOYMENT_ENABLED is not true for this repository."),
    "session endpoint differs from its definition": ("endpoint-mismatch", "An endpoint with a session name exists but is not the defined one. It was left unchanged."),
    "session zone group differs from its definition": ("endpoint-mismatch", "An endpoint's DNS zone group is not the defined one. It was left unchanged."),
    "session endpoint was not approved at creation": ("not-approved", "Azure did not approve the endpoint when it was created. Run down to remove it."),
    "session endpoint failed to provision": ("provisioning-failed", "Azure reported the endpoint or its DNS zone group as failed after creating it. The next up replaces what failed; down removes the endpoint."),
    "session operation did not finish in time": ("timeout", "Azure did not finish within the wait. Run status, then repeat the command."),
    "connection from outside the lab found": ("foreign-connection", "A target has a private endpoint connection that is not one of the lab's endpoints."),
}


class SessionFailure(Rejected):
    """A rejection that carries extra public fields. Field values must be fixed vocabulary or public names."""
    def __init__(self, message, **fields):
        super().__init__(message)
        self.fields = fields


# -- the receipt -------------------------------------------------------------

def layout(config, foundry=True):
    """Every ID this script uses, read from the receipt and checked against its subscription.

    `foundry` is whether the command creates the Foundry endpoint. Only then does a wrong Foundry
    value stop the run: removing, listing and the vault session must not depend on it.
    """
    grants = config.get("session_grants")
    if not isinstance(grants, dict) or grants.get("environment") != ENVIRONMENT:
        raise Rejected("bootstrap receipt has no session grants")
    try:
        targets = grants["foundation_targets"]
        if any(targets[key].get("grant_deferred") is not False for key in ("private_endpoints_subnet", "vault_dns_zone", "blob_dns_zone")):
            raise Rejected("session grant was deferred")
        accounts = {environment["state"]["storage_account_id"] for environment in config["environments"].values()}
        ids = {"management": config["resource_groups"]["management"]["id"], "vault": config["vault"]["id"],
               "subnet": targets["private_endpoints_subnet"]["id"],
               "vault_dns_zone": targets["vault_dns_zone"]["id"], "blob_dns_zone": targets["blob_dns_zone"]["id"]}
    except (KeyError, TypeError, AttributeError):
        raise Rejected("bootstrap receipt has no session grants") from None
    if len(accounts) != 1:
        raise Rejected("session target mismatch")
    ids["state"] = accounts.pop()
    prefix = "/subscriptions/" + config["subscription_id"] + "/resourceGroups/"
    for key, value in ids.items():
        shape = GROUP + SHAPES[key].replace(".", r"\.").format(s=SEGMENT)
        if not isinstance(value, str) or not re.fullmatch(shape, value) or not value.startswith(prefix):
            raise Rejected("session target mismatch")
    # Both targets are platform-bootstrap's and live in its resource group.
    if ids["vault"].rsplit("/providers/", 1)[0] != ids["state"].rsplit("/providers/", 1)[0]:
        raise Rejected("session target mismatch")
    # The subnet and the zones are the foundation's; the endpoints go beside them.
    if any(not ids[key].startswith(ids["management"] + "/providers/Microsoft.Network/") for key in ("subnet", "vault_dns_zone", "blob_dns_zone")):
        raise Rejected("session target mismatch")
    if not isinstance(config.get("region"), str) or not re.fullmatch(r"[a-z0-9]{3,40}", config["region"]):
        raise Rejected("session target mismatch")
    try:
        optional, _ = foundry_layout(config, ids["management"])
    except Rejected:
        if foundry:
            raise
        optional = None
    ids.update(optional or {})
    return ids


def foundry_layout(config, management):
    """(the Foundry IDs, None), or (None, why the receipt cannot give them).

    A receipt saved before the Foundry bootstrap has no Foundry record, role or zone targets:
    that is `not-in-receipt`. A deferred zone grant is `grant-deferred`. A receipt that carries
    only some of them, or a value that is not what it must be, is refused, as for the other targets.
    """
    grants = config["session_grants"]
    targets, roles = grants["foundation_targets"], grants.get("role_definitions")
    zones = ENDPOINTS["foundry"]["zones"]
    try:
        records = [record for record in config["environments"].values() if "foundry" in record]
        present = [bool(records), isinstance(roles, dict) and "foundry" in roles, *(key in targets for key in zones)]
        if not any(present):
            return None, NOT_IN_RECEIPT
        if not all(present):
            raise Rejected("session target mismatch")
        if len(records) != 1:
            raise Rejected("session target mismatch")
        group = records[0]["resource_group"]["id"]
        ids = {"foundry": records[0]["foundry"]["account_id"], **{key: targets[key]["id"] for key in zones}}
        deferred = [targets[key]["grant_deferred"] for key in zones]
    except (KeyError, TypeError, AttributeError):
        raise Rejected("session target mismatch") from None
    prefix = "/subscriptions/" + config["subscription_id"] + "/resourceGroups/"
    for key, value in ids.items():
        shape = GROUP + SHAPES[key].replace(".", r"\.").format(s=SEGMENT)
        if not isinstance(value, str) or not re.fullmatch(shape, value) or not value.startswith(prefix):
            raise Rejected("session target mismatch")
    # The account is the environment's, in its own resource group; the zones are the foundation's.
    if not isinstance(group, str) or not re.fullmatch(GROUP, group) or ids["foundry"].rsplit("/providers/", 1)[0] != group:
        raise Rejected("session target mismatch")
    if any(not ids[key].startswith(management + "/providers/Microsoft.Network/") for key in zones):
        raise Rejected("session target mismatch")
    if any(value is not True and value is not False for value in deferred):
        raise Rejected("session target mismatch")
    if any(deferred):
        return None, GRANT_DEFERRED
    return ids, None


def collection(ids):
    return ids["management"] + "/providers/Microsoft.Network/privateEndpoints"


def endpoint_id(config, ids, key):
    return collection(ids) + "/" + ENDPOINTS[key]["name"].format(project=config["project"])


def definitions(config, ids, keys):
    """The named endpoints as request bodies, in the order given."""
    wanted = []
    for key in keys:
        spec = ENDPOINTS[key]
        endpoint, zones = endpoint_id(config, ids, key), [ids[zone] for zone in spec["zones"]]
        # One configuration per required member. A lone one keeps the name the first two endpoints always had.
        names = {member: spec["group"] if len(spec["members"]) == 1 else spec["group"] + "-" + member for member in spec["members"]}
        wanted.append({
            "key": key, "name": endpoint.rsplit("/", 1)[1], "id": endpoint, "addresses": sorted(spec["members"].values()), "zones": zones,
            "body": {"location": config["region"],
                     "tags": {"project": config["project"], "managed_by": "session.py", TAG: TAG_VALUE},
                     "properties": {
                         "subnet": {"id": ids["subnet"]},
                         # Listed here, not under manualPrivateLinkServiceConnections: Azure approves at creation or refuses.
                         "privateLinkServiceConnections": [{"name": spec["connection"], "properties": {
                             "privateLinkServiceId": ids[key], "groupIds": [spec["group"]]}}],
                         "ipConfigurations": [{"name": names[member], "properties": {
                             "groupId": spec["group"], "memberName": member, "privateIPAddress": address}}
                             for member, address in spec["members"].items()]}},
            "zone_group": {"id": endpoint + "/privateDnsZoneGroups/" + spec["group"],
                           "body": {"properties": {"privateDnsZoneConfigs": [
                               {"name": zone.rsplit("/", 1)[1], "properties": {"privateDnsZoneId": zone}} for zone in zones]}}}})
    return wanted


# -- Azure Resource Manager ---------------------------------------------------

class Arm:
    """Calls as the session identity. Takes resource IDs inside the receipt's subscription, never a URL.

    Reads may name any resource in the subscription. Writes only go below `writable`, the
    private endpoint collection of the management resource group.
    """
    def __init__(self, azure, subscription_id, writable):
        self.azure = azure
        self.prefix = "/subscriptions/" + subscription_id + "/resourceGroups/"
        self.writable = writable + "/"
        self.operation = re.compile(OPERATION.format(s=re.escape(subscription_id)), re.IGNORECASE | re.ASCII)
        self.operations = {}   # resource ID -> where Azure reports the outcome of the last write to it

    def authorization(self):
        return {"Authorization": "Bearer " + self.azure.token("https://management.azure.com/.default")}

    def send(self, method, resource, version, body=None):
        """(parsed body, response headers) of one call."""
        if not isinstance(resource, str) or not ARM_ID.fullmatch(resource) or not resource.lower().startswith(self.prefix.lower()):
            raise Rejected("unexpected resource path")
        if method != "GET" and not resource.startswith(self.writable):
            raise Rejected("unexpected resource path")
        headers, data = self.authorization(), None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        raw, answered = exchange("https://management.azure.com" + resource + "?api-version=" + version, headers=headers, data=data, method=method)
        return (json.loads(raw) if raw else {}), answered

    def call(self, method, resource, version, body=None):
        return self.send(method, resource, version, body)[0]

    def get(self, resource, version):
        try:
            return self.call("GET", resource, version)
        except RemoteHTTPFailure as error:
            if error.status == 404:
                return None
            raise

    def list(self, resource, version):
        page = self.call("GET", resource, version)
        if not isinstance(page, dict) or page.get("nextLink") or not isinstance(page.get("value"), list) \
                or any(not isinstance(item, dict) for item in page["value"]):
            raise Rejected("session listing is incomplete")
        return page["value"]

    def put(self, resource, version, body):
        """Create or replace: the caller reads first and only writes what is absent.

        Sent without a precondition. `If-None-Match: *` was sent on the first real create, which
        Azure accepted and then failed without an error; it is not known to be the cause.
        """
        _, answered = self.send("PUT", resource, version, body)
        self.operations[resource] = answered.get("Azure-AsyncOperation") if answered is not None else None

    def failure(self, resource, sleep=time.sleep):
        """Public facts about how the last write to `resource` ended: Azure's error codes, never its message.

        `azure_operation` is Azure's status word, or one of: `noheader` (Azure named no operation),
        `unrecognised` (it named one this script will not call), `unreadable` (the read failed).
        """
        url = self.operations.get(resource)
        if url is None:
            return {"azure_operation": "noheader"}
        if not isinstance(url, str) or not self.operation.fullmatch(url):
            return {"azure_operation": "unrecognised"}
        outcome = {}
        for attempt in range(OPERATION_READS):
            # The resource can read Failed a moment before its operation does.
            if attempt:
                sleep(POLL_SECONDS)
            try:
                outcome = json.loads(exchange(url, headers=self.authorization())[0])
                error = outcome.get("error")
            except RemoteHTTPFailure as refused:
                return {"azure_operation": "unreadable", "azure_operation_http_status": refused.status}
            except (ValueError, AttributeError):   # Rejected, and so every other request failure, is a ValueError
                return {"azure_operation": "unreadable"}
            if outcome.get("status") in FAILED + ("Succeeded",):
                break
        fields = {"azure_operation": word(outcome.get("status"))}
        if isinstance(error, dict):
            if isinstance(error.get("code"), str) and ARM_CODE.fullmatch(error["code"]):
                fields["azure_error_code"] = error["code"]
            details = error.get("details") if isinstance(error.get("details"), list) else []
            codes = [item["code"] for item in details if isinstance(item, dict) and isinstance(item.get("code"), str) and ARM_CODE.fullmatch(item["code"])]
            if codes:
                fields["azure_detail_codes"] = ",".join(sorted(set(codes))[:5])
        return fields

    def delete(self, resource, version):
        try:
            self.call("DELETE", resource, version)
        except RemoteHTTPFailure as error:
            if error.status != 404:
                raise


def settle(arm, resource, version, *, gone=False, sleep=time.sleep, clock=time.monotonic):
    """Wait for a write to finish: the resource reads Succeeded, or with gone=True no longer exists."""
    deadline = clock() + WAIT_SECONDS
    while True:
        current = arm.get(resource, version)
        if current is None:
            if gone:
                return None
        elif not gone:
            state = properties(current).get("provisioningState")
            if state == "Succeeded":
                return current
            if state in FAILED:
                raise SessionFailure("session endpoint failed to provision", **arm.failure(resource, sleep))
        if clock() >= deadline:
            raise SessionFailure("session operation did not finish in time")
        sleep(POLL_SECONDS)


# -- reading ------------------------------------------------------------------

def properties(resource):
    value = resource.get("properties") if isinstance(resource, dict) else None
    return value if isinstance(value, dict) else {}


def same(left, right):
    return isinstance(left, str) and isinstance(right, str) and left.lower() == right.lower()


def tagged(endpoint):
    tags = endpoint.get("tags")
    return isinstance(tags, dict) and tags.get(TAG) == TAG_VALUE


def links(endpoint):
    """(automatic, manual) connection lists of an endpoint."""
    found = properties(endpoint)
    return found.get("privateLinkServiceConnections") or [], found.get("manualPrivateLinkServiceConnections") or []


def connection_status(endpoint):
    automatic, manual = links(endpoint)
    both = automatic + manual
    return (properties(both[0]).get("privateLinkServiceConnectionState") or {}).get("status") if len(both) == 1 else None


def interface_addresses(arm, ids, endpoint):
    """The addresses Azure actually gave the endpoint, sorted, read from its network interface in the management group."""
    interfaces = properties(endpoint).get("networkInterfaces") or []
    if len(interfaces) != 1 or not isinstance(interfaces[0], dict) or not isinstance(interfaces[0].get("id"), str):
        return None
    if not re.fullmatch(re.escape(ids["management"] + "/providers/Microsoft.Network/networkInterfaces/") + SEGMENT, interfaces[0]["id"], re.IGNORECASE):
        return None
    interface = arm.get(interfaces[0]["id"], API["interface"])
    addresses = [properties(item).get("privateIPAddress") for item in properties(interface).get("ipConfigurations") or []]
    return sorted(addresses) if addresses and all(isinstance(address, str) for address in addresses) else None


def differences(endpoint, want):
    """Which parts of an existing endpoint are not the defined ones. Empty means it is the defined endpoint."""
    found, body = properties(endpoint), want["body"]["properties"]
    automatic, manual = links(endpoint)
    link = properties(automatic[0]) if len(automatic) == 1 else {}
    want_link = body["privateLinkServiceConnections"][0]["properties"]
    # Every required member at its own address, and nothing else.
    triple = lambda item: tuple(properties(item).get(key) for key in ("groupId", "memberName", "privateIPAddress"))
    addresses = [triple(item) for item in found.get("ipConfigurations") or []]
    want_addresses = [triple(item) for item in body["ipConfigurations"]]
    checks = {
        "tag": tagged(endpoint),
        "location": same(str(endpoint.get("location", "")).replace(" ", ""), want["body"]["location"]),
        "subnet": same((found.get("subnet") or {}).get("id"), body["subnet"]["id"]),
        "approval": len(automatic) == 1 and not manual,
        "target": same(link.get("privateLinkServiceId"), want_link["privateLinkServiceId"]) and link.get("groupIds") == want_link["groupIds"],
        "address": len(addresses) == len(want_addresses) and all(item in addresses for item in want_addresses),
    }
    return sorted(name for name, matches in checks.items() if not matches)


def connections(arm, ids, keys=()):
    """Private endpoint connections on each target: target -> [(endpoint ID, status)].

    An optional target is left out while the receipt does not carry it or it does not exist yet,
    and when a creating command (`keys`) does not create its endpoint, so that a vault session
    never depends on reading the Foundry account.
    """
    found = {}
    for key, spec in ENDPOINTS.items():
        if key not in ids or (spec.get("optional") and keys and key not in keys):
            continue
        target = arm.get(ids[key], API[key])
        if target is None:
            if spec.get("optional"):
                continue
            raise Rejected("session target mismatch")
        listed = properties(target).get("privateEndpointConnections")
        # A storage account reports the list, empty or not, and so did the one Foundry account read so far
        # (another account, with no endpoint). A vault with no connection may leave it out, so only there
        # does a missing list mean none.
        if listed is None and key == "vault":
            listed = []
        if not isinstance(listed, list) or any(not isinstance(item, dict) for item in listed):
            raise Rejected("session target connections are unreadable")
        found[key] = [((properties(item).get("privateEndpoint") or {}).get("id"),
                       (properties(item).get("privateLinkServiceConnectionState") or {}).get("status"))
                      for item in listed]
    return found


def foreign(config, ids, found):
    """Per target, how many connections come from anything but that target's own lab endpoint."""
    return {key: sum(1 for source, _ in items if not same(source, endpoint_id(config, ids, key))) for key, items in found.items()}


def refuse_foreign(config, ids, found):
    counts = foreign(config, ids, found)
    if any(counts.values()):
        raise SessionFailure("connection from outside the lab found", **{"foreign_" + key: count for key, count in counts.items()})


# -- commands -----------------------------------------------------------------

def wrote(written, name, part):
    # Printed as it happens, so a run that fails later still shows what it created.
    written.append(f"{name}:{part}")
    print(f"wrote={name}:{part}")


def failed(resource):
    return resource is not None and properties(resource).get("provisioningState") in FAILED


def ensure(arm, ids, want, wait, written):
    """Create the endpoint and its zone group when absent; refuse one that differs.

    Azure does not repair what it left failed. A failed session endpoint, or a failed zone
    group of the defined endpoint, is deleted and created again: once each per run, so if the
    new one fails too the run stops and reports why.
    """
    current = arm.get(want["id"], API["endpoint"])
    if failed(current) and tagged(current):   # `down` would delete this one too
        arm.delete(want["id"], API["endpoint"])
        wrote(written, want["name"], "failed-endpoint-delete")
        wait(want["id"], API["endpoint"], gone=True)
        current = None
    if current is None:
        arm.put(want["id"], API["endpoint"], want["body"])
        wrote(written, want["name"], "endpoint")
    # An endpoint that is someone else's is refused before any wait, whatever state it is in.
    differs = differences(current, want) if current is not None else []
    if not any(name in IDENTITY for name in differs):
        current = wait(want["id"], API["endpoint"])
        differs = differences(current, want)
    if differs:
        raise SessionFailure("session endpoint differs from its definition", endpoint=want["name"], differs=",".join(differs))
    status = connection_status(current)
    if status != "Approved":
        raise SessionFailure("session endpoint was not approved at creation", endpoint=want["name"], connection=word(status))
    group = arm.get(want["zone_group"]["id"], API["endpoint"])
    if failed(group):
        arm.delete(want["zone_group"]["id"], API["endpoint"])
        wrote(written, want["name"], "failed-zone-group-delete")
        wait(want["zone_group"]["id"], API["endpoint"], gone=True)
        group = None
    if group is None:
        arm.put(want["zone_group"]["id"], API["endpoint"], want["zone_group"]["body"])
        wrote(written, want["name"], "zone-group")
    group = wait(want["zone_group"]["id"], API["endpoint"])   # an existing group must read Succeeded too
    zones = [properties(zone).get("privateDnsZoneId") for zone in properties(group).get("privateDnsZoneConfigs") or []]
    if len(zones) != len(want["zones"]) or any(not isinstance(zone, str) for zone in zones) \
            or sorted(zone.lower() for zone in zones) != sorted(zone.lower() for zone in want["zones"]):
        raise SessionFailure("session zone group differs from its definition", endpoint=want["name"])
    if interface_addresses(arm, ids, current) != want["addresses"]:
        raise SessionFailure("session endpoint differs from its definition", endpoint=want["name"], differs="interface-address")


def skipped(config, ids, keys, found):
    """{endpoint key: why} for the wanted optional endpoints that cannot be made yet."""
    reasons = {}
    for key in keys:
        if not ENDPOINTS[key].get("optional"):
            continue
        if key not in ids:
            reasons[key] = foundry_layout(config, ids["management"])[1]
        elif key not in found:
            reasons[key] = TARGET_ABSENT
    return reasons


def up(arm, config, ids, keys, wait):
    """Create the wanted endpoints. Nothing is written while a foreign connection exists.

    Returns (what was written, what was skipped). A skip is printed before anything is written.
    """
    found = connections(arm, ids, keys)
    refuse_foreign(config, ids, found)
    reasons = skipped(config, ids, keys, found)
    skips = [f"{key}:{reason}" for key, reason in reasons.items()]
    for skip in skips:
        print("skip=" + skip)
    written = []
    for want in definitions(config, ids, [key for key in keys if key not in reasons]):
        ensure(arm, ids, want, wait, written)
    return written, skips


def down(arm, config, ids, wait):
    """Delete every endpoint in the management group that carries the session tag, and only those.

    One failed delete does not stop the others. Returns (public labels removed, failures).
    """
    names = [endpoint.get("name") for endpoint in arm.list(collection(ids), API["endpoint"]) if tagged(endpoint)]
    if any(not isinstance(name, str) or not NAME.fullmatch(name) for name in names):
        raise Rejected("unexpected resource path")
    started, removed, failures = [], [], []
    for name in sorted(names):
        try:
            arm.delete(collection(ids) + "/" + name, API["endpoint"])
            started.append(name)
        except Rejected as error:
            failures.append(error)
    for name in started:
        try:
            wait(collection(ids) + "/" + name, API["endpoint"], gone=True)
            removed.append(label(config, name))
            print("deleted=" + removed[-1])
        except Rejected as error:
            failures.append(error)
    return removed, failures


def word(value):
    return value if isinstance(value, str) and WORD.fullmatch(value) else "unknown"


def label(config, name):
    """An endpoint's public name: its own if it is one of the lab's, otherwise just `other`."""
    return name if name in [spec["name"].format(project=config["project"]) for spec in ENDPOINTS.values()] else "other"


def survey(arm, config, ids, keys=()):
    """Public facts about every endpoint in the management group and the connections on each target."""
    endpoints = []
    # Addresses are printed only when they are exactly one endpoint's defined set, which is already public.
    known = [sorted(spec["members"].values()) for spec in ENDPOINTS.values()]
    for endpoint in arm.list(collection(ids), API["endpoint"]):
        automatic, manual = links(endpoint)
        addresses = interface_addresses(arm, ids, endpoint)
        endpoints.append({
            "endpoint": label(config, endpoint.get("name")),
            "session": tagged(endpoint),
            "provisioning": word(properties(endpoint).get("provisioningState")),
            "approval": "automatic" if automatic and not manual else "manual",
            "connection": word(connection_status(endpoint)),
            "address": ",".join(addresses) if addresses in known else "unknown" if addresses is None else "other"})
    found = connections(arm, ids, keys)
    counts = foreign(config, ids, found)
    targets = [{"target": key, "connections": len(found[key]), "foreign": counts[key]} for key in sorted(found)]
    return sorted(endpoints, key=lambda item: item["endpoint"]), targets


def run(command, keys, arm, config, ids, wait):
    """One command, then the survey. A foreign connection fails every command, after `down` has removed what it can."""
    fields, failure = {}, None
    try:
        if command == "up":
            written, skips = up(arm, config, ids, keys, wait)
            fields["written"] = ",".join(written) or "nothing"
            if any(ENDPOINTS[key].get("optional") for key in keys):
                fields["skipped"] = ",".join(skips) or "nothing"
        elif command == "down":
            removed, failures = down(arm, config, ids, wait)
            fields["removed"] = ",".join(removed) or "nothing"
            failure = failures[0] if failures else None
    except Rejected as caught:
        failure = caught
    # After a failed command too, so the log shows what exists now.
    try:
        endpoints, targets = survey(arm, config, ids, keys)
        report(endpoints, targets)
    except Rejected:
        if failure is None:
            raise
    if failure is not None:
        raise failure
    if any(target["foreign"] for target in targets):
        raise SessionFailure("connection from outside the lab found", **{"foreign_" + target["target"]: target["foreign"] for target in targets})
    fields["endpoints"] = len(endpoints)
    fields["session_endpoints"] = sum(1 for endpoint in endpoints if endpoint["session"])
    return fields


# -- public output ------------------------------------------------------------

def show(value):
    return str(value).lower() if isinstance(value, bool) else str(value)


def report(endpoints, targets):
    for row in endpoints + targets:
        print(" ".join(f"{key}={show(value)}" for key, value in row.items()))
    lines = ["## Session endpoints", ""]
    if endpoints:
        lines += ["| Endpoint | Session | Provisioning | Approval | Connection | Address |", "|---|---|---|---|---|---|"]
        lines += ["| " + " | ".join(show(row[key]) for key in ("endpoint", "session", "provisioning", "approval", "connection", "address")) + " |"
                  for row in endpoints]
    else:
        lines += ["No private endpoints in the management resource group."]
    lines += ["", "| Target | Connections | Not from a lab endpoint |", "|---|---|---|"]
    lines += [f"| {row['target']} | {row['connections']} | {row['foreign']} |" for row in targets]
    summarize(*lines)


def summarize(*lines):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as summary:
            summary.write("\n".join(lines) + "\n")


def output(status, fields):
    print("status=" + status)
    for key, value in sorted(fields.items()):
        print(f"{key}={show(value)}")


def rejection(stage, error):
    """(public code, reason, public fields) for a failure. Private messages never leave this function."""
    fields = {"stage": stage}
    if isinstance(error, AzureTokenFailure):
        code = rejection_code(Rejected(str(error)))
        reason = REASONS[code][0]
        if error.status is not None:
            fields["http_status"] = error.status
        if re.fullmatch(r"AADSTS\d+", error.safe_code or ""):
            fields["remote_error_code"] = error.safe_code
        if error.claims is not None:
            fields.update({"claim_" + key: bool(value) for key, value in error.claims.items()})
    elif isinstance(error, RemoteHTTPFailure):
        code, reason = "remote-failure", REASONS["remote-failure"][0]
        fields["http_status"] = error.status
        if error.arm_code:
            fields["azure_error_code"] = error.arm_code
        if error.arm_actions:
            fields["azure_actions"] = ",".join(error.arm_actions)
    elif isinstance(error, Rejected) and str(error) in SESSION_REASONS:
        code, reason = SESSION_REASONS[str(error)]
        fields.update(getattr(error, "fields", {}))
    else:
        code = rejection_code(error)
        reason = REASONS[code][0]
    return code, reason, fields


def session_context(command):
    event = os.environ.get("GITHUB_EVENT_NAME")
    if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY or os.environ.get("GITHUB_REF") != "refs/heads/main" or event not in ("workflow_dispatch", "schedule"):
        raise Rejected("trusted main session workflow required")
    # Nothing here is a saved plan, so a re-run is allowed: it reads Azure again and converges.
    if event == "schedule" and command != "down":
        raise Rejected("scheduled runs may only remove session endpoints")
    if os.environ.get("PLATFORM_DEPLOYMENT_ENABLED") != "true":
        raise Rejected("deployment wiring has not been enabled")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Session private endpoints.")
    parser.add_argument("command", choices=COMMANDS)
    parser.add_argument("--vault", action="store_true", help="with up: the same as up-vault")
    args = parser.parse_args(argv)
    if args.vault and args.command != "up":
        parser.error("--vault applies to up only")
    # Both creating commands run `up` with their own set of endpoints.
    chosen = "up-vault" if args.vault else args.command
    command, keys = ("up", SETS[chosen]) if chosen in SETS else (chosen, ())
    stage, error, fields = "workflow-context", None, {}
    try:
        session_context(command)
        stage = "environment-policy"
        verify_environment(ENVIRONMENT)
        stage = "configuration"
        config = load_config()
        ids = layout(config, foundry="foundry" in keys)
        arm = Arm(Azure(config, "session"), config["subscription_id"], collection(ids))
        stage = command
        fields = run(command, keys, arm, config, ids, functools.partial(settle, arm))
    except Exception as caught:
        error = caught
    if error is None:
        output("session-" + command + "-ok", fields)
        return 0
    code, reason, fields = rejection(stage, error)
    summarize("## Rejected", "", f"`{code}` at stage `{stage}`: {reason}")
    output("rejected", {"code": code} | fields)
    return 1


if __name__ == "__main__":
    sys.exit(main())
