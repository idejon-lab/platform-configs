"""Small fail-closed REST adapters. Never print HTTP responses or access tokens."""
import base64
import json
from email.utils import formatdate
import os
import re
import urllib.error
import ipaddress
import urllib.parse
import urllib.request
from protocol import Rejected

UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
ACCOUNT = re.compile(r"[a-z0-9]{3,24}\Z")
CONTAINER = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\Z")
OIDC_SUBJECTS = {
    "private_executor": "repo:idejon-lab/platform-execution:ref:refs/heads/main",
}
FOUNDATION_ENVIRONMENTS = {
    "foundation_plan": "foundation-plan",
    "approval_writer": "foundation-apply",
    "foundation_apply": "foundation-apply",
    "session": "foundation-session",
}
# Environments that run with no reviewer. Both still require the main-only branch policy.
UNREVIEWED_ENVIRONMENTS = ("foundation-plan", "foundation-session")
# Azure Resource Manager error codes and action names are fixed public vocabulary; messages are not.
ARM_CODE = re.compile(r"[A-Za-z]{3,64}\Z")
ARM_ACTION = re.compile(r"'(Microsoft\.[A-Za-z.]+(?:/[A-Za-z]+)*/(?:read|write|delete|action))'")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Rejected("redirects are forbidden")

class RemoteHTTPFailure(Rejected):
    def __init__(self, status, safe_code=None, arm_code=None, arm_actions=()):
        self.status = status
        self.safe_code = safe_code
        self.arm_code = arm_code
        self.arm_actions = arm_actions
        super().__init__("remote HTTP request rejected")

_STAGE_MESSAGES = {
    "github-oidc-token":    "github-oidc-token",
    "oidc-claims":          "oidc-claims",
    "entra-token-exchange": "entra-token-exchange",
}

class AzureTokenFailure(Rejected):
    KNOWN_CODES = {"github-oidc-token", "oidc-claims", "entra-token-exchange"}
    def __init__(self, stage, status=None, safe_code=None, claims=None):
        self.stage = stage
        self.status = status
        self.safe_code = safe_code
        self.claims = claims
        super().__init__("Azure OIDC token request rejected")
    def __str__(self):
        if self.stage in self.KNOWN_CODES:
            return self.stage
        return "azure-token-failure"

def request(url, *, headers=None, data=None, method=None):
    return exchange(url, headers=headers, data=data, method=method)[0]

def exchange(url, *, headers=None, data=None, method=None):
    """One request. Returns (body, response headers); the headers are for the caller, never for output."""
    try:
        with urllib.request.build_opener(NoRedirect()).open(urllib.request.Request(url, headers=headers or {}, data=data, method=method), timeout=60) as response:
            return response.read(), response.headers
    except urllib.error.HTTPError as error:
        safe_code, arm_code, arm_actions = None, None, ()
        try:
            response = json.loads(error.read())
            codes = response.get("error_codes", [])
            if isinstance(codes, list) and codes and str(codes[0]).isdigit():
                safe_code = "AADSTS" + str(codes[0])
            detail = response.get("error")
            if isinstance(detail, dict):
                if isinstance(detail.get("code"), str) and ARM_CODE.fullmatch(detail["code"]):
                    arm_code = detail["code"]
                # Only quoted action names: the scopes and principals in the same message stay private.
                arm_actions = tuple(sorted(set(ARM_ACTION.findall(str(detail.get("message", ""))))))[:8]
        except Exception:
            pass
        raise RemoteHTTPFailure(error.code, safe_code, arm_code, arm_actions) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise Rejected("remote request rejected") from None

def github(path):
    if not path.startswith("/repos/idejon-lab/"):
        raise Rejected("unexpected GitHub API scope")
    return json.loads(request("https://api.github.com" + path, headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"], "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}))

def validate_environment(info, policies, plan_only=False):
    if not plan_only:
        reviewer_rules = [r for r in info.get("protection_rules", []) if r.get("type") == "required_reviewers"]
        if len(reviewer_rules) != 1:
            raise Rejected("required environment reviewer not configured")
        rule = reviewer_rules[0]
        reviewers = rule.get("reviewers", [])
        if len(reviewers) != 1 or reviewers[0].get("type") != "User" or reviewers[0].get("reviewer", {}).get("login") != "idejon" or rule.get("prevent_self_review") is not False:
            raise Rejected("unexpected environment reviewer policy")
    if info.get("can_admins_bypass") is not False:
        raise Rejected("administrator environment bypass must be disabled")
    if info.get("deployment_branch_policy") != {"protected_branches": False, "custom_branch_policies": True}:
        raise Rejected("environment must use explicit main branch policy")
    rules = policies.get("branch_policies", [])
    if len(rules) != 1 or rules[0].get("name") != "main" or rules[0].get("type") != "branch":
        raise Rejected("environment branch policy must be main only")

def verify_environment(name):
    repo = github("/repos/idejon-lab/platform-configs")
    if repo.get("private") is not False or repo.get("default_branch") != "main":
        raise Rejected("public approval repository policy mismatch")
    prefix = "/repos/idejon-lab/platform-configs/environments/" + name
    validate_environment(github(prefix), github(prefix + "/deployment-branch-policies"), plan_only=name in UNREVIEWED_ENVIRONMENTS)

def trusted_context(repository):
    if os.environ.get("GITHUB_REPOSITORY") != repository or os.environ.get("GITHUB_REF") != "refs/heads/main" or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
        raise Rejected("trusted manual main workflow required")
    if os.environ.get("GITHUB_RUN_ATTEMPT") != "1":
        raise Rejected("reruns require a new plan and approval")
    if os.environ.get("PLATFORM_DEPLOYMENT_ENABLED") != "true":
        raise Rejected("deployment wiring has not been enabled")

def oidc_claim_checks(token, identity):
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except Exception:
        return {"token_format": False, "issuer": False, "subject": False, "audience": False}
    audience = claims.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    expected_subject = OIDC_SUBJECTS.get(identity)
    if identity in FOUNDATION_ENVIRONMENTS:
        owner = os.environ.get("GITHUB_REPOSITORY_OWNER_ID", "")
        repo = os.environ.get("GITHUB_REPOSITORY_ID", "")
        if re.fullmatch(r"[1-9][0-9]*", owner) and re.fullmatch(r"[1-9][0-9]*", repo):
            expected_subject = f"repo:idejon-lab@{owner}/platform-configs@{repo}:environment:{FOUNDATION_ENVIRONMENTS[identity]}"
    return {
        "token_format": True,
        "issuer": claims.get("iss") == "https://token.actions.githubusercontent.com",
        "subject": expected_subject is not None and claims.get("sub") == expected_subject,
        "audience": "api://AzureADTokenExchange" in audiences,
    }

def load_config():
    value = json.loads(os.environ["BOOTSTRAP_RECEIPT_JSON"])
    if value.get("schema_version") != 1 or value.get("project") != "idejon-lab":
        raise Rejected("invalid bootstrap receipt")
    if not UUID.fullmatch(value.get("tenant_id", "")) or not UUID.fullmatch(value.get("subscription_id", "")):
        raise Rejected("bootstrap target is missing")
    artifact = value["artifact_storage"]
    if not ACCOUNT.fullmatch(artifact["account_name"]):
        raise Rejected("invalid storage account")
    names = [artifact[k] for k in ("plans_container", "approvals_container", "consumption_container")]
    if len(set(names)) != len(names) or any(not CONTAINER.fullmatch(n) for n in names):
        raise Rejected("artifact containers must be distinct")
    if value["github"]["owner"] != "idejon-lab" or value["github"]["foundation_repository"] != "platform-configs" or value["github"]["default_branch"] != "main":
        raise Rejected("bootstrap GitHub binding mismatch")
    return value

class Azure:
    def __init__(self, config, identity):
        self.config = config
        self.identity = identity
        # The session identity is recorded outside "identities" so that earlier receipts stay valid.
        grants = config.get("session_grants")
        record = (grants.get("identity") if isinstance(grants, dict) else None) if identity == "session" else config["identities"][identity]
        self.client = record.get("client_id") if isinstance(record, dict) else None
        if not isinstance(self.client, str) or not UUID.fullmatch(self.client):
            raise Rejected("identity not configured")
        self.tokens = {}
    def token(self, scope):
        if scope not in self.tokens:
            try:
                endpoint = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"]
                if not endpoint.startswith("https://"):
                    raise Rejected("invalid OIDC endpoint")
                sep = "&" if "?" in endpoint else "?"
                oidc = json.loads(request(endpoint + sep + urllib.parse.urlencode({"audience": "api://AzureADTokenExchange"}), headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]}))["value"]
            except RemoteHTTPFailure as error:
                raise AzureTokenFailure("github-oidc-token", error.status, error.safe_code) from None
            except Exception:
                raise AzureTokenFailure("github-oidc-token") from None
            claims = oidc_claim_checks(oidc, self.identity)
            if not all(claims.values()):
                raise AzureTokenFailure("oidc-claims", claims=claims)
            body = urllib.parse.urlencode({"client_id": self.client, "scope": scope, "grant_type": "client_credentials", "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": oidc}).encode()
            try:
                result = json.loads(request("https://login.microsoftonline.com/" + self.config["tenant_id"] + "/oauth2/v2.0/token", data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}))
                self.tokens[scope] = result["access_token"]
            except RemoteHTTPFailure as error:
                raise AzureTokenFailure("entra-token-exchange", error.status, error.safe_code, claims) from None
            except Exception:
                raise AzureTokenFailure("entra-token-exchange", claims=claims) from None
        return self.tokens[scope]
    def store(self, container):
        return BlobStore(self, container)
    def live_operator_cidrs(self, resource_group, project):
        """Source addresses on the live WireGuard NSG rule, or None before first deploy.

        lab-control.py refresh-ip owns this rule, so the plan adopts it instead of a stored copy.
        """
        nsg = "nsg-" + project + "-hub-nva"
        path = (f'/subscriptions/{self.config["subscription_id"]}/resourceGroups/{urllib.parse.quote(resource_group, safe="")}'
                f'/providers/Microsoft.Network/networkSecurityGroups/{urllib.parse.quote(nsg, safe="")}/securityRules/wireguard')
        try:
            info = json.loads(request("https://management.azure.com" + path + "?api-version=2023-11-01",
                                      headers={"Authorization": "Bearer " + self.token("https://management.azure.com/.default")}))["properties"]
        except RemoteHTTPFailure as error:
            if error.status == 404:
                return None
            raise
        sources = info.get("sourceAddressPrefixes") or [info.get("sourceAddressPrefix")]
        if (info.get("access") != "Allow" or info.get("direction") != "Inbound" or info.get("protocol") != "Udp"
                or info.get("destinationPortRange") != "51820"):
            raise Rejected("live WireGuard rule is not the expected inbound UDP allow")
        cidrs = []
        for source in sources:
            try:
                network = ipaddress.ip_network(source, strict=True)
            except (ValueError, TypeError):
                raise Rejected("live WireGuard source is not a specific IPv4 range") from None
            if network.version != 4 or network.prefixlen < 24:
                raise Rejected("live WireGuard source is not a specific IPv4 range")
            cidrs.append(str(network))
        return cidrs

    def locked_days(self, container):
        a = self.config["artifact_storage"]
        rg = urllib.parse.quote(a["resource_group_name"], safe="")
        path = f'/subscriptions/{self.config["subscription_id"]}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{a["account_name"]}/blobServices/default/containers/{container}/immutabilityPolicies/default'
        info = json.loads(request("https://management.azure.com" + path + "?api-version=2023-05-01", headers={"Authorization": "Bearer " + self.token("https://management.azure.com/.default")}))["properties"]
        if info.get("state") != "Locked" or info.get("immutabilityPeriodSinceCreationInDays", 0) < 1:
            raise Rejected("locked replay protection not deployed")
        return info["immutabilityPeriodSinceCreationInDays"]

class BlobStore:
    def __init__(self, azure, container):
        if not CONTAINER.fullmatch(container):
            raise Rejected("invalid container")
        self.azure, self.container = azure, container
    def url(self, name):
        if not name or name.startswith("/") or ".." in name or not re.fullmatch(r"[a-zA-Z0-9/_\-.]+", name):
            raise Rejected("invalid artifact key")
        account = self.azure.config["artifact_storage"]["account_name"]
        return f"https://{account}.blob.core.windows.net/{self.container}/{name}"
    def headers(self):
        return {"Authorization": "Bearer " + self.azure.token("https://storage.azure.com/.default"), "x-ms-version": "2023-11-03", "x-ms-date": formatdate(usegmt=True)}
    def read(self, name):
        return request(self.url(name), headers=self.headers())
    def create(self, name, content):
        # Single REST PUT with server-side conditional creation. A 409/412 fails closed.
        headers = self.headers() | {"x-ms-blob-type": "BlockBlob", "If-None-Match": "*", "Content-Type": "application/octet-stream"}
        request(self.url(name), headers=headers, data=content, method="PUT")
