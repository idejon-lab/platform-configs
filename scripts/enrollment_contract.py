"""Enrollment JSON admission contract; kept aligned with runner-platform/src/enrollment.py."""
import json
import re
import uuid
from protocol import Rejected

KEYS = {"schema_version", "tenant_id", "enrollment_client_id", "vault_uri", "secret_name", "secret_version", "github_owner", "execution_repository", "controller_namespace", "runner_namespace", "pool_name", "controller_image", "runner_image", "source_commit"}

def validate_enrollment(tfvars, bootstrap):
    artifact = bootstrap["artifact_storage"]
    expected_artifacts = {"account_name": artifact["account_name"], "container_name": artifact["bootstrap_artifacts_container"]}
    if tfvars["bootstrap_artifacts"] != expected_artifacts:
        raise Rejected("bootstrap artifact target mismatch")
    bundle = tfvars.get("runner_bootstrap")
    # First installation creates K3s/private recovery only. An absent or explicit
    # null bootstrap cannot carry a secret version before the private vault is seeded.
    if bundle is None:
        return None
    if not isinstance(bundle, dict) or set(bundle) != {"config_json", "bundle_url", "bundle_sha256"}:
        raise Rejected("invalid non-null bootstrap contract")
    raw = bundle["config_json"]
    if not isinstance(raw, str):
        raise Rejected("config_json must be serialized JSON")
    config = json.loads(raw)
    if set(config) != KEYS or config["schema_version"] != 1:
        raise Rejected("unsupported enrollment schema")
    for key in ("tenant_id", "enrollment_client_id"):
        if uuid.UUID(config[key]).int == 0:
            raise Rejected("real enrollment identity required")
    if config["tenant_id"] != bootstrap["tenant_id"] or config["enrollment_client_id"] != bootstrap["identities"]["enrollment"]["client_id"]:
        raise Rejected("enrollment identity target mismatch")
    if config["vault_uri"] != bootstrap["vault"]["uri"].rstrip("/") or config["secret_name"] != bootstrap["vault"]["arc_secret_name"]:
        raise Rejected("enrollment vault target mismatch")
    if not re.fullmatch(r"https://[a-z0-9-]{3,24}\.vault\.azure\.net", config["vault_uri"]) or config["secret_name"] != "arc-github-app" or not re.fullmatch(r"[a-fA-F0-9]{32}", config["secret_version"]):
        raise Rejected("exact enrollment secret version required")
    if (config["github_owner"], config["execution_repository"], config["pool_name"]) != ("idejon-lab", "platform-execution", "alz-mgmt-dev"):
        raise Rejected("unapproved runner scope")
    for key in ("controller_namespace", "runner_namespace"):
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,40}[a-z0-9]", config[key]):
            raise Rejected("invalid namespace")
    if config["controller_namespace"] == config["runner_namespace"]:
        raise Rejected("controller and jobs require separate namespaces")
    if not re.fullmatch(r"[a-f0-9]{40}", config["source_commit"]):
        raise Rejected("runner bundle source commit missing")
    if not re.fullmatch(r"ghcr\.io/actions/gha-runner-scale-set-controller:[a-zA-Z0-9._-]+@sha256:[a-f0-9]{64}", config["controller_image"]):
        raise Rejected("controller version and digest required")
    if not re.fullmatch(r"ghcr\.io/idejon-lab/terraform-runner@sha256:[a-f0-9]{64}", config["runner_image"]):
        raise Rejected("reviewed runner image digest required")
    prefix = f'https://{artifact["account_name"]}.blob.core.windows.net/{artifact["bootstrap_artifacts_container"]}/'
    if not bundle["bundle_url"].startswith(prefix) or not re.fullmatch(r"[a-zA-Z0-9._-]+", bundle["bundle_url"][len(prefix):]) or not re.fullmatch(r"[a-f0-9]{64}", bundle["bundle_sha256"]):
        raise Rejected("exact authenticated bootstrap artifact required")
    return config
