variable "project" {
  type        = string
  default     = "idejon-lab"
  description = "Resource name prefix. Names are never silently truncated."
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,23}$", var.project))
    error_message = "Use 3–24 lowercase letters, numbers and hyphens starting with a letter."
  }
}

variable "tenant_id" {
  type        = string
  description = "Workforce tenant from the administrator bootstrap receipt."
  validation {
    condition     = can(regex("^[0-9a-fA-F-]{36}$", var.tenant_id))
    error_message = "Supply the bootstrap receipt tenant UUID."
  }
}

variable "subscription_id" {
  type        = string
  description = "Existing Azure subscription from the bootstrap receipt."
  validation {
    condition     = can(regex("^[0-9a-fA-F-]{36}$", var.subscription_id))
    error_message = "Supply the bootstrap receipt subscription UUID."
  }
}

variable "region" {
  type        = string
  default     = "northcentralus"
  description = "Reviewed Illinois baseline. A different region requires a reviewed replan."
  validation {
    condition     = contains(["northcentralus", "centralus"], var.region)
    error_message = "Use northcentralus, or centralus after explicit regional review."
  }
}

variable "management_resource_group" {
  type        = object({ name = string, id = string })
  description = "Existing management resource group; foundation never creates or imports it."
  validation {
    condition     = can(regex("(?i)^/subscriptions/[0-9a-f-]+/resourceGroups/[^/]+$", var.management_resource_group.id)) && endswith(lower(var.management_resource_group.id), lower("/resourceGroups/${var.management_resource_group.name}"))
    error_message = "Supply matching existing resource group name and ARM ID."
  }
}

variable "bootstrap_vault" {
  type        = object({ id = string, name = string, uri = string, arc_secret_name = string })
  description = "Existing bootstrap vault metadata only. No secret data source is used."
  validation {
    condition     = can(regex("(?i)/providers/Microsoft.KeyVault/vaults/[^/]+$", var.bootstrap_vault.id)) && var.bootstrap_vault.uri == "https://${var.bootstrap_vault.name}.vault.azure.net/"
    error_message = "Supply a vault ARM ID, name and matching Azure public-cloud vault URI."
  }
}

variable "enrollment_identity" {
  type        = object({ id = string, client_id = string, principal_id = string })
  description = "Administrator-created UAMI. Only enrollment uses it; no role assignments are managed here."
  validation {
    condition     = can(regex("(?i)/providers/Microsoft.ManagedIdentity/userAssignedIdentities/[^/]+$", var.enrollment_identity.id)) && can(regex("^[0-9a-fA-F-]{36}$", var.enrollment_identity.client_id)) && can(regex("^[0-9a-fA-F-]{36}$", var.enrollment_identity.principal_id))
    error_message = "Supply the existing enrollment UAMI resource ID, client UUID and principal UUID."
  }
}

variable "admin" {
  type        = object({ username = string, ssh_public_key = string })
  description = "Local recovery username and SSH PUBLIC key; private key remains with the operator."
  validation {
    condition     = can(regex("^[a-z][a-z0-9_]{2,30}$", var.admin.username)) && !contains(["root", "admin"], var.admin.username) && can(regex("^(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/=]+( .*)?$", var.admin.ssh_public_key))
    error_message = "Use a non-root/non-admin username and an OpenSSH public key."
  }
}

variable "image" {
  type        = object({ publisher = string, offer = string, sku = string, version = string })
  description = "Reviewed Ubuntu amd64 Gen2 Marketplace image with a concrete version. No image is selected implicitly."
  validation {
    condition     = var.image.publisher == "Canonical" && contains(["0001-com-ubuntu-server-jammy/22_04-lts-gen2", "ubuntu-24_04-lts/server"], "${var.image.offer}/${var.image.sku}") && can(regex("^[0-9]+\\.[0-9]+\\.[0-9]+$", var.image.version))
    error_message = "Use a pinned Canonical Ubuntu 22.04/24.04 amd64 Gen2 image; verify offer/sku/version availability before deployment."
  }
}

variable "vm_sizes" {
  type        = object({ nva = string, runner = string })
  default     = { nva = "Standard_B2ats_v2", runner = "Standard_B2as_v2" }
  description = "Provisional amd64 development sizes; quota and capacity must be checked before deployment."
  validation {
    condition     = var.vm_sizes.nva == "Standard_B2ats_v2" && var.vm_sizes.runner == "Standard_B2as_v2"
    error_message = "This proof is validated for B2ats_v2 NVA and B2as_v2 amd64 runner; other sizes need an architecture/cost review."
  }
}

variable "wireguard" {
  type = object({
    operator_public_cidrs = list(string)
    client_public_key     = string
    client_address        = optional(string, "172.30.240.2/32")
    server_address        = optional(string, "172.30.240.1/24")
  })
  description = "Operator public source addresses and client public key only. Server private key is generated on the NVA."
  validation {
    condition     = length(var.wireguard.operator_public_cidrs) > 0 && alltrue([for c in var.wireguard.operator_public_cidrs : can(cidrnetmask(c)) && !contains(["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"], c)]) && can(regex("^[A-Za-z0-9+/]{43}=$", var.wireguard.client_public_key)) && var.wireguard.client_address == "172.30.240.2/32" && var.wireguard.server_address == "172.30.240.1/24"
    error_message = "Supply specific operator IPv4 CIDRs and WireGuard public key. Default VPN server/client addresses are fixed for this first proof."
  }
}

variable "k3s" {
  type        = object({ version = string, sha256 = string })
  description = "Exact reviewed K3s release and Linux amd64 binary SHA-256 from its published checksum manifest."
  validation {
    condition     = can(regex("^v1\\.[0-9]+\\.[0-9]+\\+k3s[0-9]+$", var.k3s.version)) && can(regex("^[a-f0-9]{64}$", var.k3s.sha256)) && var.k3s.sha256 != join("", [for i in range(64) : "0"])
    error_message = "Supply an exact K3s release and real 64-character lowercase SHA-256; placeholders are rejected."
  }
}

variable "runner_bootstrap" {
  type        = object({ bundle_url = string, bundle_sha256 = string, config_json = string })
  default     = null
  description = "Immutable nonsecret enrollment bundle in authenticated bootstrap Blob storage and JSON configuration. Terraform/state/custom_data retain these values. No signed URLs or credentials."
  validation {
    condition     = var.runner_bootstrap == null ? true : can(regex("^https://[A-Za-z0-9][A-Za-z0-9.-]+/[A-Za-z0-9._~%/+:-]+$", var.runner_bootstrap.bundle_url)) && length(var.runner_bootstrap.bundle_url) <= 2048 && can(regex("^[a-f0-9]{64}$", var.runner_bootstrap.bundle_sha256)) && var.runner_bootstrap.bundle_sha256 != join("", [for i in range(64) : "0"]) && can(keys(jsondecode(var.runner_bootstrap.config_json)))
    error_message = "Use an HTTPS URL without query credentials, a real lowercase SHA-256, and a JSON object containing public configuration only."
  }
  validation {
    condition = var.runner_bootstrap == null ? true : try(
      sort(keys(jsondecode(var.runner_bootstrap.config_json))) == sort(["schema_version", "tenant_id", "enrollment_client_id", "vault_uri", "secret_name", "secret_version", "github_owner", "execution_repository", "controller_namespace", "runner_namespace", "pool_name", "controller_image", "runner_image", "source_commit"]) &&
      jsondecode(var.runner_bootstrap.config_json).schema_version == 1 &&
      jsondecode(var.runner_bootstrap.config_json).github_owner == "idejon-lab" &&
      jsondecode(var.runner_bootstrap.config_json).execution_repository == "platform-execution" &&
      jsondecode(var.runner_bootstrap.config_json).secret_name == "arc-github-app" &&
      can(regex("^[a-fA-F0-9]{32}$", jsondecode(var.runner_bootstrap.config_json).secret_version)) &&
      can(regex("^[a-f0-9]{40}$", jsondecode(var.runner_bootstrap.config_json).source_commit)) &&
      can(regex("^ghcr\\.io/actions/gha-runner-scale-set-controller:[a-zA-Z0-9._-]+@sha256:[a-f0-9]{64}$", jsondecode(var.runner_bootstrap.config_json).controller_image)) &&
      can(regex("^ghcr\\.io/idejon-lab/terraform-runner@sha256:[a-f0-9]{64}$", jsondecode(var.runner_bootstrap.config_json).runner_image)) &&
      alltrue([for key in ["controller_namespace", "runner_namespace", "pool_name"] : can(regex("^[a-z][a-z0-9-]{0,40}[a-z0-9]$", jsondecode(var.runner_bootstrap.config_json)[key]))]) &&
      jsondecode(var.runner_bootstrap.config_json).controller_namespace != jsondecode(var.runner_bootstrap.config_json).runner_namespace,
      false
    )
    error_message = "Enrollment configuration must match worker schema v1 exactly, use the dedicated execution repo, exact secret version/source commit, separate namespaces and SHA-256-pinned images. Unknown fields (including credentials) are rejected."
  }
}

variable "runner_rebuild_generation" {
  type        = string
  default     = ""
  description = "Optional label for a runner rebuild drill. Changing it replaces the runner VM (and resources that reference it, such as its readiness extension and shutdown schedule) and nothing else: the NVA and the network are unchanged. The vault endpoint is a session resource and is not touched; an enrolling rebuild needs it up first. Empty keeps the runner custom data identical to earlier deployments."
  validation {
    condition     = can(regex("^[A-Za-z0-9._-]{0,32}$", var.runner_rebuild_generation))
    error_message = "Use up to 32 letters, digits, dots, underscores or hyphens, or leave it empty."
  }
}

variable "bootstrap_artifacts" {
  type        = object({ account_name = string, container_name = string })
  description = "Authenticated bootstrap artifact coordinates from receipt.artifact_storage.account_name/bootstrap_artifacts_container. Existing enrollment UAMI needs Blob Data Reader on this container."
  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.bootstrap_artifacts.account_name)) && can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.bootstrap_artifacts.container_name))
    error_message = "Supply the existing artifact account and container from the administrator receipt."
  }
}

variable "connected_network_inventory_confirmed" {
  type        = bool
  default     = false
  description = "Administrator has verified 10.64/16, 10.42/16, 10.43/16 and 172.30.240/24 do not overlap any connected network."
}

variable "tags" {
  type        = map(string)
  default     = {}
  description = "Additional public metadata; enforced ownership/environment tags are merged by this root."
}
