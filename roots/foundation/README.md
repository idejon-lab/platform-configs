# Management foundation

This root composes a single management VNet, a WireGuard/DNS/SNAT appliance,
a private dedicated amd64 K3s node, and a private endpoint for the existing ARC
seed vault. It is an unreleased development proof, deployed through the
public pipeline. Single-node and single-appliance downtime are accepted.

| Allocation | Address |
| --- | --- |
| Management VNet | `10.64.0.0/16` |
| NVA subnet / appliance | `10.64.0.0/24` / `10.64.0.4` |
| Runner subnet / node | `10.64.1.0/24` / `10.64.1.4` |
| Private endpoints | `10.64.2.0/24` |
| Reserved management | `10.64.3.0/24` |
| WireGuard server / client | `172.30.240.1/24` / `172.30.240.2/32` |
| K3s pods / services | `10.42.0.0/16` / `10.43.0.0/16` |

Default placement is Illinois (`northcentralus`). B2ats_v2 and B2as_v2 are
provisional sizes; quota, capacity and actual spending need installation checks.
Azure auto-shutdown schedules stop both VMs at midnight Mexico City time; no
spending cap or continuous availability is provided. Register Microsoft.DevTestLab
before applying. See the workspace `bootstrap/lab-operations.md` for manual power
controls, changing-IP recovery, publication boundaries and ARC App setup.

## Environment state endpoint

A manual-approval private endpoint (`10.64.2.5`) and the `privatelink.blob.core.windows.net` zone reach
the environment state account that `platform-bootstrap` creates in the bootstrap resource group. Run that
bootstrap first. After the first apply, an administrator approves the endpoint connection. The zone link
falls back to internet resolution for blob hosts that the zone does not list.

## Trust and startup sequence

1. Administrator bootstrap supplies an existing management RG, vault, and
   enrollment UAMI. This root creates no role assignments, RGs, identities,
   secrets, or Entra objects. NVA has no identity; the runner receives only the
   existing UAMI. Bootstrap must pre-register required resource providers.
2. All subnets disable implicit outbound. Every subnet receives an explicit NSG
   with deny rules before Azure's default VNet allow rules. The runner has no
   public IP; only the NVA exposes UDP 51820 to specific operator CIDRs.
3. NVA cloud-init generates its WireGuard private key inside the guest, configures
   dnsmasq against Azure DNS, enables IP forwarding, and installs a default-drop
   forwarding firewall with explicit SNAT. Only its public key is printed to
   authenticated Azure boot diagnostics for initial peer setup. Read that public
   key through the Azure administrator recovery path; private keys never enter TF.
4. A reviewed CustomScript extension waits for cloud-init and checks actual
   services, forwarding, NAT and the DNS proxy. Only then can Terraform attach
   runner default routing to the NVA. The runner VM waits for routing and the
   vault private endpoint resource to exist. That endpoint uses manual approval:
   resource creation does not prove private connectivity is approved. No existing
   private runner or ARC token is needed.
5. The node uses NVA DNS before package installation. A SHA-256-verified amd64 K3s
   binary runs with encrypted Kubernetes secrets and root-only kubeconfig.
   API access is limited to WireGuard by Azure NSG; loopback remains available for
   local kubectl. There is no public SSH/API endpoint.
6. First install defaults to `runner_bootstrap = null`: K3s and private recovery
   are built, with no ARC secret version needed. The administrator then approves
   the PE, seeds the App secret through WireGuard, and explicitly grants the
   enrollment UAMI exact-version vault read using the separate bootstrap script.
7. A second reviewed public-runner plan supplies non-null `runner_bootstrap`.
   It updates the existing K3s CustomScript extension; VM custom_data is identical
   between phases, so enrollment does not replace the node or create a competing
   extension handler. The extension writes only public config, uses the selected
   UAMI's IMDS storage token to fetch from the receipt's fixed authenticated Blob
   account/container, rejects redirects/proxies/SAS, and verifies a bounded
   SHA-256 download before extraction. The archive must contain exactly the seven
   reviewed bundle files; traversal, links, extra Python modules, special files,
   duplicate paths, excessive size and unsafe permissions are rejected.
8. The one-shot root worker installs ARC at zero runners and writes an installation
   receipt with external GitHub registration explicitly unverified. The systemd
   condition avoids re-fetching the revoked vault secret on reboot. Failed/partial
   installation can retry an identical verified bundle: every existing file byte,
   exact file set, ownership, links and permissions are checked first. Tampered or
   changed bundles require reviewed remediation; no arbitrary files are removed.
   A completed installation rejects automatic replacement and uses a separate
   rotation procedure. Neither case enables job capacity or prevents recovery.

With null enrollment input the readiness extension checks K3s only. Non-null input
also requires the zero-capacity installation receipt; that receipt does not prove
App registration. Registration, pod IMDS isolation, token expiry and mandatory
revocation of bootstrap vault-secret read
must pass the separate runner-platform acceptance process before any runner job.
Terraform dependencies establish first-install order; they do not prevent
downtime while replacing or stopping an existing NVA.

## Inputs and workflow contract

Terraform is pinned to **1.17.2**, AzureRM to **4.81.0**. The committed provider
lock includes the existing module lock's published archive checksums. The workflow
uses the fixed root `roots/foundation`, an ignored
`.runtime/foundation.tfvars.json`, and `.runtime/backend.hcl`. See `variables.tf`
for the authoritative typed schema. Required values are:

- Receipt: `project`, `tenant_id`, `subscription_id`, `region`,
  `management_resource_group`, `bootstrap_vault`, `enrollment_identity`.
- Operator: `admin` (public SSH key only), specific `wireguard.operator_public_cidrs`
  and client public key; `connected_network_inventory_confirmed = true` after
  checking every listed allocation against actual connected networks.
- Pins: a real Canonical Ubuntu amd64 Gen2 image version and exact K3s release plus
  its published Linux amd64 binary checksum. No placeholder pins are supplied.
- `bootstrap_artifacts = {account_name, container_name}` is required in both phases,
  mapped from receipt `artifact_storage.account_name/bootstrap_artifacts_container`.
  The existing UAMI needs Blob Data Reader on only that authenticated artifact
  container. This nonsecret artifact-read role may persist; mandatory bootstrap
  revocation concerns the vault-secret read grant.
- `runner_bootstrap` defaults to null. For the enrollment phase supply the fixed
  Blob account/container URL with a single immutable filename, its reviewed
  SHA-256, and `config_json`: the exact nonsecret worker schema v1 from
  `runner-platform/config/enrollment.example.json`, including exact vault secret
  version, source commit, Helm controller image version/digest, and tool runner
  image digest. Unknown fields are rejected. Receipt identity/tenant/vault values
  must match this config. Private keys, tokens and signed URLs are prohibited.

The empty AzureRM backend receives the public authenticated bootstrap state's
resource group/account/container/key and OIDC/Entra settings at init time. Never
put credentials in backend files, tfvars or command lines. Full plans, state,
provider output and guest logs belong only in authenticated private storage.

Outputs: `network` (VNet/subnets), `nva` (VM ID, private/public endpoint), `runner`
(VM ID, private API and existing enrollment identity),
`seed_vault_private_endpoint_id`. None contains secret values.

During development, local module sources point to sibling repositories three
levels up. `modules.lock.json` pins the five foundation modules to existing
annotated `v0.1.0` tags and their exact peeled commits. Tag refs were checked
against GitHub; the four Terraform module source files for each tag match the
reviewed and validated source. The workflow clones only these exact tags into
sibling paths and rejects mismatched commits. Later README/CI updates on `main`
are not release refs. No new tags were created or moved.
The Linux VM module gains optional existing UAMIs and identity suppression while
preserving its legacy default. The VNet module gains optional PE policy control;
foundation enables NSG and route policies on the PE subnet.

## Rebuilding the runner

`runner_rebuild_generation` (optional, default empty) replaces only the runner VM when changed. The runner's custom data gains a root-owned `/etc/idejon-lab/rebuild-generation` file, and that change forces replacement of `module.runner`. The readiness extension and the runner's shutdown schedule reference the VM, so they are expected to follow it. The NVA, network and vault endpoint are not affected. With the empty default the runner's custom data is unchanged from earlier deployments. This procedure has NOT been exercised live.

1. Set `runner_rebuild_generation` to a new value (up to 32 letters, digits, `.`, `_` or `-`) in the `FOUNDATION_TFVARS_JSON` secret.
2. Run `plan`. Confirm the summary lists only runner addresses, and no `module.nva` address, before approving `apply`.
3. Enrollment runs inside the recreated readiness extension. If `runner_bootstrap` is set, the same apply attempts
   enrollment on the fresh host, so the administrator must make the temporary exact-version secret-read grant
   (`platform-bootstrap` `grant.py`) before approving `apply` and revoke it afterwards (`revoke.py`). Without the grant
   the extension is expected to fail. The alternative is two passes, as at first install: set `runner_bootstrap` to null
   together with the new generation and apply; then grant, restore `runner_bootstrap`, apply again and revoke.
4. The fresh host has zero runner capacity. From `runner-platform`, run `gate.py egress` if the pinned bundle was
   built before the state egress exception (`runner-platform` #8), then `gate.py verify` and `gate.py open`, then the
   acceptance workflow in `platform-execution`.

Not known until it is tried: whether the provider replaces the VM on a custom data change as expected, whether the
extension and shutdown schedule are replaced or only updated, and whether the scale set already registered with GitHub
conflicts when the fresh host enrolls under the same name.

## Deliberate boundaries and deviations

The original multi-VNet/shared-host idea is replaced with one isolated management
VNet and dedicated runner host as agreed. No peering or application infrastructure
is needed at this stage. External ID, application gateway and ARM64 remain later
milestones.

Public runners use Azure ARM control-plane resources only in this root: VM/NIC,
NSG, routes, DNS and private endpoint. There are no vault secret, Kubernetes,
Helm or private storage data sources. Existing-vault public access policy is owned
by administrator bootstrap; it must be closed before seeding credentials.

Private environment state is deferred to a private executor stage. AzureRM
storage account/container operations can access private blob/queue APIs; creating
that account here could strand later public-runner refresh/recovery. An ARM-only
implementation requires a separately reviewed provider/resource choice. The
public bootstrap backend remains independently reachable with Entra auth.

NSG and nftables implement explicit network/port egress, not FQDN filtering:
runner HTTP/HTTPS to Internet is allowed through SNAT for Ubuntu packages,
GitHub releases and container registries. NTP is limited to AzureCloud. This is
a documented development tradeoff; enforce a reviewed proxy/firewall allowlist
before accepting untrusted jobs or calling this a production boundary. Ubuntu
packages come from current signed security repositories, so their exact bytes
are intentionally not frozen. OS image, K3s and enrollment release bytes are
pinned; a pre-baked signed image can make package provisioning reproducible later.

## Verification

`terraform fmt -check -recursive`, backend-disabled initialization and
`terraform validate` passed with the pinned CLI/provider. Both changed resource
module examples are also validated. A credential-free Python suite renders the
actual Terraform cloud-init, checks shell syntax/security settings, rejects
dangerous archives, and rejects bad pin/schema/network-approval inputs in a
local harness using only Terraform's built-in provider:

```sh
TF_BIN=/absolute/path/to/terraform-1.17.2/terraform python3 -m unittest discover -s roots/foundation/tests -v
```

These checks do not prove behavior in Azure. A live apply has shown provisioning and WireGuard recovery;
tunnel DNS has not yet been confirmed from a client. CNI policy enforcement, ARC registration, job isolation and rebuild drills remain
unproven. The NVA answers DNS from the tunnel client on port 53; replacing the NVA changes its WireGuard key.

Primary references: [AzureRM provider authentication/registration](https://registry.terraform.io/providers/hashicorp/azurerm/4.81.0/docs),
[Entra-authenticated Azure backend](https://developer.hashicorp.com/terraform/language/backend/azurerm),
[K3s requirements](https://docs.k3s.io/installation/requirements),
[K3s network options](https://docs.k3s.io/networking/basic-network-options).
