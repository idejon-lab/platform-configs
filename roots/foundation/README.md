# Management foundation

This root composes a single management VNet, a WireGuard/DNS/SNAT appliance,
a private dedicated amd64 K3s node, and the subnet and private DNS zones that the
session private endpoints attach to. It is an unreleased development proof, deployed through the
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

## Private endpoints

This root defines no private endpoint. It keeps the `10.64.2.0/24` subnet, the
`privatelink.vaultcore.azure.net` zone and the `privatelink.blob.core.windows.net` zone, each linked to the
management VNet. The blob zone link falls back to internet resolution for blob hosts that the zone does not
list.

`scripts/session.py` creates the endpoints in that subnet and removes them again: the environment state
account at `10.64.2.5` on `up`, and the seed vault at `10.64.2.4` on `up-vault`. `up` also creates the
Foundry endpoint at `10.64.2.6` to `10.64.2.8` (first on 30 December 2026) and skips it until
the Foundry account exists. See "Session endpoints" in the repository README. While no endpoint exists there is no private path to the state account, the vault or the Foundry account. All
three have public network access disabled (the first two read from Azure on 24 December 2026, the Foundry
account on 30 December), so nothing can reach them.

`foundry_dns.tf` adds three more zones linked to the management VNet, for a Foundry resource's private endpoint:
`privatelink.cognitiveservices.azure.com`, `privatelink.openai.azure.com` and
`privatelink.services.ai.azure.com`. Applied on 27 December 2026 (run 52142483330: six adds, three zones and
three links, nothing else); a second apply the same day (run 52165901702) planned no change. Read from Azure
afterwards: each zone has one link, to the management VNet, with registration off and no records. The
Foundry session endpoint adds one record to each zone while it exists (read from Azure on 30 December 2026:
three records with the endpoint up, none after `down`). These links have no internet fallback, like the vault zone: a
Foundry host that has a private endpoint elsewhere but no record here would not resolve from this network.

Session endpoints are not in this root's state. Before a destroy, or a change that replaces the subnet or
either zone, run `down` and confirm with `status` that none is left.

## dev01 connectivity (applied 22 December 2026)

**Status: merged and applied on 22 December 2026. Traffic between dev01 and management has not been proven;
there is no VM in dev01.** It is step 2 of the workspace design `docs/dev01-connectivity-design.md`. Step 1,
the peering role in `platform-bootstrap`, had to be in place first, or the peering fails with an
authorisation error. The approval notes below describe that apply and are kept for a re-apply or a back-out;
they do not describe later changes to this root.

It adds three things, all in the management resource group:

| Address | Change | What it is |
| --- | --- | --- |
| `azurerm_virtual_network_peering.environment["dev01"]` | create | Management half of the peering to `vnet-<project>-dev01`: network access on, forwarded traffic off, no gateways. The remote ID is built from `subscription_id` and fixed names, so planning reads nothing in the dev01 group |
| `module.nsg["hub_nva"]` | update in place | Inbound from `10.65.1.0/24`: TCP 80/443 to `Internet`, UDP 123 to `AzureCloud`. Outbound from `172.30.240.0/24` to `10.65.1.0/24`: TCP 22, 443, 6443 |
| `azurerm_virtual_machine_extension.nva_ready` | update in place | The readiness script, followed by a step that installs a new `/etc/nftables.conf` |

The new ruleset widens `internal_v4` to the `10.64.0.0/12` pool plus the tunnel range, lets the tunnel client
reach `10.65.1.0/24` on TCP 22, 443 and 6443, and forwards and masquerades `10.65.1.0/24` to addresses outside
`internal_v4` on TCP 80/443 and UDP 123. The input chain, dnsmasq and WireGuard are unchanged. The lone
management half carries no traffic until `platform-execution` creates the dev01 half, its routes and its NSG
rules.

**What enforces isolation.** The NVA rules cover only traffic that reaches the NVA: dev01 egress, which dev01's
own route table sends there, and the tunnel. Once both halves exist, every management subnet gets a system
route to `10.65.0.0/16` that is more specific than any default route, so runner-to-dev01 traffic goes straight
across the peering and never passes the NVA. Runner-to-dev01 and dev01-to-management are refused by the
network security groups: the runner subnet's outbound deny, the private-endpoint and management subnets'
denies, the NVA subnet's inbound deny, and dev01's inbound rules. The NVA drop policy is a second layer, and
only where dev01's own routes send traffic to it; the dev01 identity owns those routes. The forward-chain
tests here show what the NVA does with a packet it receives, nothing more.

Each environment's three NSG rules take their priorities from its `nsg_slot` in `environment_network.tf`, so
adding an environment does not renumber another's rules.

**Two sources of nftables.** The NVA's custom data still carries the first ruleset, because changing custom
data replaces the NVA and its WireGuard key. `templates/nftables.tftpl` renders both: without environments for
custom data, with `local.environments` (`environment_network.tf`) for the extension. A rebuilt NVA boots with
the base ruleset and is expected to receive the environment rules from the extension in the same apply. Fold the two
together at the next deliberate NVA rebuild.

The extension step writes the ruleset beside the live file and checks it with `nft -c -f`. If the check
fails, nothing has changed and the extension fails. Otherwise it keeps a copy of the live file, renames the
new file over `/etc/nftables.conf`, loads it in one transaction and checks the loaded set and chains. On any
failure or interruption after the copy, it puts back the file the run started with, and reloads it if the
new ruleset had been loaded, so the file and the loaded ruleset agree. Only a successful change writes
`/etc/nftables.conf.idejon-previous`, the file that was replaced. Running it again changes nothing. The
check of the loaded ruleset looks for the widened set, both drop policies and each environment's address in
the forward and NAT chains; it does not compare every rule.

**Before approving that apply**

- Both VMs must be running: the extension runs inside the NVA. Plan and apply on the same day, before the
  midnight shutdown.
- The plan summary must list exactly the three addresses above: 1 create, 2 updates.
- **Stop if anything is replaced or deleted, or if any `module.nva` or `module.runner` address appears.** The
  pipeline only warns. A VM address means custom data changed; replacing the NVA changes its WireGuard key.

**After the apply**, over the tunnel: `sudo nft list ruleset` on the NVA shows the `10.65.1.0/24` rules;
`lab status` and both acceptance jobs pass as before. Look again after the next morning start, to confirm
the rules survive a deallocation. Data-plane checks from dev01 wait for a VM there.

**If the extension fails.** The old ruleset stays loaded and on disk. The peering and the NSG rules may
already have been applied; they are harmless without the dev01 half. It is not known whether a failed
update leaves the new settings in Terraform state. If it does, the next plan shows no change for the
extension and the script does not run again. The script runs again when its settings change, so the way
forward is a reviewed change to the script (fix forward). `foundation.yml` has plan, apply and destroy and no
replace operation, so replacing only `azurerm_virtual_machine_extension.nva_ready` cannot be asked for from
the workflow; it would need a reviewed source change that forces that one resource to be recreated, which
has not been tried. Never replace the VM for this.

**Back-out.** Set `environments = {}` in `environment_network.tf`, then plan and apply. Expect 1 delete (the
peering) and 2 updates; the extension then installs the custom-data ruleset again. A plain revert of this
change also removes the peering and the NSG rules, which is enough to stop dev01 traffic, but it leaves the
environment rules in `/etc/nftables.conf` on the NVA until someone restores
`/etc/nftables.conf.idejon-previous` by hand or the NVA is rebuilt.

**Not proven.** `nft` was not available where this was written, so the rendered ruleset has not been through
`nft -c`; the extension does that on the NVA before loading. Also untested: that Azure reruns the NVA
extension when its settings change (only the runner's has done so), that reloading keeps established flows
such as the tunnel and a running job, that nothing rewrites `/etc/nftables.conf` at boot (cloud-init writes
files once per instance, and a deallocated VM keeps its instance ID, but this was not observed here), the
plan shape against real state, and that forwarded traffic off on this half is enough. The dev01 half must
have forwarded traffic on, because internet replies and tunnel traffic arrive in dev01 forwarded by the NVA;
that is set in `platform-execution`, not here.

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
   runner default routing to the NVA. The runner VM waits for routing. It no
   longer waits for a vault endpoint: that is a session resource, so run `up-vault`
   before a first enrollment or a runner rebuild. No existing private runner or
   ARC token is needed.
5. The node uses NVA DNS before package installation. A SHA-256-verified amd64 K3s
   binary runs with encrypted Kubernetes secrets and root-only kubeconfig.
   API access is limited to WireGuard by Azure NSG; loopback remains available for
   local kubectl. There is no public SSH/API endpoint.
6. First install defaults to `runner_bootstrap = null`: K3s and private recovery
   are built, with no ARC secret version needed. With the vault endpoint up
   (`up-vault`), the administrator seeds the App secret through WireGuard, and explicitly grants the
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
(VM ID, private API and existing enrollment identity). None contains secret values.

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

`runner_rebuild_generation` (optional, default empty) replaces only the runner VM when changed. The runner's custom data gains a root-owned `/etc/idejon-lab/rebuild-generation` file, and that change forces replacement of `module.runner`. The readiness extension and the runner's shutdown schedule reference the VM, so they are expected to follow it. The NVA and the network are not affected. The vault endpoint is a session resource and is not touched. With the empty default the runner's custom data is unchanged from earlier deployments. This procedure has NOT been exercised live.

1. Set `runner_rebuild_generation` to a new value (up to 32 letters, digits, `.`, `_` or `-`) in the `FOUNDATION_TFVARS_JSON` secret.
2. Run `plan`. Confirm the summary lists only runner addresses, and no `module.nva` address, before approving `apply`.
3. Enrollment runs inside the recreated readiness extension. If `runner_bootstrap` is set, the same apply attempts
   enrollment on the fresh host. The vault endpoint is a session resource and nothing here waits for it: run
   `up-vault` in `session.yml` and confirm with `status` before approving `apply`, or the extension cannot reach
   the vault. The administrator must also make the temporary exact-version secret-read grant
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
VNet and dedicated runner host as agreed. No application infrastructure is needed
at this stage; the one peering is described under "dev01 connectivity" above. External ID, application gateway and ARM64 remain later
milestones.

Public runners use Azure ARM control-plane resources only in this root: VM/NIC,
NSG, routes and DNS. There are no vault secret, Kubernetes,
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

`terraform -chdir=roots/foundation test` checks the peering flags and the NVA subnet's rules against a mocked
provider. It needs the initialised root and the sibling modules.

These checks do not prove behavior in Azure. A live apply has shown provisioning and WireGuard recovery;
tunnel DNS has not yet been confirmed from a client. CNI policy enforcement, ARC registration, job isolation and rebuild drills remain
unproven. The NVA answers DNS from the tunnel client on port 53; replacing the NVA changes its WireGuard key.

Primary references: [AzureRM provider authentication/registration](https://registry.terraform.io/providers/hashicorp/azurerm/4.81.0/docs),
[Entra-authenticated Azure backend](https://developer.hashicorp.com/terraform/language/backend/azurerm),
[K3s requirements](https://docs.k3s.io/installation/requirements),
[K3s network options](https://docs.k3s.io/networking/basic-network-options).
