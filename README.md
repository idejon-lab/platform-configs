# idejon-lab platform configurations

Published MIT-licensed public infrastructure configuration and deployment controls. Keep actual tenant/subscription IDs, bootstrap receipts, operator addresses, inputs, state, plans and logs outside public source.

The initial `roots/foundation` deployment is designed for GitHub-hosted runners and builds the network and dedicated amd64 K3s host needed before private runners exist. Private application/environment state and execution are a later activation milestone. This repository is public on GitHub Free; Jon (`idejon`) is the sole development reviewer and may approve his own runs.

## Current readiness

The management foundation is deployed through `foundation.yml`. Deployment stays gated by repository variables and the `foundation-apply` reviewer. `modules.lock.json` now pins the five foundation modules to their existing annotated `v0.1.0` tags and exact peeled commits; each tag was verified against GitHub and its Terraform module source matches the reviewed plan source. Terraform 1.17.2 is explicitly pinned after official distribution checksum verification; provider/root validation and cloud acceptance are separate checks. Do not fabricate or move tags to unblock a run. See `docs/` and `roots/foundation` for infrastructure contracts from the foundation workstream.

## Workflows

- `checks.yml`: formatting, tests, and `terraform init -backend=false` plus `validate` against the pinned modules. No secrets, no OIDC.
- `backend-smoke.yml`: manual. Creates, reads, leases and deletes a disposable probe blob beside the state.
- `foundation.yml` (Terraform): manual, main only, one choice of operation.
- `session.yml` (Session endpoints): manual, main only. Lists, creates or removes the session private endpoints. See [Session endpoints](#session-endpoints).

| Operation | What runs |
| --- | --- |
| `plan` | `plan` job only |
| `apply` | `plan` job, then `apply` job after approval |
| `destroy` | `plan` job with `terraform plan -destroy`, then `apply` job after approval |

Before a `destroy`, or any change that replaces the private-endpoints subnet or a private DNS zone that an endpoint uses, run `down` in `session.yml` and confirm with `status` that no endpoint is left. Session endpoints are not in Terraform state; one that is still up holds an address in the subnet and a record in its zone, and the apply would fail part-way.

The `plan` job runs in `foundation-plan`. It saves the plan in private blob storage, uploads an encrypted review and lists resource addresses and actions in the step summary. The `apply` job waits on the `foundation-apply` environment, which is the single human gate. Read the summary and the review before approving.

Before applying, `apply` requires all of:

- attempt 1 of a manual main run of this workflow, with `main` still at the planned commit;
- a successful `plan` job in the same run;
- a manifest matching this run, source commit, operation, toolchain and destination, not older than 24 hours;
- saved plan bytes matching the manifest SHA256;
- a usable age recipient;
- a locked immutability policy on the claim container, and a successful one-time `If-None-Match: *` claim.

It then applies the saved plan file without replanning. A claim is final even if the apply fails: start a new run.

Public output is a status, a fixed code and a reason. See `docs/diagnostic-guide.md` for the encrypted detail.

## Session endpoints

The private endpoints to the environment state account and the seed vault are meant to exist only while the lab is in use. `scripts/session.py` creates and removes them through `session.yml`, as the `session` identity in the `foundation-session` environment. That environment has no reviewer. `platform-bootstrap` gives the identity two custom roles: one for private endpoints in the management resource group, and one to join the private-endpoints subnet and the two private DNS zones and to approve private endpoint connections on those two targets.

| Operation | What it does |
| --- | --- |
| `status` | Lists every private endpoint in the management resource group and counts the connections on the vault and the state account. Writes nothing |
| `up` | Creates the state endpoint at `10.64.2.5` with its DNS zone group. Replaces a session endpoint that Azure left in a failed state |
| `up-vault` | `up`, and also the vault endpoint at `10.64.2.4` |
| `down` | Deletes every endpoint tagged `lifecycle = session`, and only those |

- The script keeps no state. Every ID comes from the `session_grants` part of the bootstrap receipt, so `foundation-session` needs its own `BOOTSTRAP_RECEIPT_JSON` secret from a receipt that has it.
- An endpoint that already matches its definition is left alone, so a second run changes nothing. One that differs is refused and left unchanged. The script reads before it writes and sends no precondition. The workflow's one-run-at-a-time rule keeps two session runs apart and nothing else: an endpoint with a session name that something else creates between the read and the write is overwritten with the defined one and tagged as a session endpoint, so `down` would later remove it. Nothing else in this lab creates endpoints with these names.
- `up` deletes and creates again a session endpoint it finds in the `Failed` or `Canceled` state, and likewise a failed DNS zone group of the defined endpoint: once each per run. An endpoint without the session tag is never replaced. If the new one fails too, the run stops with `provisioning-failed` and prints what Azure's operation reported: `azure_operation` (its status), `azure_error_code` and `azure_detail_codes`, never its message. `azure_operation` is `noheader` when Azure named no operation, `unrecognised` when it named one the script will not call, and `unreadable` (with `azure_operation_http_status` when Azure refused) when the read failed.
- Endpoints are created for automatic approval only. If Azure does not approve one at creation the run fails; nothing asks an administrator.
- Every operation fails when the vault or the state account has a connection from anything but its own endpoint above. `up` writes nothing in that case; `down` removes the session endpoints first. The connections are read from the target itself; a vault that reports no list is taken to have none.
- Public output names only these two endpoints and their two addresses; any other endpoint in the group is listed as `other`. A refused Azure call adds only the HTTP status, Azure's error code and the action names it quotes.
- `session.yml` runs `down` every night at 06:20 UTC, twenty minutes after the lab VMs deallocate. A scheduled run may only remove. GitHub can start a scheduled run late or skip it, disables schedules in a public repository after 60 days without activity, and keeps only the newest waiting run of a workflow, so `status` is the check that a removal happened.

**Status: `status`, `up`, `up-vault` and `down` have each run against Azure and passed; the nightly schedule has not fired yet.** `roots/foundation` no longer defines the endpoints, and the two it created were deleted when that change was applied on 24 December 2026. On 26 December `up` created the state endpoint at `10.64.2.5` and `up-vault` the vault endpoint at `10.64.2.4`, both approved automatically, and the `platform-execution` acceptance workflow passed with each (25 isolation and 26 state-access checks): a job reaches the state account only through its endpoint and cannot reach the vault endpoint. `down` has run once, on a failed endpoint; it has not yet removed two healthy ones. The first `up`, on 24 December, was accepted and approved and then set to `Failed` by Azure with no error in the activity log. The cause was not found: the next create, two days later and without the `If-None-Match: *` header that the first carried, succeeded. Replacing a failed endpoint or zone group and reporting Azure's error codes are still tested with a fake Azure only. With no session endpoint there is no private path to the environment state account or the vault, and both have public network access disabled, so nothing can reach them.

The vault endpoint is needed for a first enrollment, a credential rotation and a runner rebuild: run `up-vault` first. Acceptance and every environment run need the state endpoint: run `up` first.

## Importing existing resources

There is no import operation. Add a reviewed `import {}` block to `roots/foundation`, run `apply`, and remove the block in a later change. This source is public, so build the `id` from variables or module outputs and never paste a literal Azure resource ID. The block below shows the shape only; that zone is already in state:

```hcl
import {
  to = azurerm_private_dns_zone.blob
  id = "${var.management_resource_group.id}/providers/Microsoft.Network/privateDnsZones/privatelink.blob.core.windows.net"
}
```

## First deployment prerequisites

An administrator must independently review and execute the bootstrap workstream. No setup or cloud mutation happens when tests run.

Configure these **public** repository environments: `foundation-plan` and `foundation-apply`. Both must have administrator bypass disabled and exactly one custom deployment policy `{name: main, type: branch}`; `foundation-apply` must also have exactly one required User reviewer `idejon` with `prevent_self_review=false`. `foundation-session` follows the same two rules as `foundation-plan` and has no reviewer. The verifier reads those rules through GitHub's REST API and fails closed if missing, unreadable or different. Protect `main` and require the credential-free check; solo development approval is not independent dual control. An administrator who can rewrite repository protections, workflows or Azure access remains trusted.

**WireGuard source address.** Plans read the live `wireguard` rule on `nsg-<project>-hub-nva` and use its source in place of `wireguard.operator_public_cidrs` from `FOUNDATION_TFVARS_JSON`, so `lab-control.py refresh-ip` never needs a secret update. The job log says `operator_source=live-nsg-rule` (or `tfvars` on a first deploy, when the rule does not exist) and never prints the address. A live rule that is not an inbound UDP 51820 allow from specific IPv4 ranges (/24 or narrower) stops the plan. Apply uses the saved plan, so refresh the IP before planning, not between plan and apply.

The OIDC/backend smoke has a separate `PLATFORM_BACKEND_SMOKE_ENABLED` repository variable; enabling it permits only the disposable backend smoke, not foundation plan or apply. It still requires `BOOTSTRAP_RECEIPT_JSON` in the protected `foundation-plan` environment. Set `PLATFORM_DEPLOYMENT_ENABLED=true` only after the integration acceptance review. Each plan/apply environment supplies `BOOTSTRAP_RECEIPT_JSON` as an environment secret; the plan environment also supplies `FOUNDATION_TFVARS_JSON`. The latter follows `roots/foundation/variables.tf`. These values are runtime input and must not be committed. Bootstrap receipt schema v1 is produced by `platform-bootstrap`: it identifies Entra target, backend, distinct artifact containers, scoped managed identities and GitHub bindings. Backend must use `use_oidc=true` and `use_azuread_auth=true` with anonymous/shared-key access disabled. No service-principal password, PAT or storage key is used.

Use these identity boundaries from the bootstrap RBAC design:

| Identity | Intended use |
| --- | --- |
| `foundation_plan` | Plan environment OIDC; target read/plan and state locking; create private plan artifacts |
| `foundation_apply` | Apply environment OIDC; approved infrastructure scope, state locking, read plans and create consumption claims |
| `private_executor` | Future private main-only OIDC; private target scope and consumption claims |
| `session` | Session environment OIDC; private endpoints in the management resource group and approval of their connections to the vault and the state account. Recorded under `session_grants`, not `identities` |

The receipt schema also carries `approval_writer` and an approvals container from an earlier design; this pipeline uses neither.

The consumption container must have a **Locked** Azure time-based immutability policy for at least one day. The executor independently reads its actual ARM policy and then makes a single Blob `PUT` with `If-None-Match: *`. A plain existence check or a writable/deletable ledger is insufficient. No local `verified:true` flag can enable replay protection. Artifact Blob permissions and immutable policy must be tested with the real scoped identities, including negative tests. The policy reader needs ARM read access at the storage account/container. Artifact retention must exceed the 24-hour plan lifetime; retain sensitive artifact access and disposal controls from the bootstrap design.

`modules.lock.json` must contain verified real `vMAJOR.MINOR.PATCH` tags plus their exact 40-character commits in the five individual public module repositories. CI fetches only those tags, verifies their commits and checks them out as siblings of `platform-configs`, which preserves the foundation root's tested local module source paths. It refuses pre-existing sibling directories. The module source syntax remains local until the independent modules have actual releases; this is an explicit temporary deviation from remote tag sources. After release, changing module source form requires a tested reviewed change.

On first installation, omit `runner_bootstrap` or set it to `null`: Terraform creates K3s and private recovery without enrollment. After the vault endpoint is up (`session.yml`, `up-vault`) and the administrator has connected through WireGuard and seeded the vault secret, a second reviewed saved-plan deployment updates the enrollment extension with an exact secret version and bundle; it must not replace the VM. `bootstrap_artifacts={account_name,container_name}` must match the receipt in both phases. A non-null `runner_bootstrap.config_json` must be serialized JSON matching the exact enrollment worker schema. The plan wrapper validates its identity/vault/GitHub/pool bindings, exact secret version, image digests and authenticated bundle URL/hash before Terraform runs. It contains identifiers/public configuration only, never the ARC App private key.

The foundation provider lockfile must contain Linux runner checksums as well as developer checksums. Terraform initialization uses `-lockfile=readonly`; missing platform hashes must fail rather than silently update source. Terraform CLI and module lock bytes are bound into the approved toolchain digest.

## Local verification

```sh
python3 -m unittest discover -s tests
TF_BIN=/path/to/terraform-1.17.2 python3 -m unittest discover -s roots/foundation/tests
python3 -m py_compile scripts/*.py
terraform fmt -check -recursive
```

Tests use no cloud credentials. OIDC, backend locking and saved-plan apply have run against Azure. Negative permission and replay tests remain open.

## Private execution handoff

`platform-execution` is a separate **private** organization repository with a fixed manual trusted-main workflow. Its `alz-mgmt-dev` job is deliberately impossible to schedule in this draft. Do not enable it until a private environment root and plan producer exist, ARC bootstrap read revocation is independently proven, fixed administrator-written immutable enrollment evidence is verified, and real permission/replay tests pass. A dispatch is a request, never approval.

References: [GitHub environment protections](https://docs.github.com/en/rest/deployments/environments), [HashiCorp AzureRM backend/OIDC](https://developer.hashicorp.com/terraform/language/backend/azurerm), [Azure Blob conditional PUT](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob), [Azure immutable storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview).
