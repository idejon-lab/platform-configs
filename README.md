# idejon-lab platform configurations

Published MIT-licensed public infrastructure configuration and deployment controls. Nothing in this repository has been deployed by this work. Keep actual tenant/subscription IDs, bootstrap receipts, operator addresses, inputs, state, plans and logs outside public source.

The initial `roots/foundation` deployment is designed for GitHub-hosted runners and builds the network and dedicated amd64 K3s host needed before private runners exist. Private application/environment state and execution are a later activation milestone. This repository is public on GitHub Free; Jon (`idejon`) is the sole development reviewer and may approve his own runs.

## Current readiness

Authoring and local protocol tests are available. Deployment is disabled by default. `modules.lock.json` now pins the five foundation modules to their existing annotated `v0.1.0` tags and exact peeled commits; each tag was verified against GitHub and its Terraform module source matches the reviewed plan source. No Azure/GitHub OIDC/backend integration has been proved. Terraform 1.17.2 is explicitly pinned after official distribution checksum verification; provider/root validation and cloud acceptance are separate checks. Do not fabricate or move tags to unblock a run. See `docs/` and `roots/foundation` for infrastructure contracts from the foundation workstream.

## Workflows

- `checks.yml`: formatting, tests, and `terraform init -backend=false` plus `validate` against the pinned modules. No secrets, no OIDC.
- `backend-smoke.yml`: manual. Creates, reads, leases and deletes a disposable probe blob beside the state.
- `foundation.yml` (Terraform): manual, main only, one choice of operation.

| Operation | What runs |
| --- | --- |
| `plan` | `plan` job only |
| `apply` | `plan` job, then `apply` job after approval |
| `destroy` | `plan` job with `terraform plan -destroy`, then `apply` job after approval |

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

## Importing existing resources

There is no import operation. Add a reviewed `import {}` block to `roots/foundation`, run `apply`, and remove the block in a later change. This source is public, so build the `id` from variables or module outputs and never paste a literal Azure resource ID:

```hcl
import {
  to = azurerm_private_endpoint.seed_vault
  id = "${var.management_resource_group.id}/providers/Microsoft.Network/privateEndpoints/pe-${var.project}-seed-vault"
}
```

## First deployment prerequisites

An administrator must independently review and execute the bootstrap workstream. No setup or cloud mutation happens when tests run.

Configure these **public** repository environments: `foundation-plan` and `foundation-apply`. Both must have administrator bypass disabled and exactly one custom deployment policy `{name: main, type: branch}`; `foundation-apply` must also have exactly one required User reviewer `idejon` with `prevent_self_review=false`. The verifier reads those rules through GitHub's REST API and fails closed if missing, unreadable or different. Protect `main` and require the credential-free check; solo development approval is not independent dual control. An administrator who can rewrite repository protections, workflows or Azure access remains trusted.

**WireGuard source address.** Plans read the live `wireguard` rule on `nsg-<project>-hub-nva` and use its source in place of `wireguard.operator_public_cidrs` from `FOUNDATION_TFVARS_JSON`, so `lab-control.py refresh-ip` never needs a secret update. The job log says `operator_source=live-nsg-rule` (or `tfvars` on a first deploy, when the rule does not exist) and never prints the address. A live rule that is not an inbound UDP 51820 allow from specific IPv4 ranges (/24 or narrower) stops the plan. Apply uses the saved plan, so refresh the IP before planning, not between plan and apply.

The OIDC/backend smoke has a separate `PLATFORM_BACKEND_SMOKE_ENABLED` repository variable; enabling it permits only the disposable backend smoke, not foundation plan or apply. It still requires `BOOTSTRAP_RECEIPT_JSON` in the protected `foundation-plan` environment. Set `PLATFORM_DEPLOYMENT_ENABLED=true` only after the integration acceptance review. Each plan/apply environment supplies `BOOTSTRAP_RECEIPT_JSON` as an environment secret; the plan environment also supplies `FOUNDATION_TFVARS_JSON`. The latter follows `roots/foundation/variables.tf`. These values are runtime input and must not be committed. Bootstrap receipt schema v1 is produced by `platform-bootstrap`: it identifies Entra target, backend, distinct artifact containers, scoped managed identities and GitHub bindings. Backend must use `use_oidc=true` and `use_azuread_auth=true` with anonymous/shared-key access disabled. No service-principal password, PAT or storage key is used.

Use these identity boundaries from the bootstrap RBAC design:

| Identity | Intended use |
| --- | --- |
| `foundation_plan` | Plan environment OIDC; target read/plan and state locking; create private plan artifacts |
| `foundation_apply` | Apply environment OIDC; approved infrastructure scope, state locking, read plans and create consumption claims |
| `private_executor` | Future private main-only OIDC; private target scope and consumption claims |

The receipt schema also carries `approval_writer` and an approvals container from an earlier design; this pipeline uses neither.

The consumption container must have a **Locked** Azure time-based immutability policy for at least one day. The executor independently reads its actual ARM policy and then makes a single Blob `PUT` with `If-None-Match: *`. A plain existence check or a writable/deletable ledger is insufficient. No local `verified:true` flag can enable replay protection. Artifact Blob permissions and immutable policy must be tested with the real scoped identities, including negative tests. The policy reader needs ARM read access at the storage account/container. Artifact retention must exceed the 24-hour plan lifetime; retain sensitive artifact access and disposal controls from the bootstrap design.

`modules.lock.json` must contain verified real `vMAJOR.MINOR.PATCH` tags plus their exact 40-character commits in the five individual public module repositories. CI fetches only those tags, verifies their commits and checks them out as siblings of `platform-configs`, which preserves the foundation root's tested local module source paths. It refuses pre-existing sibling directories. The module source syntax remains local until the independent modules have actual releases; this is an explicit temporary deviation from remote tag sources. After release, changing module source form requires a tested reviewed change.

On first installation, omit `runner_bootstrap` or set it to `null`: Terraform creates K3s and private recovery without enrollment. After the administrator connects through WireGuard, approves private endpoint access and seeds the vault secret, a second reviewed saved-plan deployment updates the enrollment extension with an exact secret version and bundle; it must not replace the VM. `bootstrap_artifacts={account_name,container_name}` must match the receipt in both phases. A non-null `runner_bootstrap.config_json` must be serialized JSON matching the exact enrollment worker schema. The plan wrapper validates its identity/vault/GitHub/pool bindings, exact secret version, image digests and authenticated bundle URL/hash before Terraform runs. It contains identifiers/public configuration only, never the ARC App private key.

The foundation provider lockfile must contain Linux runner checksums as well as developer checksums. Terraform initialization uses `-lockfile=readonly`; missing platform hashes must fail rather than silently update source. Terraform CLI and module lock bytes are bound into the approved toolchain digest.

## Local verification

```sh
python3 -m unittest discover -s tests
TF_BIN=/path/to/terraform-1.17.2 python3 -m unittest discover -s roots/foundation/tests
python3 -m py_compile scripts/*.py
terraform fmt -check -recursive
```

Tests use no cloud credentials. Azure permissions, OIDC subjects, backend locking and a real saved-plan apply remain acceptance work, not test claims.

## Private execution handoff

`platform-execution` is a separate **private** organization repository with a fixed manual trusted-main workflow. Its `alz-mgmt-dev` job is deliberately impossible to schedule in this draft. Do not enable it until a private environment root and plan producer exist, ARC bootstrap read revocation is independently proven, fixed administrator-written immutable enrollment evidence is verified, and real permission/replay tests pass. A dispatch is a request, never approval.

References: [GitHub environment protections](https://docs.github.com/en/rest/deployments/environments), [HashiCorp AzureRM backend/OIDC](https://developer.hashicorp.com/terraform/language/backend/azurerm), [Azure Blob conditional PUT](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob), [Azure immutable storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview).
