# idejon-lab platform configurations

Published MIT-licensed public infrastructure configuration and deployment controls. Nothing in this repository has been deployed by this work. Keep actual tenant/subscription IDs, bootstrap receipts, operator addresses, inputs, state, plans and logs outside public source.

The initial `roots/foundation` deployment is designed for GitHub-hosted runners and builds the network and dedicated amd64 K3s host needed before private runners exist. Private application/environment state and execution are a later activation milestone. This repository is public on GitHub Free; Jon (`idejon`) is the sole development reviewer and may approve his own runs.

## Current readiness

Authoring and local protocol tests are available. Deployment is disabled by default. `modules.lock.json` now pins the five foundation modules to their existing annotated `v0.1.0` tags and exact peeled commits; each tag was verified against GitHub and its Terraform module source matches the reviewed plan source. No Azure/GitHub OIDC/backend integration has been proved. Terraform 1.17.2 is explicitly pinned after official distribution checksum verification; provider/root validation and cloud acceptance are separate checks. Do not fabricate or move tags to unblock a run. See `docs/` and `roots/foundation` for infrastructure contracts from the foundation workstream.

## Workflow contract

1. `checks.yml` runs formatting and Python checks on hosted runners with read-only repository access, no secrets and no OIDC permission. It executes no external module code.
2. `backend-smoke.yml` is a manual main-only job in `foundation-plan`. It verifies live GitHub environment rules, exchanges GitHub OIDC directly with Entra, then creates, reads, leases, releases and removes an isolated probe in the bootstrap state container. It never touches the real Terraform state key.
3. `foundation-plan.yml` is manual main-only in `foundation-plan`. It checks out the current commit, resolves each real SemVer tag to its locked commit, initializes the authenticated public backend and creates one saved Terraform plan. Binary, JSON and detailed logs go to authenticated Azure Blob storage. Public output contains only fixed status and aggregate action counts.
4. Review the full plan privately using an authenticated Azure identity. Read `foundation/<plan-run-id>/<attempt>/manifest.json` and the associated `plan.json` from the plans container. Confirm the source, changes, destination and exact SHA256; never paste full plan output into GitHub comments. Dispatch `foundation-approve.yml` with the plan run ID, attempt and reviewed digest. Entering a digest is a deliberate statement of exact-plan review; no UI can prove that the person read it.
5. The `foundation-approve` environment requires Jon's approval. The broker validates successful manual-main plan provenance through the GitHub API and creates a receipt bound to the binary digest, source commit, root target, executor, upstream run and attempt, destination/backend digest, toolchain digest and expiry. The receipt expires within one hour of plan creation. Apply then uses the separate `foundation-apply` environment and identity, re-verifies provenance and bytes, initializes the same locked modules, atomically consumes the receipt and applies that exact saved binary. It does not produce a replacement plan.

Dispatch inputs are parsed as data and passed through environment variables; they cannot select shell commands, root paths or source refs. Reruns are rejected: after expiry, failure or a claim, create a new plan and approval. Receipt consumption is deliberately final even if apply fails; a fresh plan must establish current state.

## First deployment prerequisites

An administrator must independently review and execute the bootstrap workstream. No setup or cloud mutation happens when tests run.

Configure these **public** repository environments: `foundation-plan`, `foundation-approve`, `foundation-apply`. Each must have exactly one required User reviewer `idejon`, `prevent_self_review=false`, administrator bypass disabled, and exactly one custom deployment policy `{name: main, type: branch}`. The verifier reads those rules through GitHub's REST API and fails closed if missing, unreadable or different. Protect `main` and require the credential-free check; solo development approval is not independent dual control. An administrator who can rewrite repository protections, workflows or Azure access remains trusted.

The OIDC/backend smoke has a separate `PLATFORM_BACKEND_SMOKE_ENABLED` repository variable; enabling it permits only the disposable backend smoke, not foundation plan/approval/apply. It still requires `BOOTSTRAP_RECEIPT_JSON` in the protected `foundation-plan` environment. Set `PLATFORM_DEPLOYMENT_ENABLED=true` only after the integration acceptance review. Each plan/apply environment supplies `BOOTSTRAP_RECEIPT_JSON` as an environment secret; the plan environment also supplies `FOUNDATION_TFVARS_JSON`. The latter follows `roots/foundation/variables.tf`. These values are runtime input and must not be committed. Bootstrap receipt schema v1 is produced by `platform-bootstrap`: it identifies Entra target, backend, distinct artifact containers, scoped managed identities and GitHub bindings. Backend must use `use_oidc=true` and `use_azuread_auth=true` with anonymous/shared-key access disabled. No service-principal password, PAT or storage key is used.

Use these identity boundaries from the bootstrap RBAC design:

| Identity | Intended use |
| --- | --- |
| `foundation_plan` | Public environment OIDC; target read/plan and state locking; create private plan artifacts |
| `approval_writer` | Public approval environment OIDC; read plans, create approval receipts; no infrastructure apply |
| `foundation_apply` | Public apply environment OIDC; approved infrastructure scope, state locking, read plans/approvals and create consumption claims; **no approval writes** |
| `private_executor` | Future private main-only OIDC; private target scope, read approvals, create consumption; **no approval writes** |

The consumption container must have a **Locked** Azure time-based immutability policy for at least one day. The executor independently reads its actual ARM policy and then makes a single Blob `PUT` with `If-None-Match: *`. A plain existence check or a writable/deletable ledger is insufficient. No local `verified:true` flag can enable replay protection. Artifact Blob permissions and immutable policy must be tested with the real scoped identities, including negative tests. The policy reader needs ARM read access at the storage account/container. Artifact retention must exceed the one-hour plan lifetime; retain sensitive artifact access and disposal controls from the bootstrap design.

`modules.lock.json` must contain verified real `vMAJOR.MINOR.PATCH` tags plus their exact 40-character commits in the five individual public module repositories. CI fetches only those tags, verifies their commits and checks them out as siblings of `platform-configs`, which preserves the foundation root's tested local module source paths. It refuses pre-existing sibling directories. The module source syntax remains local until the independent modules have actual releases; this is an explicit temporary deviation from remote tag sources. After release, changing module source form requires a tested reviewed change.

On first installation, omit `runner_bootstrap` or set it to `null`: Terraform creates K3s and private recovery without enrollment. After the administrator connects through WireGuard, approves private endpoint access and seeds the vault secret, a second reviewed saved-plan deployment updates the enrollment extension with an exact secret version and bundle; it must not replace the VM. `bootstrap_artifacts={account_name,container_name}` must match the receipt in both phases. A non-null `runner_bootstrap.config_json` must be serialized JSON matching the exact enrollment worker schema. The plan wrapper validates its identity/vault/GitHub/pool bindings, exact secret version, image digests and authenticated bundle URL/hash before Terraform runs. It contains identifiers/public configuration only, never the ARC App private key.

The foundation provider lockfile must contain Linux runner checksums as well as developer checksums. Terraform initialization uses `-lockfile=readonly`; missing platform hashes must fail rather than silently update source. Terraform CLI and module lock bytes are bound into the approved toolchain digest.

## Local verification

Run `python3 -m unittest discover -s tests -v`, `python3 -m py_compile scripts/*.py`, and `terraform fmt -check -recursive`. Provider-backed validation is separate from credential-free protocol tests. Tests cover digest/target/source/attempt substitution, stale commits, untrusted upstream events, TTL, immutable one-use claims, environment protections and public workflow boundaries. Tests use no cloud credentials.

The REST adapter uses Python's standard library with fixed Azure/GitHub endpoints. HTTP/process failures produce fixed public rejection output; response bodies and Terraform output are not echoed. Azure adapter permissions, actual OIDC environment subjects, backend locking, cloud log redaction and a real saved-plan apply remain acceptance work, not test claims.

## Private execution handoff

`platform-execution` is a separate **private** organization repository with a fixed manual trusted-main workflow. Its `alz-mgmt-dev` job is deliberately impossible to schedule in this draft. Do not enable it until a private environment root and plan producer exist, ARC bootstrap read revocation is independently proven, fixed administrator-written immutable enrollment evidence is verified, and real permission/replay tests pass. A dispatch is a request, never approval. Private Free repositories cannot substitute unavailable environment reviewer gates for the public approval broker.

References: [GitHub environment protections](https://docs.github.com/en/rest/deployments/environments), [HashiCorp AzureRM backend/OIDC](https://developer.hashicorp.com/terraform/language/backend/azurerm), [Azure Blob conditional PUT](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob), [Azure immutable storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview).
