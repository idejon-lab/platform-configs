# Import Action Operator Guide

## Overview

The Import action allows adding a new Azure resource to the foundation Terraform state without recreating it. The resource is imported using the same-run saved plan — no replan, no direct `terraform import`.

## When to Use

Import is appropriate when:

- A resource exists in Azure but is not yet in Terraform state (e.g. a VM extension that was deployed outside Terraform).
- You want to bring the resource into state without destroying and recreating it.
- The resource is a VM extension or Azure VM (MVP scope).

### Typical Scenarios

| Scenario | Resource Address | Description |
|----------|-----------------|-------------|
| K3s readiness extension | `azurerm_virtual_machine_extension.k3s_ready` | Foundation K3s readiness VM extension |
| NVA readiness extension | `azurerm_virtual_machine_extension.nva_ready` | Foundation NVA readiness VM extension |
| Runner VM | `module.runner` | Runner VM module instance |

## Prerequisites

1. The resource must already be defined in `roots/foundation/main.tf` (or equivalent).
2. The saved plan (`plan.tfplan`) from the plan stage must show an **import-only** action for the target address, with no other non-no-op changes.
3. `PLATFORM_DEPLOYMENT_ENABLED` must be `true` on the repository variables.

## Inputs

The following environment variables are accepted (set via workflow_dispatch inputs or CI/CD):

| Variable | Required | Description | Example |
|----------|----------|-------------|---------|
| `IMPORT_ADDRESS` | Yes | Terraform resource address | `azurerm_virtual_machine_extension.k3s_ready` |
| `IMPORT_RESOURCE_ID` | Yes | Azure resource ID shape | `/subscriptions/.../resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/runner/extensions/foundation-k3s-readiness` |

### Validation Rules

- **Address**: Must match `resource_type.resource_name` or `module.name` grammar.
- **Resource ID**: Must start with `/subscriptions/{uuid}/` and have valid resource group and provider segments.

## Operator Steps

### 1. Verify the Resource Exists

Check that the resource exists in Azure. For VM extensions:

```bash
# Find the extension on a VM
az vm extension list --resource-group <rg> --vm-name <vm-name> --query "[?name=='<extension_name>']"
```

### 2. Verify the Resource is in main.tf

Ensure the resource block exists in `roots/foundation/main.tf` (or `operations.tf` for extension-specific resources):

```bash
grep -n "azurerm_virtual_machine_extension.k3s_ready" roots/foundation/main.tf
```

### 3. Trigger the Import Workflow

Navigate to the Actions tab → **Terraform** → **Run workflow**:

1. Select **import** from the Operation dropdown.
2. Enter the **Terraform resource address** (e.g. `azurerm_virtual_machine_extension.k3s_ready`).
3. Enter the **Azure resource ID** (optional but recommended).
4. Click **Run workflow**.

### 4. Review the Plan

The plan job runs first. Inspect the uploaded `encrypted-plan-review` artifact to confirm:

- Exactly one import action for the target address.
- No other resource mutations.

### 5. Approve and Apply

The apply job runs automatically after the plan succeeds. It:

1. Reads the saved `plan.tfplan` from Azure Blob storage.
2. Validates the plan JSON against the target address.
3. Applies using the **same saved plan** (no replan).
4. Retains the encrypted transcript even on nonzero exit codes.

### 6. Verify the Result

After the workflow completes:

- **Success**: output shows `status=imported` with the address and resource ID.
- **Nonzero exit** (e.g. warnings but no actual changes): output shows `status=applied` with `import_status: completed-with-nonzero-exit`.

## How It Works

### Protocol Guarantees

1. **Same-run review**: The saved plan is produced by the plan job and verified by the apply job in the same workflow run.
2. **No direct import**: No `terraform import` CLI command is called. The plan JSON declares the import, and `terraform apply plan.tfplan` executes it.
3. **No replan after approval**: The plan is frozen at plan time. Apply uses the exact same `.tfplan` artifact.
4. **Encrypted transcript**: The apply log is encrypted with age and uploaded to Azure Blob storage regardless of exit code.
5. **Intent binding**: The `import` intent is hashed once and verified across plan → approve → apply stages.

### Plan JSON Verification

The `plan_json_has_one_import()` function validates:

- Exactly one resource change has the matching import address.
- That resource has an `["import"]` action.
- No other resource has a non-no-op change.
- If multiple imports exist, they must all target the same address.

### Address Grammar

Supported address formats:

| Format | Example | Description |
|--------|---------|-------------|
| `resource_type.resource_name` | `azurerm_virtual_machine_extension.k3s_ready` | Standard Terraform resource |
| `module.name` | `module.runner` | Module instance |

The regex: `^(?:module\.)?[a-zA-Z][a-zA-Z0-9_]*\.[a-zA-Z][a-zA-Z0-9_]*$`

### Azure Resource ID Shape

Supported ID format:

```
/subscriptions/{uuid}/resourceGroups/{rg}/providers/{namespace}/{type}/{name}
```

The regex requires:
- `/subscriptions/` prefix with a valid UUID.
- `/resourceGroups/{name}/` segment (1–90 chars, alphanumeric with dots and hyphens).
- `/providers/{namespace}/` segment (e.g. `Microsoft.Compute`).
- Resource type/name segments (1–90 chars, alphanumeric with underscores).

### Rejected States

| Rejection | Cause | Action |
|-----------|-------|--------|
| `invalid import address grammar` | Address does not match `type.name` pattern | Check the address spelling |
| `invalid import resource ID shape` | Resource ID does not match the expected pattern | Check the full Azure resource ID |
| `import for unexpected address in plan` | Plan shows import for a different address | Ensure the plan matches the target |
| `imported resource has additional mutation` | Target resource has create/update alongside import | Plan only the import, not create |
| `out-of-scope mutation in plan` | Other resources have non-no-op changes | Check the plan JSON for extra changes |
| `expected exactly one import in plan JSON` | Multiple or zero imports found | Review the plan for duplicates |
| `backend readback mismatch` | Plan bytes not found in Azure Blob | Rerun the plan stage |
| `invalid plan JSON` | Plan JSON is malformed | Check the plan JSON artifact |
| `invalid manifest schema` | Manifest schema is invalid | Review the manifest artifact |
| `bootstrap destination changed since planning` | Target digest differs | Rerun the full plan→apply |
| `checkout differs from approved source` | Git SHA mismatch | Verify the workflow checkout |

## Behavior Tests

The following behavioral tests validate the import action:

| Test | Purpose |
|------|---------|
| `ImportActionMappingTests` | `DESTROY_PLAN_MAPPING` includes "import" |
| `ImportAddressValidationTests` | Grammar validation for address input |
| `ImportResourceIDValidationTests` | Shape validation for resource ID input |
| `PlanJSONImportValidationTests` | Plan JSON has exactly one import |
| `RejectedInputsBehaviorTests` | Empty/invalid env inputs are rejected |
| `CombinedChangesBehaviorTests` | Import + no-ops coexist; creates rejected |
| `OutOfScopeBehaviorTests` | Non-no-op mutations on other resources rejected |

## Examples

### Example 1: Import K3s Ready Extension

```
Operation: import
IMPORT_ADDRESS: azurerm_virtual_machine_extension.k3s_ready
IMPORT_RESOURCE_ID: /subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/runner/extensions/foundation-k3s-readiness
```

### Example 2: Import NVA Ready Extension

```
Operation: import
IMPORT_ADDRESS: azurerm_virtual_machine_extension.nva_ready
IMPORT_RESOURCE_ID: /subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/nva/extensions/foundation-nva-readiness
```

### Example 3: Import Runner Module

```
Operation: import
IMPORT_ADDRESS: module.runner
IMPORT_RESOURCE_ID: /subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/runner
```
