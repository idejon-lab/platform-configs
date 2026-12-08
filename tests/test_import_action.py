"""Behavioral tests for the new Import action."""
import json
import os
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protocol import Rejected, digest
from pipeline import (
    DESTROY_PLAN_MAPPING,
    IMPORT_ADDRESS_PATTERN,
    IMPORT_RESOURCE_ID_PATTERN,
    validate_import_address,
    validate_import_resource_id,
    plan_json_has_one_import,
)

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)

# ── helpers ──────────────────────────────────────────────────────────


def _make_config():
    return {
        "project": "t",
        "tenant_id": "tenant-id",
        "client_id": "client-id",
        "client_secret": "client-secret",
        "subscription_id": "subscription-id",
        "environment": "foundation",
        "workspace": "foundation",
        "resource_group": {"name": "rg-foundation"},
        "bootstrap_artifacts": {"account_name": "fixtureaccount", "container_name": "tfstate"},
        "artifact_storage": {
            "account_name": "fixtureaccount",
            "plans_container": "plans",
            "approvals_container": "approvals",
            "consumption_container": "consumption",
            "bootstrap_artifacts_container": "bootstrap",
        },
    }


# ── tests ────────────────────────────────────────────────────────────


class ImportActionMappingTests(unittest.TestCase):
    """Verify DESTROY_PLAN_MAPPING includes 'import'."""

    def test_import_in_mapping(self):
        self.assertIn("import", DESTROY_PLAN_MAPPING)

    def test_import_intent_is_import(self):
        self.assertEqual(DESTROY_PLAN_MAPPING["import"], "import")

    def test_import_does_not_break_other_mappings(self):
        self.assertEqual(DESTROY_PLAN_MAPPING["plan"], "plan")
        self.assertEqual(DESTROY_PLAN_MAPPING["apply"], "plan")
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-plan"], "destroy-plan")
        self.assertEqual(DESTROY_PLAN_MAPPING["destroy-apply"], "destroy-plan")


class ImportAddressValidationTests(unittest.TestCase):
    """Test validate_import_address() grammar validation."""

    def test_valid_simple_address(self):
        result = validate_import_address("azurerm_virtual_machine_extension.k3s_ready")
        self.assertEqual(result, "azurerm_virtual_machine_extension.k3s_ready")

    def test_valid_module_address(self):
        result = validate_import_address("module.runner")
        self.assertEqual(result, "module.runner")

    def test_valid_simple_name(self):
        result = validate_import_address("azurerm_storage_account.data")
        self.assertEqual(result, "azurerm_storage_account.data")

    def test_valid_azure_vm_resource(self):
        result = validate_import_address("azurerm_virtual_machine.nva")
        self.assertEqual(result, "azurerm_virtual_machine.nva")

    def test_empty_string_rejected(self):
        with self.assertRaises(Rejected) as ctx:
            validate_import_address("")
        self.assertIn("address", str(ctx.exception).lower())

    def test_none_rejected(self):
        with self.assertRaises(Rejected) as ctx:
            validate_import_address(None)
        self.assertIn("address", str(ctx.exception).lower())

    def test_invalid_no_dot(self):
        with self.assertRaises(Rejected) as ctx:
            validate_import_address("noDotHere")
        self.assertIn("address", str(ctx.exception).lower())

    def test_invalid_starts_with_number(self):
        with self.assertRaises(Rejected):
            validate_import_address("1resource.data")

    def test_invalid_leading_dot(self):
        with self.assertRaises(Rejected):
            validate_import_address(".bad.address")

    def test_pattern_allows_underscores(self):
        self.assertTrue(IMPORT_ADDRESS_PATTERN.fullmatch("a_b.c_d"))

    def test_pattern_allows_dots_in_type(self):
        # e.g. azurerm_cognitive_account.foo
        self.assertTrue(IMPORT_ADDRESS_PATTERN.fullmatch("azurerm_cognitive_account.foo"))


class ImportResourceIDValidationTests(unittest.TestCase):
    """Test validate_import_resource_id() shape validation."""

    def test_valid_foundation_subscription_id(self):
        rid = "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/nva"
        result = validate_import_resource_id(rid)
        self.assertEqual(result, rid)

    def test_valid_with_nested_type(self):
        rid = "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/rg-foundation/providers/Microsoft.Compute/virtualMachines/nva/extensions/extension_name"
        result = validate_import_resource_id(rid)
        self.assertEqual(result, rid)

    def test_empty_string_rejected(self):
        with self.assertRaises(Rejected) as ctx:
            validate_import_resource_id("")
        self.assertIn("resource id", str(ctx.exception).lower())

    def test_none_rejected(self):
        with self.assertRaises(Rejected):
            validate_import_resource_id(None)

    def test_invalid_missing_subscriptions_prefix(self):
        with self.assertRaises(Rejected):
            validate_import_resource_id("/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/nva")

    def test_invalid_no_dashes_in_uuid(self):
        # Must have dashes in the subscription UUID
        with self.assertRaises(Rejected):
            validate_import_resource_id("/subscriptions/12345678123412341234123456789abc/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/nva")


class PlanJSONImportValidationTests(unittest.TestCase):
    """Test plan_json_has_one_import() verifies exactly one import."""

    def test_empty_changes_valid(self):
        # No changes at all is valid for a pure import
        self.assertTrue(plan_json_has_one_import({"resource_changes": []}, "azurerm_storage_account.foo"))

    def test_single_matching_import(self):
        changes = [
            {
                "address": "azurerm_virtual_machine_extension.k3s_ready",
                "change": {"actions": ["import"]},
            }
        ]
        self.assertTrue(plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready"))

    def test_single_import_with_noop_resources(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_resource_group.example", "change": {"actions": []}},
            {"address": "azurerm_public_ip.extra", "change": {"actions": ["no-op"]}},
        ]
        self.assertTrue(plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready"))

    def test_no_import_in_changes_rejected(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["create"]}},
        ]
        with self.assertRaises(Rejected):
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")

    def test_import_for_wrong_address_rejected(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.nva_ready", "change": {"actions": ["import"]}},
        ]
        with self.assertRaises(Rejected) as ctx:
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")
        self.assertIn("unexpected address", str(ctx.exception).lower())

    def test_imported_resource_with_mutation_rejected(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["create"]}},
        ]
        with self.assertRaises(Rejected) as ctx:
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")
        self.assertIn("additional mutation", str(ctx.exception).lower())

    def test_out_of_scope_mutation_rejected(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_resource_group.extra", "change": {"actions": ["create"]}},
        ]
        with self.assertRaises(Rejected) as ctx:
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")
        self.assertIn("out-of-scope", str(ctx.exception).lower())

    def test_double_import_rejected(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
        ]
        with self.assertRaises(Rejected) as ctx:
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")
        self.assertIn("exactly one", str(ctx.exception).lower())


class RejectedInputsBehaviorTests(unittest.TestCase):
    """Test rejected inputs: missing env, bad env values."""

    def test_empty_import_address_rejected(self):
        # Simulate empty IMPORT_ADDRESS env
        with patch.dict(os.environ, {"IMPORT_ADDRESS": "", "IMPORT_RESOURCE_ID": "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/nva"}):
            with self.assertRaises(Rejected):
                validate_import_address(os.environ.get("IMPORT_ADDRESS", ""))

    def test_empty_import_resource_id_rejected(self):
        with patch.dict(os.environ, {"IMPORT_ADDRESS": "azurerm_virtual_machine_extension.k3s_ready", "IMPORT_RESOURCE_ID": ""}):
            with self.assertRaises(Rejected):
                validate_import_resource_id(os.environ.get("IMPORT_RESOURCE_ID", ""))

    def test_both_empty_rejected(self):
        with patch.dict(os.environ, {"IMPORT_ADDRESS": "", "IMPORT_RESOURCE_ID": ""}):
            with self.assertRaises(Rejected):
                validate_import_address(os.environ.get("IMPORT_ADDRESS", ""))
            with self.assertRaises(Rejected):
                validate_import_resource_id(os.environ.get("IMPORT_RESOURCE_ID", ""))


class CombinedChangesBehaviorTests(unittest.TestCase):
    """Test combined changes: import + no-ops, no import but non-imports."""

    def test_import_plus_multiple_noops(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_resource_group.rg", "change": {"actions": []}},
            {"address": "azurerm_public_ip.pip", "change": {"actions": ["no-op"]}},
            {"address": "azurerm_network_interface.nic", "change": {"actions": ["no-op"]}},
        ]
        self.assertTrue(plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready"))

    def test_import_with_create_on_different_resource(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_resource_group.new", "change": {"actions": ["create"]}},
        ]
        with self.assertRaises(Rejected):
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")

    def test_destroy_action_counts_as_mutation(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_storage_account.old", "change": {"actions": ["delete"]}},
        ]
        with self.assertRaises(Rejected):
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")

    def test_no_change_is_same_as_noop(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_resource_group.rg", "change": {"actions": []}},
        ]
        self.assertTrue(plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready"))


class OutOfScopeBehaviorTests(unittest.TestCase):
    """Test out-of-scope scenarios for import."""

    def test_multiple_out_of_scope_rejected(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_resource_group.rg", "change": {"actions": ["create"]}},
            {"address": "azurerm_public_ip.pip", "change": {"actions": ["update"]}},
        ]
        with self.assertRaises(Rejected):
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")

    def test_only_import_resource_present(self):
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
        ]
        self.assertTrue(plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready"))

    def test_multiple_imports_same_address_rejected(self):
        """Edge case: duplicate import for same address."""
        changes = [
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
            {"address": "azurerm_virtual_machine_extension.k3s_ready", "change": {"actions": ["import"]}},
        ]
        with self.assertRaises(Rejected):
            plan_json_has_one_import({"resource_changes": changes}, "azurerm_virtual_machine_extension.k3s_ready")


if __name__ == "__main__":
    unittest.main()
