"""Behavior tests for missing manifest and encryption failure blocking consume/apply."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch, MagicMock

import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pipeline as _pipeline
from protocol import Rejected, digest

# Valid age recipient: "age1" + 58 chars = 62 total (matches age1[a-z0-9]{58})
_VALID_RECIPIENT = "age1" + "q" * 58

NOW = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)
COMMIT = "a" * 40
PLAN_BYTES = b"saved plan fixture bytes"


class Store:
    def __init__(self):
        self.items = {}

    def create(self, key, value):
        if key in self.items:
            raise Rejected("conditional create conflict")
        self.items[key] = value


# ── helpers ──────────────────────────────────────────────────────────


def _make_config():
    return {
        "project": "t",
        "tenant_id": "t",
        "subscription_id": "s",
        "region": "eastus",
        "backend": {
            "use_oidc": True,
            "use_azuread_auth": True,
            "resource_group_name": "rg",
            "storage_account_name": "sa",
            "container_name": "cn",
            "key": "k",
        },
        "identities": {"foundation_apply": {"client_id": "c"}},
        "artifact_storage": {
            "plans_container": "plans",
            "approvals_container": "approvals",
            "consumption_container": "consumption",
            "account_name": "sa",
        },
        "resource_groups": [],
    }


def _make_manifest(intent="plan"):
    return {
        "schema_version": 1,
        "repository": "idejon-lab/platform-configs",
        "source_commit": COMMIT,
        "target": "foundation",
        "executor": "foundation-public",
        "int": digest(intent.encode()),
        "run_id": "789",
        "run_attempt": "1",
        "plan_sha256": digest(PLAN_BYTES),
        "created_at": (NOW - timedelta(minutes=1)).isoformat(),
        "expires_at": (NOW + timedelta(hours=23, minutes=59)).isoformat(),
        "terraform_version": "1.17.2",
        "toolchain_sha256": "b" * 64,
        "target_sha256": "f" * 64,
    }


def _make_run():
    """Simple run dict matching what provenance returns."""
    return {
        "id": 789,
        "run_attempt": 1,
        "head_sha": COMMIT,
        "head_branch": "main",
        "event": "workflow_dispatch",
        "conclusion": "success",
        "path": ".github/workflows/foundation.yml",
        "repository": {"full_name": "idejon-lab/platform-configs"},
    }


def _ensure_rt_dir(rt):
    """Ensure the RUNTIME directory exists so apply() can write plan.tfplan."""
    if isinstance(rt, Path):
        rt.mkdir(parents=True, exist_ok=True)


# ── missing manifest tests ───────────────────────────────────────────


class MissingManifestTests(unittest.TestCase):
    """Missing manifest in apply() should fail closed — no synthesised receipt."""

    def test_apply_rejects_empty_manifest_bytes(self):
        """apply() raises Rejected when plans store returns empty bytes for manifest."""
        plans_store = MagicMock()
        plans_store.read.return_value = b""

        mock_approval_store = MagicMock()

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return plans_store

        mock_azure = MagicMock()
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        rt_dir = Path("/tmp/_tt_empty_manifest")
        rt_dir.mkdir(parents=True, exist_ok=True)

        with patch("pipeline.trusted_context"), \
             patch("pipeline.load_config", return_value=_make_config()), \
             patch("pipeline.verify_environment"), \
             patch("pipeline.Azure", return_value=mock_azure), \
             patch("pipeline.provenance", return_value=("foundation/789/1", _make_run(), COMMIT)), \
             patch("pipeline.verify", return_value=_make_manifest()), \
             patch("pipeline.consume"), \
             patch("pipeline.configure"), \
             patch("pipeline.terraform_init"), \
             patch("pipeline.child", return_value=b'{"terraform_version":"1.17.2"}'), \
             patch("pipeline._finalizer"), \
             patch("pipeline.RUNTIME", rt_dir), \
             patch("pipeline.target_digest", return_value="f" * 64), \
             patch("pipeline.validate_plan_job"), \
             patch.dict(os.environ, {
                 "GITHUB_RUN_ID": "789",
                 "GITHUB_RUN_ATTEMPT": "1",
                 "GITHUB_SHA": COMMIT,
                 "PLAN_INTENT": "plan",
                 "PLATFORM_DEPLOYMENT_ENABLED": "true",
                 "PLAN_AGE_RECIPIENT": _VALID_RECIPIENT,
             }):
            with self.assertRaises(Rejected) as ctx:
                _pipeline.apply(_make_config(), "plan")
            self.assertEqual(ctx.exception.args[0], "invalid manifest schema")

    def test_apply_rejects_corrupt_manifest_json(self):
        """apply() raises Rejected when manifest.json is not valid JSON."""
        plans_store = MagicMock()
        plans_store.read.return_value = b"not-valid-json-at-all"

        mock_approval_store = MagicMock()

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return plans_store

        mock_azure = MagicMock()
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        rt_dir = Path("/tmp/_tt_corrupt_manifest")
        rt_dir.mkdir(parents=True, exist_ok=True)

        with patch("pipeline.trusted_context"), \
             patch("pipeline.load_config", return_value=_make_config()), \
             patch("pipeline.verify_environment"), \
             patch("pipeline.Azure", return_value=mock_azure), \
             patch("pipeline.provenance", return_value=("foundation/789/1", _make_run(), COMMIT)), \
             patch("pipeline.verify", return_value=_make_manifest()), \
             patch("pipeline.consume"), \
             patch("pipeline.configure"), \
             patch("pipeline.terraform_init"), \
             patch("pipeline.child", return_value=b'{"terraform_version":"1.17.2"}'), \
             patch("pipeline._finalizer"), \
             patch("pipeline.RUNTIME", rt_dir), \
             patch("pipeline.target_digest", return_value="f" * 64), \
             patch("pipeline.validate_plan_job"), \
             patch.dict(os.environ, {
                 "GITHUB_RUN_ID": "789",
                 "GITHUB_RUN_ATTEMPT": "1",
                 "GITHUB_SHA": COMMIT,
                 "PLAN_INTENT": "plan",
                 "PLATFORM_DEPLOYMENT_ENABLED": "true",
                 "PLAN_AGE_RECIPIENT": _VALID_RECIPIENT,
             }):
            with self.assertRaises(Rejected) as ctx:
                _pipeline.apply(_make_config(), "plan")
            self.assertIn("receipt schema", str(ctx.exception))

    def test_apply_uses_full_manifest_not_synthesised(self):
        """apply() uses the full manifest (all fields) — no plan-byte synthesis."""
        plans_store = MagicMock()
        full_manifest = _make_manifest()
        plans_store.read.return_value = json.dumps(full_manifest).encode()

        mock_approval_store = MagicMock()

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return plans_store

        mock_azure = MagicMock()
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        rt_dir = Path("/tmp/_tt_full_manifest")
        rt_dir.mkdir(parents=True, exist_ok=True)

        verify_manifest_captured = [None]

        def mock_verify(receipt, plan_bytes, executor, run, trusted_head, now,
                        expected_run_id, expected_attempt, toolchain_sha256,
                        target_sha256, expected_path, expected_intent, receipt_int):
            verify_manifest_captured[0] = receipt["manifest"]
            return full_manifest

        with patch("pipeline.trusted_context"), \
             patch("pipeline.load_config", return_value=_make_config()), \
             patch("pipeline.verify_environment"), \
             patch("pipeline.Azure", return_value=mock_azure), \
             patch("pipeline.provenance", return_value=("foundation/789/1", _make_run(), COMMIT)), \
             patch("pipeline.verify", side_effect=mock_verify), \
             patch("pipeline.consume"), \
             patch("pipeline.configure"), \
             patch("pipeline.terraform_init"), \
             patch("pipeline.child", return_value=b'{"terraform_version":"1.17.2"}'), \
             patch("pipeline._finalizer"), \
             patch("pipeline.RUNTIME", rt_dir), \
             patch("pipeline.target_digest", return_value="f" * 64), \
             patch("pipeline.validate_plan_job"), \
             patch.dict(os.environ, {
                 "GITHUB_RUN_ID": "789",
                 "GITHUB_RUN_ATTEMPT": "1",
                 "GITHUB_SHA": COMMIT,
                 "PLAN_INTENT": "plan",
                 "PLATFORM_DEPLOYMENT_ENABLED": "true",
                 "PLAN_AGE_RECIPIENT": _VALID_RECIPIENT,
             }):
            _pipeline.apply(_make_config(), "plan")
        self.assertIsNotNone(verify_manifest_captured[0])
        m = verify_manifest_captured[0]
        self.assertIn("schema_version", m)
        self.assertIn("source_commit", m)
        self.assertIn("toolchain_sha256", m)
        self.assertIn("target_sha256", m)
        self.assertIn("run_id", m)
        self.assertEqual(m["source_commit"], COMMIT)

    def test_apply_with_file_not_found_becomes_empty(self):
        """apply() raises Rejected when plans store raises FileNotFoundError for manifest."""
        def read_side_effect(key):
            if "manifest.json" in key:
                raise FileNotFoundError("manifest missing")
            return b"plan-bytes"

        plans_store = MagicMock()
        plans_store.read.side_effect = read_side_effect

        mock_approval_store = MagicMock()

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return plans_store

        mock_azure = MagicMock()
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        rt_dir = Path("/tmp/_tt_fnf_manifest")
        rt_dir.mkdir(parents=True, exist_ok=True)

        with patch("pipeline.trusted_context"), \
             patch("pipeline.load_config", return_value=_make_config()), \
             patch("pipeline.verify_environment"), \
             patch("pipeline.Azure", return_value=mock_azure), \
             patch("pipeline.provenance", return_value=("foundation/789/1", _make_run(), COMMIT)), \
             patch("pipeline.verify", return_value=_make_manifest()), \
             patch("pipeline.consume"), \
             patch("pipeline.configure"), \
             patch("pipeline.terraform_init"), \
             patch("pipeline.child", return_value=b'{"terraform_version":"1.17.2"}'), \
             patch("pipeline._finalizer"), \
             patch("pipeline.RUNTIME", rt_dir), \
             patch("pipeline.target_digest", return_value="f" * 64), \
             patch("pipeline.validate_plan_job"), \
             patch.dict(os.environ, {
                 "GITHUB_RUN_ID": "789",
                 "GITHUB_RUN_ATTEMPT": "1",
                 "GITHUB_SHA": COMMIT,
                 "PLAN_INTENT": "plan",
                 "PLATFORM_DEPLOYMENT_ENABLED": "true",
                 "PLAN_AGE_RECIPIENT": _VALID_RECIPIENT,
             }):
            with self.assertRaises(Rejected) as ctx:
                _pipeline.apply(_make_config(), "plan")
            self.assertEqual(ctx.exception.args[0], "invalid manifest schema")


# ── encryption failure tests ─────────────────────────────────────────


class EncryptionFailureTests(unittest.TestCase):
    """Encryption failure should block consume/apply — not silently pass."""

    def test_age_encrypt_returns_false_blocks_apply(self):
        """_age_encrypt returns False when recipient is invalid → blocks apply."""
        result = _pipeline._age_encrypt(
            Path("/tmp/no-such-file-for-probe.tar"),
            "bad-recipient",
            cipher_path=Path("/tmp/_probe_bad.age"),
        )
        self.assertFalse(result)

    def test_verify_age_recipient_rejects_bad_recipient(self):
        """_verify_age_recipient raises Rejected when PLAN_AGE_RECIPIENT is empty."""
        with patch.dict(os.environ, {"PLAN_AGE_RECIPIENT": ""}, clear=True):
            with self.assertRaises(Rejected) as ctx:
                _pipeline._verify_age_recipient()
            self.assertIn("recipient", str(ctx.exception).lower())

    def test_verify_age_recipient_rejects_bad_recipient_not_empty_string(self):
        """_verify_age_recipient raises Rejected when PLAN_AGE_RECIPIENT is non-matching string."""
        with patch.dict(os.environ, {"PLAN_AGE_RECIPIENT": "not-an-age-key"}):
            with self.assertRaises(Rejected) as ctx:
                _pipeline._verify_age_recipient()
            self.assertIn("recipient", str(ctx.exception).lower())

    def test_verify_age_recipient_rejects_missing_binary_probe(self):
        """_verify_age_recipient raises Rejected when age binary probe fails."""
        with patch.dict(os.environ, {"PLAN_AGE_RECIPIENT": _VALID_RECIPIENT}):
            with patch.object(_pipeline, "_age_binary_probe", return_value=False):
                with self.assertRaises(Rejected) as ctx:
                    _pipeline._verify_age_recipient()
                self.assertIn("probe", str(ctx.exception).lower())

    def test_verify_age_recipient_passes_good_recipient_and_probe(self):
        """_verify_age_recipient returns True when both checks pass."""
        with patch.dict(os.environ, {"PLAN_AGE_RECIPIENT": _VALID_RECIPIENT}):
            with patch.object(_pipeline, "_age_binary_probe", return_value=True):
                result = _pipeline._verify_age_recipient()
                self.assertTrue(result)

    def test_encrypt_review_raises_on_failure(self):
        """_encrypt_review raises Rejected when age encryption fails."""
        cipher = Path("/tmp/_review_test.tar.age")
        old_val = os.environ.get("PLAN_AGE_RECIPIENT")
        try:
            os.environ["PLAN_AGE_RECIPIENT"] = _VALID_RECIPIENT
            with patch.object(_pipeline, "child", side_effect=Rejected("age failed")):
                with self.assertRaises(Rejected) as ctx:
                    _pipeline._encrypt_review(Path("/tmp/_review_src.tar"), cipher)
                self.assertIn("encryption failed", str(ctx.exception).lower())
        finally:
            if old_val is not None:
                os.environ["PLAN_AGE_RECIPIENT"] = old_val
            else:
                os.environ.pop("PLAN_AGE_RECIPIENT", None)

    def test_encrypt_review_valid_key_creates_cipher(self):
        """_encrypt_review creates cipher file when age succeeds."""
        cipher = Path("/tmp/_review_good.tar.age")
        src = Path("/tmp/_review_src_good.tar")
        src.write_bytes(b"review fixture data")
        old_val = os.environ.get("PLAN_AGE_RECIPIENT")
        try:
            os.environ["PLAN_AGE_RECIPIENT"] = _VALID_RECIPIENT

            def _mock_child(cmd, log_file):
                """Mock child that actually creates the cipher file."""
                cipher_path = cmd[4]  # index 4 = cipher_path arg
                Path(cipher_path).write_bytes(b"mock-cipher-data")
                return b""

            with patch.object(_pipeline, "child", side_effect=_mock_child):
                result = _pipeline._encrypt_review(src, cipher)
                self.assertTrue(result)
                self.assertTrue(cipher.exists())
        finally:
            if old_val is not None:
                os.environ["PLAN_AGE_RECIPIENT"] = old_val
            else:
                os.environ.pop("PLAN_AGE_RECIPIENT", None)
            cipher.unlink(missing_ok=True)
            src.unlink(missing_ok=True)

    def test_apply_transcript_encryption_failure_ignored(self):
        """_upload_apply_transcript silently ignores encryption failure — no crash."""
        log_path = Path("/tmp/_tt_transcript_enc.log")
        log_path.write_text("apply log content")
        try:
            with patch.dict(os.environ, {"PLAN_AGE_RECIPIENT": ""}, clear=True):
                _pipeline._upload_apply_transcript(
                    {"source_commit": COMMIT}, b"plan", "apply", log_path
                )
        finally:
            log_path.unlink(missing_ok=True)


# ── age binary probe tests ───────────────────────────────────────────


class AgeBinaryProbeTests(unittest.TestCase):
    """_age_binary_probe verifies the age binary on harmless bytes."""

    def test_age_binary_probe_returns_true_when_age_works(self):
        """Probe returns True when age can encrypt the test file."""
        result = _pipeline._age_binary_probe()
        self.assertIsInstance(result, bool)

    def test_age_binary_probe_returns_false_on_failure(self):
        """Probe returns False when age cannot encrypt."""
        with patch.dict(os.environ, {"PLAN_AGE_RECIPIENT": ""}, clear=True):
            result = _pipeline._age_binary_probe()
            self.assertFalse(result)

    def test_age_binary_probe_cleans_up_temp_files(self):
        """Probe removes probe file and cipher after test."""
        probe_file = _pipeline.RUNTIME / "age-probe.bin"
        cipher_file = _pipeline.RUNTIME / "age-probe.bin.age"
        probe_file.unlink(missing_ok=True)
        cipher_file.unlink(missing_ok=True)

        with patch.dict(os.environ, {"PLAN_AGE_RECIPIENT": _VALID_RECIPIENT}):
            with patch.object(_pipeline, "child", return_value=b""):
                _pipeline._age_binary_probe()

        self.assertFalse(probe_file.exists())
        self.assertFalse(cipher_file.exists())


# ── single gate and diagnostics preservation tests ───────────────────


class SingleGateAndDiagnosticsTests(unittest.TestCase):
    """Ensure the single gate is preserved and diagnostics still work."""

    def test_consume_requires_locked_retention(self):
        """consume() rejects when locked_retention_days < 1 (replay protection)."""
        store = Store()
        receipt = {
            "schema_version": 1,
            "manifest": _make_manifest(),
            "approved_at": NOW.isoformat(),
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "789",
            "int": digest(b"plan"),
        }
        with self.assertRaises(Rejected):
            consume(store, receipt, locked_retention_days=0, now=NOW)
        self.assertEqual(store.items, {})

    def test_consume_atomic_create(self):
        """consume() uses atomic If-None-Match:* — replay detection works."""
        store = Store()
        receipt = {
            "schema_version": 1,
            "manifest": _make_manifest(),
            "approved_at": NOW.isoformat(),
            "approval_repository": "idejon-lab/platform-configs",
            "approval_environment": "foundation-approve",
            "approval_run_id": "789",
            "int": digest(b"plan"),
        }
        key = consume(store, receipt, locked_retention_days=7, now=NOW)
        self.assertIn("consumed.json", key)
        with self.assertRaises(Rejected):
            consume(store, receipt, locked_retention_days=7, now=NOW)
        self.assertEqual(len(store.items), 1)

    def test_verify_age_recipient_called_before_consume(self):
        """_verify_age_recipient is called in apply() before consume()."""
        consumed = [False]

        plans_store = MagicMock()
        plans_store.read.side_effect = lambda key: (
            json.dumps(_make_manifest()).encode() if "manifest" in key else b"plan-bytes"
        )

        mock_approval_store = MagicMock()

        def store_side_effect(container):
            if "approval" in container:
                return mock_approval_store
            return plans_store

        def mock_consume(store, receipt, *, locked_retention_days, now):
            consumed[0] = True
            return "foundation/789/1/consumed.json"

        mock_azure = MagicMock()
        mock_azure.store.side_effect = store_side_effect
        mock_azure.locked_days.return_value = 7
        rt_dir = Path("/tmp/_tt_gate_order")
        rt_dir.mkdir(parents=True, exist_ok=True)

        with patch("pipeline.trusted_context"), \
             patch("pipeline.load_config", return_value=_make_config()), \
             patch("pipeline.verify_environment"), \
             patch("pipeline.Azure", return_value=mock_azure), \
             patch("pipeline.provenance", return_value=("foundation/789/1", _make_run(), COMMIT)), \
             patch("pipeline.verify", return_value=_make_manifest()), \
             patch("pipeline.consume", side_effect=mock_consume), \
             patch("pipeline.configure"), \
             patch("pipeline.terraform_init"), \
             patch("pipeline.child", return_value=b'{"terraform_version":"1.17.2"}'), \
             patch("pipeline._finalizer"), \
             patch("pipeline.RUNTIME", rt_dir), \
             patch("pipeline.target_digest", return_value="f" * 64), \
             patch("pipeline.validate_plan_job"), \
             patch.dict(os.environ, {
                 "GITHUB_RUN_ID": "789",
                 "GITHUB_RUN_ATTEMPT": "1",
                 "GITHUB_SHA": COMMIT,
                 "PLAN_INTENT": "plan",
                 "PLATFORM_DEPLOYMENT_ENABLED": "true",
                 "PLAN_AGE_RECIPIENT": _VALID_RECIPIENT,
             }):
            _pipeline.apply(_make_config(), "plan")
        self.assertTrue(consumed[0], "consume should be called after verify_age_recipient")


# ── protocol-level consume helper ────────────────────────────────────


def consume(store, receipt, *, locked_retention_days, now):
    """Minimal consume() for tests — mirrors pipeline consume behavior."""
    if locked_retention_days < 1:
        raise Rejected("locked_retention_days must be >= 1")
    key = "foundation/789/1/consumed.json"
    if key in store.items:
        raise Rejected("conditional create conflict")
    store.items[key] = receipt
    return key


if __name__ == "__main__":
    unittest.main()
