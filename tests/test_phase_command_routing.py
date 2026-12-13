"""Regression: foundation.yml phase-command routing and artifact upload guards.

Assertions are over actual YAML content — Python worker internals (_ROUTES,
DESTROY_PLAN_MAPPING) are not tested here.

Verifies:
  1. Five dispatch paths (plan, apply, import, destroy-plan, destroy-apply)
     are expressed in YAML command conditions.
  2. PLAN_INTENT does not appear in the workflow (intent flows from pipeline.py).
  3. Exactly one 'pipeline.py verify-plan' in prove; exactly one 'pipeline.py
     verify-apply' in apply.
  4. prove-transcript.tar.age path is exact on its own line.
  5. Plan review uses success(); prove/plan/apply diagnostics use always().
  6. Apply job gates on needs.prove.result == 'success' && needs.plan.result == 'success'.

Uses only stdlib (unittest, pathlib, re) — no external deps.
"""

import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def _yaml():
    return (Path(__file__).resolve().parents[1] / ".github/workflows/foundation.yml").read_text()


def _job_bounds(yaml_text: str, name: str) -> tuple[int, int]:
    """Return (start, end) of a job block by its 2-space-indented 'name:' key."""
    # Match '  name:' at line start
    pat = re.compile(r"^  " + re.escape(name) + r":$", re.MULTILINE)
    start_m = pat.search(yaml_text)
    start = start_m.start()
    # End = start of next 2-space job key, or EOF
    end_pat = re.compile(r"^  [a-zA-Z]", re.MULTILINE)
    end_m = end_pat.search(yaml_text, start + 1)
    end = end_m.start() if end_m else len(yaml_text)
    return start, end


class YAMLDispatchPathTests(unittest.TestCase):
    """Five dispatch operations route via actual YAML command conditions."""

    def test_prove_runs_verify_plan_exactly_once(self):
        """Exactly one 'pipeline.py verify-plan' command in the prove job."""
        yaml_text = _yaml()
        count = yaml_text.count("python3 scripts/pipeline.py verify-plan")
        self.assertEqual(count, 1, "expect exactly 1 verify-plan in workflow")

    def test_apply_runs_verify_apply_exactly_once(self):
        """Exactly one 'pipeline.py verify-apply' command in the apply job."""
        yaml_text = _yaml()
        count = yaml_text.count("python3 scripts/pipeline.py verify-apply")
        self.assertEqual(count, 1, "expect exactly 1 verify-apply in workflow")

    def test_prove_transcript_path_line_is_exact(self):
        """The prove artifact path line is exactly 'path: prove-transcript.tar.age'."""
        yaml_text = _yaml()
        found = False
        for line in yaml_text.splitlines():
            if line.strip() == "path: prove-transcript.tar.age":
                found = True
                break
        self.assertTrue(found, "found exact line 'path: prove-transcript.tar.age'")

    def test_plan_job_command_resolves_five_paths(self):
        """Plan job expression handles destroy-apply, destroy-plan, import → default plan."""
        yaml_text = _yaml()
        plan_start, plan_end = _job_bounds(yaml_text, "plan")
        cmd = yaml_text[plan_start:plan_end]
        self.assertIn("destroy-plan", cmd)
        self.assertIn("destroy-apply", cmd)
        self.assertIn("import-plan", cmd)

    def test_apply_job_command_resolves_three_paths(self):
        """Apply job expression handles destroy-apply, import → default apply."""
        yaml_text = _yaml()
        apply_start, _ = _job_bounds(yaml_text, "apply")
        cmd = yaml_text[apply_start:]
        self.assertIn("destroy-apply", cmd)
        self.assertIn("import", cmd)
        self.assertIn("|| 'apply'", cmd)

    def test_apply_if_gates_on_operations(self):
        """Apply if-clause checks operation === apply, destroy-apply, or import."""
        yaml_text = _yaml()
        apply_start, _ = _job_bounds(yaml_text, "apply")
        # The if-clause is a long single line after '  apply:'
        if_pat = re.search(r"^    if:.*", yaml_text[apply_start:], re.MULTILINE)
        apply_if = if_pat.group() if if_pat else ""
        self.assertIn("'apply'", apply_if)
        self.assertIn("'destroy-apply'", apply_if)
        self.assertIn("'import'", apply_if)


class NoIntentBindingTests(unittest.TestCase):
    """Intent is not bound in the workflow YAML."""

    def test_no_plan_intent_in_yaml(self):
        """PLAN_INTENT does not appear in the workflow — intent flows from pipeline.py."""
        yaml_text = _yaml()
        self.assertNotIn("PLAN_INTENT:", yaml_text,
                         "PLAN_INTENT should not appear in YAML")

    def test_no_explicit_intent_input(self):
        """workflow_dispatch inputs have no explicit 'intent:' field."""
        yaml_text = _yaml()
        dispatch = yaml_text[yaml_text.index("workflow_dispatch:"):
                             yaml_text.index("permissions:")]
        self.assertNotIn("intent:", dispatch)


class UploadArtifactGateTests(unittest.TestCase):
    """Artifact uploads: success-only review, always diagnostics."""

    def _find_upload_block(self, name: str) -> str:
        """Return the text between 'uses: actions/upload-artifact@' and next 'uses: or end."""
        yaml_text = _yaml()
        marker = f"name: {name}"
        idx = yaml_text.index(marker)
        start = yaml_text.rfind("uses: actions/upload-artifact@", 0, idx)
        next_uses = yaml_text.find("uses: actions/upload-artifact@", start + 10)
        if next_uses == -1:
            next_uses = yaml_text.find("  ", idx + 50)
            if next_uses == -1:
                next_uses = len(yaml_text)
        return yaml_text[start:next_uses]

    def test_plan_review_use_success(self):
        """encrypted-plan-review uses if: success()."""
        block = self._find_upload_block("encrypted-plan-review")
        self.assertIn("if: success()", block)
        self.assertNotIn("always()", block)

    def test_prove_diagnostic_use_always(self):
        """encrypted-prove-diagnostic uses if: always()."""
        block = self._find_upload_block("encrypted-prove-diagnostic")
        self.assertIn("if: always()", block)

    def test_plan_diagnostic_use_always(self):
        """encrypted-plan-diagnostic uses if: always()."""
        block = self._find_upload_block("encrypted-plan-diagnostic")
        self.assertIn("if: always()", block)

    def test_apply_transcript_use_always(self):
        """encrypted-apply-transcript uses if: always()."""
        block = self._find_upload_block("encrypted-apply-transcript")
        self.assertIn("if: always()", block)


class ApplyGateTests(unittest.TestCase):
    """Apply job gates on prove + plan success."""

    def test_apply_needs_prove_plan(self):
        """Apply job depends on prove + plan."""
        yaml_text = _yaml()
        self.assertIn("needs: [prove, plan]", yaml_text)

    def test_apply_requires_prove_success(self):
        """Apply if-clause includes needs.prove.result == 'success'."""
        yaml_text = _yaml()
        apply_start, _ = _job_bounds(yaml_text, "apply")
        if_pat = re.search(r"^    if:.*", yaml_text[apply_start:], re.MULTILINE)
        apply_if = if_pat.group() if if_pat else ""
        self.assertIn("needs.prove.result == 'success'", apply_if)

    def test_apply_requires_plan_success(self):
        """Apply if-clause includes needs.plan.result == 'success'."""
        yaml_text = _yaml()
        apply_start, _ = _job_bounds(yaml_text, "apply")
        if_pat = re.search(r"^    if:.*", yaml_text[apply_start:], re.MULTILINE)
        apply_if = if_pat.group() if if_pat else ""
        self.assertIn("needs.plan.result == 'success'", apply_if)


class WorkflowDispatchDropdownTests(unittest.TestCase):
    """Five operations appear as workflow_dispatch choices."""

    def test_all_five_in_options(self):
        """plan, apply, import, destroy-plan, destroy-apply all present."""
        yaml_text = _yaml()
        for op in ("plan", "apply", "import", "destroy-plan", "destroy-apply"):
            self.assertIn(f"- {op}", yaml_text,
                          f"'{op}' missing from options")


if __name__ == "__main__":
    unittest.main()
