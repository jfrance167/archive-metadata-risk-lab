"""Exercise the release allowlist after installing the CI tooling dependencies."""

import tempfile
import unittest
from pathlib import Path

from tools.verify_workflows import PINS, verify


class WorkflowPolicyTests(unittest.TestCase):
    def test_reviewed_pair_and_unreviewed_revision(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(verify(root)["status"], "PASS")
        self.assertEqual(PINS["github/codeql-action/init"], PINS["github/codeql-action/analyze"])
        with tempfile.TemporaryDirectory() as scratch:
            workflows = Path(scratch) / ".github" / "workflows"
            workflows.mkdir(parents=True)
            for name in ("checks.yml", "codeql.yml"):
                original = (root / ".github" / "workflows" / name).read_text(encoding="utf-8")
                if name == "codeql.yml":
                    original = original.replace(PINS["github/codeql-action/init"], "0" * 40, 1)
                (workflows / name).write_text(original, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unverified action commit"):
                verify(Path(scratch))
