"""Exercise the release allowlist after installing the CI tooling dependencies."""

import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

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

    def test_codeql_requires_initialization_then_analysis(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as scratch:
            workflows = Path(scratch) / ".github" / "workflows"
            workflows.mkdir(parents=True)
            source = root / ".github" / "workflows"
            shutil.copyfile(source / "checks.yml", workflows / "checks.yml")
            config = yaml.safe_load((source / "codeql.yml").read_text(encoding="utf-8"))
            job = config["jobs"]["analyze"]
            steps = job["steps"]
            pair = [step for step in steps if step.get("uses", "").startswith("github/codeql-action/")]
            self.assertEqual(len(pair), 2)
            other = [step for step in steps if step not in pair]
            for changed in (pair[:1], pair[1:], pair[::-1], []):
                with self.subTest(steps=changed):
                    job["steps"] = other + changed
                    (workflows / "codeql.yml").write_text(yaml.safe_dump(config), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "CodeQL step pair"):
                        verify(Path(scratch))
