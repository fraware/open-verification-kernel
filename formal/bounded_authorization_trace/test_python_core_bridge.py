"""Independent AST-to-PythonCore bridge and Git-bound certificate regressions.

Passing these tests does not prove equivalence of the Python frontend with
CPython. Lean owns the semantic lowering theorem; these are adversarial
tests of the unverified syntax-recognition and artifact boundaries.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from python_core_bridge import parse_python_core
from source_subset import UnsupportedSource

ROOT = Path(__file__).resolve().parent
SAFE = (ROOT / "fixtures" / "safe_handler.py").read_bytes()
UNSAFE = (ROOT / "fixtures" / "unsafe_handler.py").read_bytes()
BRANCH = (ROOT / "fixtures" / "unsafe_branch.py").read_bytes()


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True, check=True, text=True, timeout=15,
    )
    return completed.stdout.strip()


class PythonCoreBridgeTests(unittest.TestCase):
    def test_literal_source_constructs_are_preserved(self) -> None:
        safe, identity = parse_python_core(SAFE)
        self.assertEqual(safe.tag, "seq")
        self.assertEqual(safe.children[0].tag, "ifTenantMismatch")
        self.assertEqual(safe.children[0].children[0].tag, "raisePermission")
        self.assertEqual(safe.children[1].tag, "protectedCall")
        self.assertFalse(safe.as_prior_source().abstract_result()[1])
        self.assertEqual(len(identity["source_sha256"]), 64)

        unsafe, _ = parse_python_core(UNSAFE)
        self.assertEqual(unsafe.tag, "seq")
        self.assertEqual(unsafe.children[0].tag, "protectedCall")
        self.assertTrue(unsafe.as_prior_source().abstract_result()[1])

        branch, _ = parse_python_core(BRANCH)
        self.assertEqual(branch.tag, "ifFeature")
        self.assertEqual(branch.children[0].tag, "seq")
        self.assertEqual(branch.children[1].tag, "protectedCall")
        self.assertTrue(branch.as_prior_source().abstract_result()[1])

    def test_python_source_changes_fail_closed_at_both_admission_boundaries(self) -> None:
        bad_variants = (
            SAFE.replace(b"requested_tenant != authenticated_tenant",
                         b"requested_tenant == authenticated_tenant"),
            SAFE.replace(b"raise PermissionError()", b"pass"),
            SAFE.replace(b"protected_write(requested_tenant)",
                         b"protected_write(authenticated_tenant)"),
            SAFE.replace(b"protected_write(requested_tenant)",
                         b"callback = protected_write\n    callback(requested_tenant)"),
            SAFE.replace(b"Depends(require_authenticated_tenant)",
                         b"Depends(lambda: 0)"),
            SAFE.replace(b"from reviewed_auth import require_authenticated_tenant",
                         b"from untrusted_auth import require_authenticated_tenant"),
            SAFE.replace(b"@router.post(", b"@router.get("),
            SAFE.replace(b"Annotated[int, Path(ge=0)]", b"int"),
            SAFE.replace(b"Path(ge=0)", b"Path(ge=-1)"),
            SAFE.replace(b"Path(ge=0)", b"Path(gt=-1)"),
            SAFE.replace(b"    protected_write(requested_tenant)",
                         b"    try:\n        protected_write(requested_tenant)\n"
                         b"    finally:\n        pass"),
            SAFE + b"\nprotected_write(42)\n",
            SAFE.replace(b"protected_write(requested_tenant)",
                         b"eval('protected_write(42)')"),
        )
        for index, content in enumerate(bad_variants):
            with self.subTest(case=index), self.assertRaises(UnsupportedSource):
                parse_python_core(content)

    def test_git_bound_cli_emits_distinct_core_and_invalidates_old_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "example.py"
            path.write_bytes(SAFE)
            _git(root, "init", "-q")
            _git(root, "config", "user.email", "test@example.invalid")
            _git(root, "config", "user.name", "Refinement Test")
            _git(root, "add", "example.py")
            _git(root, "commit", "-q", "-m", "source snapshot")
            revision = _git(root, "rev-parse", "HEAD")

            lean = root / "core_output.lean"
            report = root / "core_output.json"
            command = [
                sys.executable, str(ROOT / "python_core_bridge.py"),
                "--source", str(path),
                "--lean-output", str(lean),
                "--json-output", str(report),
                "--repo-root", str(root),
                "--git-head", revision,
                "--expect", "safe",
            ]
            accepted = subprocess.run(command, capture_output=True, text=True, timeout=15)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            info = json.loads(report.read_text(encoding="utf-8"))
            self.assertTrue(info["git_subject_bound"])
            self.assertEqual(info["git_head_commit"], revision)
            self.assertEqual(info["model_status"], "safe")
            self.assertFalse(info["python_ast_frontend_machine_proved"])
            self.assertFalse(info["concrete_cpython_execution_machine_proved"])
            self.assertFalse(info["production_reliance_authorized"])
            lean_src = lean.read_text(encoding="utf-8")
            self.assertIn("PythonCore.Stmt", lean_src)
            self.assertIn("ifTenantMismatch", lean_src)
            self.assertIn("raisePermission", lean_src)
            self.assertIn("PythonCore.lowerUnauthorized", lean_src)
            self.assertIn("theorem bounded_core_no_unauthorized_write", lean_src)
            self.assertIn("PythonCore.no_unauthorized_write", lean_src)
            self.assertIn(info["source_sha256"], lean_src)

            # A second invocation whose Git blob or expectation no longer
            # matches must not leave the previous certificate in place.
            path.write_bytes(UNSAFE)
            failed = subprocess.run(command, capture_output=True, text=True, timeout=15)
            self.assertEqual(failed.returncode, 2)
            self.assertFalse(lean.exists())
            self.assertFalse(report.exists())

            path.write_bytes(SAFE)
            source_as_output = command.copy()
            source_as_output[source_as_output.index("--lean-output") + 1] = str(path)
            alias_attempt = subprocess.run(
                source_as_output, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(alias_attempt.returncode, 2)
            self.assertEqual(path.read_bytes(), SAFE)

    def test_model_expectation_is_negative_control(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "example.py"
            path.write_bytes(UNSAFE)
            _git(root, "init", "-q")
            _git(root, "config", "user.email", "test@example.invalid")
            _git(root, "config", "user.name", "Refinement Test")
            _git(root, "add", "example.py")
            _git(root, "commit", "-q", "-m", "unsafe case")
            sha = _git(root, "rev-parse", "HEAD")
            output = root / "unsafe.lean"
            report = root / "unsafe.json"
            base_command = [
                sys.executable, str(ROOT / "python_core_bridge.py"),
                "--source", str(path), "--lean-output", str(output),
                "--json-output", str(report), "--repo-root", str(root),
                "--git-head", sha, "--expect",
            ]
            denied = subprocess.run(
                [*base_command, "safe"], capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(denied.returncode, 2)
            self.assertFalse(output.exists())
            self.assertFalse(report.exists())

            admitted = subprocess.run(
                [*base_command, "potential_effect"], capture_output=True,
                text=True, timeout=15,
            )
            self.assertEqual(admitted.returncode, 0, admitted.stderr)
            self.assertIn("= true := by decide", output.read_text(encoding="utf-8"))
            self.assertNotIn(
                "theorem bounded_core_no_unauthorized_write",
                output.read_text(encoding="utf-8"),
            )
            self.assertEqual(json.loads(report.read_text())["model_status"], "potential_effect")


if __name__ == "__main__":
    unittest.main()
