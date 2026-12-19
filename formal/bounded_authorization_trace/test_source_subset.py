"""Adversarial and reference-runtime checks for the bounded Python source frontend.

The reference runtime uses explicit trusted stubs and builtin primitive values.
These tests do not establish full CPython/FastAPI soundness or toolchain trust.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from source_subset import UnsupportedSource, parse_source, read_exact_git_subject

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures"
SAFE = (FIXTURES / "safe_handler.py").read_bytes()
UNSAFE = (FIXTURES / "unsafe_handler.py").read_bytes()
BRANCH = (FIXTURES / "unsafe_branch.py").read_bytes()


def _reference_runtime(data: bytes, requested: int, authenticated: int, flag: bool):
    """Empirically run a trusted fixture under explicit primitive binding stubs."""
    assert type(requested) is int and requested >= 0
    assert type(authenticated) is int and authenticated >= 0
    assert type(flag) is bool
    sink_events: list[int] = []

    class StubRouter:
        def post(self, route: str):
            if route != "/protected/{requested_tenant}":
                raise AssertionError("unexpected route in source fixture")
            return lambda handler: handler

    module = types.ModuleType("fastapi")
    module.APIRouter = StubRouter
    module.Depends = lambda provider: provider
    module.Path = lambda **kwargs: ("trusted-path-metadata", tuple(sorted(kwargs.items())))
    reviewed_auth = types.ModuleType("reviewed_auth")
    reviewed_auth.require_authenticated_tenant = lambda: authenticated
    env = {"protected_write": lambda tenant: sink_events.append(tenant)}
    with patch.dict(sys.modules, {"fastapi": module, "reviewed_auth": reviewed_auth}):
        exec(compile(data, "<trusted-fixture>", "exec"), env, env)
        try:
            env["handle"](requested, flag, authenticated)
            exited = "returned"
        except PermissionError:
            exited = "denied"
    return sink_events, exited


class SourceSubsetTests(unittest.TestCase):
    def test_exact_supported_source_and_deterministic_identity(self) -> None:
        source, identity = parse_source(SAFE)
        self.assertEqual(source.tag, "seq")
        self.assertEqual([x.tag for x in source.children], ["checkTenant", "protectedWrite"])
        self.assertEqual(source.abstract_result(), (False, False))
        self.assertEqual(len(identity["source_sha256"]), 64)
        self.assertEqual(len(identity["normalized_ast_sha256"]), 64)
        self.assertEqual(parse_source(SAFE), (source, identity))

    def test_effect_before_denial_remains_detected(self) -> None:
        source, _ = parse_source(UNSAFE)
        self.assertEqual([x.tag for x in source.children], ["protectedWrite", "checkTenant"])
        self.assertEqual(source.abstract_result(), (False, True))

    def test_unsafe_branch_cannot_be_hidden_by_safe_alternative(self) -> None:
        source, _ = parse_source(BRANCH)
        self.assertEqual(source.tag, "branch")
        self.assertEqual(source.abstract_result()[1], True)

    def test_actual_reference_execution_distinguishes_denied_and_written(self) -> None:
        self.assertEqual(_reference_runtime(SAFE, 4, 8, False), ([], "denied"))
        self.assertEqual(_reference_runtime(SAFE, 4, 4, False), ([4], "returned"))
        self.assertEqual(_reference_runtime(UNSAFE, 4, 8, False), ([4], "denied"))
        self.assertEqual(_reference_runtime(BRANCH, 4, 8, True), ([], "denied"))
        self.assertEqual(_reference_runtime(BRANCH, 4, 8, False), ([4], "returned"))

    def test_negative_constructs_fail_closed(self) -> None:
        variants = [
            SAFE.replace(b"requested_tenant != authenticated_tenant",
                         b"requested_tenant == authenticated_tenant"),
            SAFE.replace(b"raise PermissionError()", b"pass"),
            SAFE.replace(b"protected_write(requested_tenant)",
                         b"protected_write(authenticated_tenant)"),
            SAFE.replace(b"protected_write(requested_tenant)",
                         b"callback = protected_write\n    callback(requested_tenant)"),
            SAFE.replace(b"protected_write(requested_tenant)",
                         b"getattr(router, 'post')('/other')"),
            SAFE.replace(b"    protected_write(requested_tenant)",
                         b"    try:\n        protected_write(requested_tenant)\n"
                         b"    except PermissionError:\n        pass"),
            SAFE.replace(b"@router.post(", b"@other_router.post("),
            SAFE.replace(b"@router.post(", b"@router.get("),
            SAFE.replace(b"authenticated_tenant: int", b"authenticated_tenant: object"),
            SAFE.replace(b"Annotated[int, Path(ge=0)]", b"int"),
            SAFE.replace(b"Path(ge=0)", b"Path(ge=-1)"),
            SAFE.replace(b"Path(ge=0)", b"Path(gt=-1)"),
            SAFE.replace(b"Path(ge=0)", b"Path(ge=False)"),
            SAFE.replace(b"from typing import Annotated", b"from typing import Any"),
            SAFE.replace(b"authenticated_tenant: int = Depends(require_authenticated_tenant)",
                         b"authenticated_tenant: int"),
            SAFE.replace(b"Depends(require_authenticated_tenant)",
                         b"Depends(lambda: 0)"),
            SAFE.replace(b"from reviewed_auth import require_authenticated_tenant",
                         b"from untrusted_auth import require_authenticated_tenant"),
            SAFE.replace(b"feature_flag: bool", b"feature_flag: object"),
            SAFE.replace(b"from fastapi import APIRouter",
                         b"from fastapi import APIRouter\nPermissionError = Exception"),
            SAFE + b"\nprotected_write(42)\n",
            SAFE.replace(b"    protected_write(requested_tenant)",
                         b"    return protected_write(requested_tenant)"),
            SAFE.replace(b"    protected_write(requested_tenant)",
                         b"    exec('protected_write(1)')"),
        ]
        for index, variant in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(UnsupportedSource):
                parse_source(variant)

    def test_rejected_second_invocation_invalidates_prior_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "input.py"
            lean = root / "certificate.lean"
            report = root / "certificate.json"
            source.write_bytes(SAFE)
            args = [
                sys.executable, str(ROOT / "source_subset.py"),
                "--source", str(source),
                "--lean-output", str(lean),
                "--json-output", str(report),
                "--expect", "safe",
            ]
            accepted = subprocess.run(args, text=True, capture_output=True, timeout=15)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertTrue(lean.is_file())
            self.assertTrue(report.is_file())

            # The old safe theorem must not survive the next unqualified run.
            source.write_bytes(UNSAFE)
            refused = subprocess.run(args, text=True, capture_output=True, timeout=15)
            self.assertEqual(refused.returncode, 2)
            self.assertFalse(lean.exists(), "stale safe Lean statement survived")
            self.assertFalse(report.exists(), "stale safe report survived")

            source.write_bytes(SAFE)
            aliased = [
                sys.executable, str(ROOT / "source_subset.py"),
                "--source", str(source),
                "--lean-output", str(source),
                "--json-output", str(report),
                "--expect", "safe",
            ]
            rejected_alias = subprocess.run(aliased, text=True, capture_output=True, timeout=15)
            self.assertEqual(rejected_alias.returncode, 2)
            self.assertEqual(source.read_bytes(), SAFE)

    def test_exact_git_source_identity_and_dirty_worktree_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "trusted_fragment.py"
            path.write_bytes(SAFE)
            commands = [
                ("init", "-q"),
                ("config", "user.email", "test@example.invalid"),
                ("config", "user.name", "Formal Test"),
                ("add", "trusted_fragment.py"),
                ("commit", "-q", "-m", "exact source snapshot"),
            ]
            for args in commands:
                completed = subprocess.run(
                    ["git", "-C", str(root), *args],
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
            commit = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
            ).strip()
            verified, identity = read_exact_git_subject(
                path, repo_root=root, expected_head=commit
            )
            self.assertEqual(verified, SAFE)
            self.assertTrue(identity["git_subject_bound"])
            self.assertEqual(identity["git_head_commit"], commit)
            self.assertEqual(len(identity["git_source_blob"]), 40)
            self.assertEqual(identity["git_source_path"], "trusted_fragment.py")

            path.write_bytes(SAFE + b"\n# modified workspace material\n")
            with self.assertRaises(UnsupportedSource):
                read_exact_git_subject(path, repo_root=root, expected_head=commit)
            path.write_bytes(SAFE)
            with self.assertRaises(UnsupportedSource):
                read_exact_git_subject(path, repo_root=root, expected_head="f" * 40)

    def test_output_is_a_lean_obligation_not_a_claim_of_python_soundness(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "input.py"
            lean_path = root / "GeneratedCertificate.lean"
            report_path = root / "report.json"
            input_path.write_bytes(SAFE)
            args = [
                sys.executable, str(ROOT / "source_subset.py"),
                "--source", str(input_path),
                "--lean-output", str(lean_path),
                "--json-output", str(report_path),
                "--expect", "safe",
            ]
            checked = subprocess.run(args, text=True, capture_output=True, timeout=15)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            lean = lean_path.read_text(encoding="utf-8")
            self.assertFalse(report["checked_by_lean"])
            self.assertFalse(report["python_frontend_correspondence_machine_proved"])
            self.assertFalse(report["production_reliance_authorized"])
            self.assertEqual(report["model_predicted_status"], "safe")
            self.assertIn("by decide", lean)
            self.assertIn("BoundedAuthorizationTrace.Source.lower", lean)
            self.assertIn(report["source_sha256"], lean)

            # An unsafe program must never emit a successfully labeled safe
            # certificate, even when the caller requests the wrong expectation.
            input_path.write_bytes(UNSAFE)
            lean_path.unlink()
            report_path.unlink()
            rejected = subprocess.run(args, text=True, capture_output=True, timeout=15)
            self.assertEqual(rejected.returncode, 2)
            self.assertFalse(lean_path.exists())
            self.assertFalse(report_path.exists())

            observed = subprocess.run(
                [*args[:-1], "potential_effect"], text=True, capture_output=True, timeout=15
            )
            self.assertEqual(observed.returncode, 0, observed.stderr)
            self.assertIn("= true := by decide", lean_path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(report_path.read_text())["model_predicted_status"],
                             "potential_effect")


if __name__ == "__main__":
    unittest.main()
