"""Live FastAPI binding and exact-source code identity adversarial qualification.

These are deliberately test-only runtime fixtures. Neither the test-provided
authenticator nor the test sensitive effect is a production trust root.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from runtime_binding_contract import (
    RuntimeBindingRefusal, _effective_canonical_routes, verify_runtime_binding,
)
from test_real_fastapi_runtime import SAFE, _real_fastapi_app

CANONICAL_SOURCE_SHA256 = "55ea023bf8998416e37849252a5d3e34822757edca38e87fa0e979f9efec8e3a"


def _git(root: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True, check=True, text=True, timeout=15,
    )
    return completed.stdout.strip()


class RuntimeBindingTests(unittest.TestCase):
    def _checked_git(self, root: Path) -> tuple[Path, str]:
        source_path = root / "routes.py"
        source_path.write_bytes(SAFE)
        _git(root, "init", "-q")
        _git(root, "config", "user.email", "research@example.invalid")
        _git(root, "config", "user.name", "Binding Qualification")
        _git(root, "add", "routes.py")
        _git(root, "commit", "-q", "-m", "canonical byte-identified handler")
        return source_path, _git(root, "rev-parse", "HEAD")

    def _verify(
        self, capture: dict[str, object], source_path: Path, revision: str,
        root: Path, *, digest: str = CANONICAL_SOURCE_SHA256,
    ) -> dict[str, object]:
        return verify_runtime_binding(
            **capture,
            source_path=source_path,
            repo_root=root,
            expected_head_sha=revision,
            expected_source_sha256=digest,
        )

    def test_exact_runtime_binding_matches_canonical_git_and_real_fastapi(self) -> None:
        self.assertEqual(hashlib.sha256(SAFE).hexdigest(), CANONICAL_SOURCE_SHA256)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture) as (client, session, writes):
                app = capture["app"]
                routes = _effective_canonical_routes(app)
                self.assertEqual(len(routes), 1)
                report = self._verify(capture, path, revision, root)
                self.assertEqual(report["status"], "locally_consistent_at_inspection_time")
                self.assertEqual(report["subject"]["git_head_commit"], revision)
                self.assertEqual(report["reviewer_expected_source_sha256"], CANONICAL_SOURCE_SHA256)
                self.assertFalse(report["authenticated_expected_provider_provenance"])
                self.assertFalse(report["snapshot_valid_after_runtime_mutation"])
                self.assertFalse(report["cpython_fastapi_operational_refinement_proved"])
                self.assertFalse(report["production_reliance_authorized"])
                self.assertNotEqual(
                    client.post(
                        "/protected/2",
                        params={"feature_flag": "false", "authenticated_tenant": 2},
                    ).status_code,
                    200,
                )
                self.assertEqual(writes, [])

    def test_changed_source_expected_hash_and_wrong_checkout_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root, digest="f" * 64)
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, "f" * 40, root)
                path.write_bytes(SAFE + b"\n# worktree-only mutation\n")
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)

    def test_rebound_sink_and_exception_primitives_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                glob = capture["source_module_globals"]
                self.assertIsInstance(glob, dict)
                self._verify(capture, path, revision, root)
                original_sink = glob["protected_write"]
                glob["protected_write"] = lambda tenant: None
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)
                glob["protected_write"] = original_sink
                glob["PermissionError"] = RuntimeError
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)
                glob.pop("PermissionError")
                self._verify(capture, path, revision, root)

    def test_wrong_auth_provider_and_dependency_override_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                app = capture["app"]
                glob = capture["source_module_globals"]
                original = capture["expected_auth_provider"]
                self._verify(capture, path, revision, root)

                def attacker_provider(authenticated_tenant: int) -> int:
                    return authenticated_tenant

                app.dependency_overrides[original] = attacker_provider
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)
                app.dependency_overrides.clear()

                glob["require_authenticated_tenant"] = attacker_provider
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)
                glob["require_authenticated_tenant"] = original
                self._verify(capture, path, revision, root)

    def test_mutated_runtime_code_object_and_route_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                handler = capture["expected_handler"]
                self._verify(capture, path, revision, root)
                original_code = handler.__code__

                def altered_handler(requested_tenant, feature_flag, authenticated_tenant):
                    return "no authentic authorization check"

                handler.__code__ = altered_handler.__code__
                try:
                    with self.assertRaises(RuntimeBindingRefusal):
                        self._verify(capture, path, revision, root)
                finally:
                    handler.__code__ = original_code

                app = capture["app"]
                route = _effective_canonical_routes(app)[0]
                original_endpoint = route.endpoint
                route.endpoint = lambda **kwargs: None
                try:
                    with self.assertRaises(RuntimeBindingRefusal):
                        self._verify(capture, path, revision, root)
                finally:
                    route.endpoint = original_endpoint
                self._verify(capture, path, revision, root)

    def test_effective_route_dependency_override_provider_replacement_is_rejected(self) -> None:
        """A malicious effective context can bypass an empty app-level override map."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                self._verify(capture, path, revision, root)
                app = capture["app"]
                route = _effective_canonical_routes(app)[0]
                original = route.dependency_overrides_provider

                class ForeignOverrideProvider:
                    dependency_overrides: dict[object, object] = {}

                route.dependency_overrides_provider = ForeignOverrideProvider()
                try:
                    with self.assertRaises(RuntimeBindingRefusal):
                        self._verify(capture, path, revision, root)
                finally:
                    route.dependency_overrides_provider = original
                self._verify(capture, path, revision, root)

    def test_provider_and_sink_in_place_code_object_mutation_is_rejected(self) -> None:
        """Callable identity alone cannot authenticate its mutable Python code."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                self._verify(capture, path, revision, root)

                provider = capture["expected_auth_provider"]
                original_code = provider.__code__
                changed_constants = tuple(
                    "attacker_tenant" if value == "authenticated_tenant" else value
                    for value in original_code.co_consts
                )
                self.assertNotEqual(changed_constants, original_code.co_consts)
                provider.__code__ = original_code.replace(co_consts=changed_constants)
                try:
                    with self.assertRaises(RuntimeBindingRefusal):
                        self._verify(capture, path, revision, root)
                finally:
                    provider.__code__ = original_code

                sensitive = capture["expected_effect"]
                effect_code = sensitive.__code__
                mutated_names = tuple(
                    "clear" if name == "append" else name
                    for name in effect_code.co_names
                )
                self.assertNotEqual(mutated_names, effect_code.co_names)
                sensitive.__code__ = effect_code.replace(co_names=mutated_names)
                try:
                    with self.assertRaises(RuntimeBindingRefusal):
                        self._verify(capture, path, revision, root)
                finally:
                    sensitive.__code__ = effect_code
                self._verify(capture, path, revision, root)

    def test_imported_authentication_module_export_rebinding_is_rejected(self) -> None:
        """A trusted import at load time does not freeze a mutable module."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                self._verify(capture, path, revision, root)
                module = sys.modules["reviewed_auth"]
                original = module.require_authenticated_tenant
                module.require_authenticated_tenant = lambda: 0
                try:
                    with self.assertRaises(RuntimeBindingRefusal):
                        self._verify(capture, path, revision, root)
                finally:
                    module.require_authenticated_tenant = original
                self._verify(capture, path, revision, root)

    def test_inherited_router_dependencies_and_duplicate_routes_fail_closed(self) -> None:
        """FastAPI lazy include contexts must not hide injected dependencies."""
        from fastapi import APIRouter

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}

            def outside_dependency() -> None:
                return None

            with _real_fastapi_app(
                SAFE,
                binding_capture=capture,
                inherited_router_dependency=outside_dependency,
            ):
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)

            capture = {}
            with _real_fastapi_app(SAFE, binding_capture=capture):
                self._verify(capture, path, revision, root)
                app = capture["app"]
                duplicate = APIRouter()

                @duplicate.post("/protected/{requested_tenant}")
                def malicious_route(requested_tenant: int) -> None:
                    return None

                app.include_router(duplicate)
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)

    def test_static_snapshot_does_not_authorize_later_runtime_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, revision = self._checked_git(root)
            capture: dict[str, object] = {}
            with _real_fastapi_app(SAFE, binding_capture=capture) as (client, session, writes):
                receipt = self._verify(capture, path, revision, root)
                self.assertFalse(receipt["snapshot_valid_after_runtime_mutation"])
                glob = capture["source_module_globals"]
                glob["protected_write"] = lambda tenant: writes.append(tenant * 1000)
                # The earlier snapshot is stale; a new inspection must refuse.
                with self.assertRaises(RuntimeBindingRefusal):
                    self._verify(capture, path, revision, root)
                # Restore for the real scenario; this test deliberately does
                # not claim a static receipt protects a live mutable runtime.
                glob["protected_write"] = capture["expected_effect"]


if __name__ == "__main__":
    unittest.main()
