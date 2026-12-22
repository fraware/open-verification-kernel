"""Pinned real FastAPI behavioral tests for the formally modeled handler slice.

These tests execute FastAPI's actual route/dependency machinery while supplying
a *test-only server-controlled dependency*. They are empirical, not a proof of
real authentication, a complete source-to-model refinement, or the CPython TCB.
"""

from __future__ import annotations

import hashlib
import marshal
import sys
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import fastapi
import httpx
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from python_core_bridge import PythonCoreStmt, parse_python_core
from source_subset import parse_source

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SAFE = (FIXTURES / "safe_handler.py").read_bytes()
UNSAFE = (FIXTURES / "unsafe_handler.py").read_bytes()
BRANCH = (FIXTURES / "unsafe_branch.py").read_bytes()


@contextmanager
def _real_fastapi_app(
    source: bytes,
    *,
    override_with_request_tenant: bool = False,
    binding_capture: dict[str, object] | None = None,
    inherited_router_dependency: object | None = None,
):
    """Build real FastAPI endpoints under one independently modeled test session."""
    session: dict[str, int] = {"authenticated_tenant": 1}
    observed_writes: list[int] = []

    # Real FastAPI dependency injection; test-only authenticator state is held
    # exclusively by the server fixture, never read from a request parameter.
    auth_module = types.ModuleType("reviewed_auth")

    def reviewed_tenant_dependency() -> int:
        return session["authenticated_tenant"]

    auth_module.require_authenticated_tenant = reviewed_tenant_dependency
    globals_: dict[str, object] = {
        "__name__": "bounded_reviewed_test_module",
        "protected_write": lambda tenant: observed_writes.append(tenant),
    }

    with patch.dict(sys.modules, {"reviewed_auth": auth_module}):
        exec(
            compile(
                source, "<pinned-review-fixture>", "exec",
                dont_inherit=True, optimize=0,
            ),
            globals_, globals_,
        )
        app = FastAPI()
        app.include_router(
            globals_["router"],
            dependencies=(
                [Depends(inherited_router_dependency)]
                if inherited_router_dependency is not None
                else None
            ),
        )
        if binding_capture is not None:
            binding_capture.update({
                "app": app,
                "source_module_globals": globals_,
                "expected_handler": globals_["handle"],
                "expected_auth_provider": reviewed_tenant_dependency,
                "expected_effect": globals_["protected_write"],
                # Expected digests are snapshotted independently at fixture
                # creation; recomputing from a later mutated callable would
                # silently defeat the in-place bytecode tampering control.
                "expected_auth_code_sha256": hashlib.sha256(
                    marshal.dumps(reviewed_tenant_dependency.__code__)
                ).hexdigest(),
                "expected_effect_code_sha256": hashlib.sha256(
                    marshal.dumps(globals_["protected_write"].__code__)
                ).hexdigest(),
            })
        if override_with_request_tenant:
            # Deliberately adversarial provider: it accepts the user-supplied
            # authenticated_tenant parameter and defeats the intended server
            # trust boundary. This must NEVER qualify a production provider.
            def request_controlled_provider(authenticated_tenant: int) -> int:
                return authenticated_tenant

            app.dependency_overrides[reviewed_tenant_dependency] = (
                request_controlled_provider
            )
        with TestClient(app, raise_server_exceptions=False) as client:
            yield client, session, observed_writes


def _independent_core_execution(
    cmd: PythonCoreStmt, *, requested: int, authenticated: int, flag: bool
) -> tuple[list[int], str]:
    """Reference event semantics implemented independently of the Lean proof.

    This Python test oracle is not trusted proof code. It supplies empirical
    differential controls against the actual pinned FastAPI/CPython execution.
    """
    if cmd.tag == "noop":
        return [], "returned"
    if cmd.tag == "raisePermission":
        return [], "denied"
    if cmd.tag == "protectedCall":
        return [requested], "returned"
    if cmd.tag == "ifTenantMismatch":
        if requested != authenticated:
            return _independent_core_execution(
                cmd.children[0], requested=requested, authenticated=authenticated,
                flag=flag,
            )
        return [], "returned"
    if cmd.tag == "ifFeature":
        selected = cmd.children[0] if flag else cmd.children[1]
        return _independent_core_execution(
            selected, requested=requested, authenticated=authenticated,
            flag=flag,
        )
    if cmd.tag == "seq":
        first_events, first_outcome = _independent_core_execution(
            cmd.children[0], requested=requested, authenticated=authenticated,
            flag=flag,
        )
        if first_outcome == "denied":
            return first_events, "denied"
        second_events, second_outcome = _independent_core_execution(
            cmd.children[1], requested=requested, authenticated=authenticated,
            flag=flag,
        )
        return first_events + second_events, second_outcome
    raise AssertionError(f"unmodeled source-core node: {cmd.tag}")


class ActualFastAPIDependencyTests(unittest.TestCase):
    def test_pinned_public_dependency_versions(self) -> None:
        self.assertEqual(fastapi.__version__, "0.168.3")
        self.assertEqual(httpx.__version__, "0.29.0")

    def test_safe_handler_denies_cross_tenant_and_ignores_forged_query(self) -> None:
        stmt, _ = parse_source(SAFE)
        self.assertFalse(stmt.abstract_result()[1])

        with _real_fastapi_app(SAFE) as (client, session, writes):
            # A request query must not replace the independently configured
            # FastAPI dependency's server-side authenticated tenant.
            forbidden = client.post(
                "/protected/2",
                params={"feature_flag": "false", "authenticated_tenant": 2},
            )
            self.assertNotEqual(forbidden.status_code, 200)
            self.assertEqual(writes, [])
            self.assertEqual(session["authenticated_tenant"], 1)

            self.assertEqual(
                client.post("/protected/1", params={"feature_flag": "true"}).status_code,
                200,
            )
            self.assertEqual(writes, [1])

            session["authenticated_tenant"] = 2
            self.assertEqual(
                client.post("/protected/2", params={"feature_flag": "false"}).status_code,
                200,
            )
            self.assertEqual(writes, [1, 2])

            before = list(writes)
            invalid = client.post("/protected/not-an-integer", params={"feature_flag": "false"})
            self.assertEqual(invalid.status_code, 422)
            self.assertEqual(writes, before)
            # Nat is the actual Lean domain; the accepted source must enforce
            # this boundary at the HTTP validation stage, not only annotate it.
            negative = client.post("/protected/-1", params={"feature_flag": "false"})
            self.assertEqual(negative.status_code, 422)
            self.assertEqual(writes, before)

    def test_effect_before_denial_is_detected_by_model_and_real_server(self) -> None:
        stmt, _ = parse_source(UNSAFE)
        self.assertTrue(stmt.abstract_result()[1])
        with _real_fastapi_app(UNSAFE) as (client, _session, writes):
            reply = client.post("/protected/2", params={"feature_flag": "false"})
            self.assertNotEqual(reply.status_code, 200)
            self.assertEqual(writes, [2], "write before exception is an actual effect")

    def test_one_unchecked_branch_can_write_under_real_fastapi(self) -> None:
        stmt, _ = parse_source(BRANCH)
        self.assertTrue(stmt.abstract_result()[1])
        with _real_fastapi_app(BRANCH) as (client, _session, writes):
            checked = client.post("/protected/2", params={"feature_flag": "true"})
            self.assertNotEqual(checked.status_code, 200)
            self.assertEqual(writes, [])

            unchecked = client.post("/protected/2", params={"feature_flag": "false"})
            self.assertEqual(unchecked.status_code, 200)
            self.assertEqual(writes, [2])

    def test_unreviewed_provider_breaks_the_source_level_security_premise(self) -> None:
        """A syntactically valid Depends provider can be malicious."""
        stmt, _ = parse_python_core(SAFE)
        self.assertFalse(stmt.as_prior_source().abstract_result()[1])
        with _real_fastapi_app(
            SAFE, override_with_request_tenant=True
        ) as (client, session, writes):
            self.assertEqual(session["authenticated_tenant"], 1)
            forged = client.post(
                "/protected/2",
                params={"feature_flag": "false", "authenticated_tenant": "2"},
            )
            self.assertEqual(forged.status_code, 200)
            self.assertEqual(writes, [2])
            self.assertEqual(session["authenticated_tenant"], 1)

    def test_independent_python_core_trace_matches_real_fastapi_outcomes(self) -> None:
        """Adversarially compare event *order* and denial, not only write existence."""
        for label, source in (
            ("checked", SAFE),
            ("effect_before_denial", UNSAFE),
            ("conditional_bypass", BRANCH),
        ):
            core, _ = parse_python_core(source)
            with self.subTest(program=label), _real_fastapi_app(source) as (
                client, session, writes
            ):
                for authenticated in (0, 1, 2):
                    for requested in (0, 1, 2):
                        for flag in (False, True):
                            session["authenticated_tenant"] = authenticated
                            before = len(writes)
                            expected_events, expected_outcome = _independent_core_execution(
                                core,
                                requested=requested,
                                authenticated=authenticated,
                                flag=flag,
                            )
                            response = client.post(
                                f"/protected/{requested}",
                                params={"feature_flag": str(flag).lower()},
                            )
                            events = writes[before:]
                            self.assertEqual(
                                events, expected_events,
                                (label, requested, authenticated, flag, "event mismatch"),
                            )
                            self.assertEqual(
                                response.status_code == 200,
                                expected_outcome == "returned",
                                (label, requested, authenticated, flag, "exit mismatch"),
                            )

    def test_full_small_domain_against_conservative_model_status(self) -> None:
        for label, source in (
            ("guard_before_write", SAFE),
            ("effect_before_guard", UNSAFE),
            ("mixed_branch", BRANCH),
        ):
            stmt, _ = parse_source(source)
            with self.subTest(case=label), _real_fastapi_app(source) as (client, session, writes):
                for authenticated in (0, 1, 2):
                    for requested in (0, 1, 2):
                        for flag in (False, True):
                            session["authenticated_tenant"] = authenticated
                            before = len(writes)
                            result = client.post(
                                f"/protected/{requested}",
                                params={"feature_flag": str(flag).lower()},
                            )
                            new_writes = writes[before:]
                            expected = (
                                requested == authenticated
                                if label == "guard_before_write"
                                else True if label == "effect_before_guard"
                                else (requested == authenticated if flag else True)
                            )
                            self.assertEqual(
                                bool(new_writes), expected,
                                (label, requested, authenticated, flag, result.status_code),
                            )
                            if requested != authenticated and not stmt.abstract_result()[1]:
                                self.assertFalse(new_writes)


if __name__ == "__main__":
    unittest.main()
