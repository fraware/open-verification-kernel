"""Pinned real FastAPI behavioral tests for the formally modeled handler slice.

These tests execute FastAPI's actual route/dependency machinery while supplying
a *test-only server-controlled dependency*. They are empirical, not a proof of
real authentication, a complete source-to-model refinement, or the CPython TCB.
"""

from __future__ import annotations

import sys
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import fastapi
import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient

from source_subset import parse_source

FIXTURES = Path(__file__).resolve().parent / "fixtures"
SAFE = (FIXTURES / "safe_handler.py").read_bytes()
UNSAFE = (FIXTURES / "unsafe_handler.py").read_bytes()
BRANCH = (FIXTURES / "unsafe_branch.py").read_bytes()


@contextmanager
def _real_fastapi_app(source: bytes):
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
        exec(compile(source, "<pinned-review-fixture>", "exec"), globals_, globals_)
        app = FastAPI()
        app.include_router(globals_["router"])
        with TestClient(app, raise_server_exceptions=False) as client:
            yield client, session, observed_writes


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
