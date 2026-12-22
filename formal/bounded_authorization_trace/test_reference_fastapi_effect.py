"""Actual FastAPI + SQLite effect tests with externally signed test capabilities.

The signature and revocation tests check committed database rows, including
the denial case when the handler returns a non-success HTTP response. The
private signing key exists only in this test's issuer fixture.
"""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

import fastapi
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from reference_fastapi_effect import SAFE_CANONICAL_SHA256, reference_app
from transactional_effect_reference import ReferenceIssuer, ReferenceStore, RegistryAdministrator

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "safe_handler.py"
CANONICAL = FIXTURE.read_bytes()


class Clock:
    def __init__(self) -> None:
        self.current = 1800000000

    def __call__(self) -> int:
        return self.current


class ActualSignedFastAPIServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.clock = Clock()
        self.store = ReferenceStore(
            Path(self.temp.name) / "effects.sqlite3", clock=self.clock,
        )
        self.admin = RegistryAdministrator(Path(self.temp.name) / "effects.sqlite3", clock=self.clock)
        self.admin.initialize()
        self.issuer = ReferenceIssuer(Ed25519PrivateKey.generate(), kid="issuer-2026")
        self.admin.install_public_key(self.issuer.kid, self.issuer.public_key_bytes())
        self.counter = 0

    def issue(self, tenant: int = 4, *, expiry: int = 60) -> str:
        self.counter += 1
        return self.issuer.issue(
            tenant=tenant, issued_at=self.clock.current,
            expires_at=self.clock.current + expiry,
            jti=f"live-capability-{self.counter:024d}",
        )

    @staticmethod
    def headers(token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_exact_pinned_source_and_dependency_versions(self) -> None:
        self.assertEqual(fastapi.__version__, "0.168.3")
        self.assertEqual(httpx.__version__, "0.29.0")
        self.assertEqual(hashlib.sha256(CANONICAL).hexdigest(), SAFE_CANONICAL_SHA256)
        with self.assertRaises(RuntimeError):
            with reference_app(CANONICAL + b"\n# modified\n", self.store):
                pass

    def test_signed_same_tenant_commits_one_actual_sqlite_effect(self) -> None:
        token = self.issue(4)
        with reference_app(CANONICAL, self.store) as app, TestClient(
            app, raise_server_exceptions=False,
        ) as client:
            response = client.post(
                "/protected/4", params={"feature_flag": "false"},
                headers=self.headers(token),
            )
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(len(self.store.effects()), 1)
            self.assertEqual(self.store.effects()[0][0], 4)
            self.assertEqual(self.store.effects()[0][1], "account-record")
            replay = client.post(
                "/protected/4", params={"feature_flag": "false"},
                headers=self.headers(token),
            )
            self.assertEqual(replay.status_code, 403)
            self.assertEqual(len(self.store.effects()), 1)

    def test_cross_tenant_signed_claim_denied_even_with_forged_query(self) -> None:
        token = self.issue(4)
        with reference_app(CANONICAL, self.store) as app, TestClient(
            app, raise_server_exceptions=False,
        ) as client:
            wrong = client.post(
                "/protected/5",
                params={"feature_flag": "true", "authenticated_tenant": "5"},
                headers=self.headers(token),
            )
            self.assertNotEqual(wrong.status_code, 200)
            self.assertEqual(self.store.effects(), [])
            good = client.post(
                "/protected/4", params={"feature_flag": "false"},
                headers=self.headers(token),
            )
            self.assertEqual(good.status_code, 200)
            self.assertEqual(len(self.store.effects()), 1)

    def test_missing_corrupted_and_expired_credentials_have_no_effect(self) -> None:
        token = self.issue(4, expiry=5)
        with reference_app(CANONICAL, self.store) as app, TestClient(
            app, raise_server_exceptions=False,
        ) as client:
            self.assertEqual(
                client.post("/protected/4", params={"feature_flag": "false"}).status_code,
                401,
            )
            self.assertEqual(
                client.post(
                    "/protected/4", params={"feature_flag": "false"},
                    headers=self.headers(token + "!"),
                ).status_code,
                403,
            )
            self.clock.current += 5
            self.assertEqual(
                client.post(
                    "/protected/4", params={"feature_flag": "false"},
                    headers=self.headers(token),
                ).status_code,
                403,
            )
        self.assertEqual(self.store.effects(), [])

    def test_revocation_after_prior_valid_inspection_blocks_real_http_write(self) -> None:
        token = self.issue(4)
        claim = self.store.inspect(token)
        self.admin.revoke(claim.jti)
        with reference_app(CANONICAL, self.store) as app, TestClient(
            app, raise_server_exceptions=False,
        ) as client:
            self.assertEqual(
                client.post(
                    "/protected/4", params={"feature_flag": "false"},
                    headers=self.headers(token),
                ).status_code,
                403,
            )
        self.assertEqual(self.store.effects(), [])

    def test_dependency_override_cannot_create_a_missing_signed_capability(self) -> None:
        """App-layer bypass gets no dispatch token; sink still refuses."""
        with reference_app(CANONICAL, self.store) as app, TestClient(
            app, raise_server_exceptions=False,
        ) as client:
            provider = sys.modules["reviewed_auth"].require_authenticated_tenant
            app.dependency_overrides[provider] = lambda: 4
            response = client.post(
                "/protected/4", params={"feature_flag": "true"},
            )
            self.assertEqual(response.status_code, 403)
            self.assertEqual(self.store.effects(), [])
            app.dependency_overrides.clear()

    def test_nonnegative_tenant_validation_precedes_protected_effect(self) -> None:
        token = self.issue(4)
        with reference_app(CANONICAL, self.store) as app, TestClient(
            app, raise_server_exceptions=False,
        ) as client:
            self.assertEqual(
                client.post(
                    "/protected/-1", params={"feature_flag": "false"},
                    headers=self.headers(token),
                ).status_code,
                422,
            )
            self.assertEqual(self.store.effects(), [])


if __name__ == "__main__":
    unittest.main()
