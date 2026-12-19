"""Adversarial tests for signed transactional reference protected effects.

Tests inspect durable SQLite state, not HTTP response status or model flags.
All secrets and keys are generated for these tests; no production identity
provider, privileged process, or OS-enforced DB isolation is asserted.
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from transactional_effect_reference import (
    MESSAGE_CONTEXT, RESOURCE,
    CapabilityRefused, ReferenceIssuer, ReferenceStore, RegistryAdministrator, _b64url, _json_bytes,
)


class Clock:
    def __init__(self) -> None:
        self.now = 1800000000

    def __call__(self) -> int:
        return self.now


class TransactionalEffectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "protected.sqlite3"
        self.clock = Clock()
        self.service = ReferenceStore(self.database, clock=self.clock)
        self.admin = RegistryAdministrator(self.database, clock=self.clock)
        self.admin.initialize()
        self.issuer = ReferenceIssuer(Ed25519PrivateKey.generate(), kid="issuer-2026")
        self.admin.install_public_key(self.issuer.kid, self.issuer.public_key_bytes())
        self.counter = 0

    def token(
        self, tenant: int = 4, *, issuer: ReferenceIssuer | None = None,
        jti: str | None = None, ttl: int = 60,
        nbf: int | None = None,
    ) -> str:
        self.counter += 1
        return (issuer or self.issuer).issue(
            tenant=tenant,
            jti=jti or f"capability-{self.counter:024d}",
            issued_at=self.clock.now,
            expires_at=self.clock.now + ttl,
            not_before=nbf,
        )

    def assert_no_effect(self) -> None:
        self.assertEqual(self.service.effects(), [])

    def test_signed_once_only_persistent_effect(self) -> None:
        token = self.token(tenant=4)
        claims = self.service.inspect(token)
        self.assertEqual(claims.tenant, 4)
        event_id = self.service.commit(token, 4)
        self.assertIsInstance(event_id, int)
        self.assertEqual(self.service.effects(), [(4, RESOURCE, claims.jti)])
        with self.assertRaises(CapabilityRefused):
            self.service.commit(token, 4)
        self.assertEqual(len(self.service.effects()), 1)

    def test_tenant_mismatch_is_rejected_at_dispatch_not_just_inspection(self) -> None:
        token = self.token(4)
        self.assertEqual(self.service.inspect(token).tenant, 4)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(token, 5)
        self.assert_no_effect()
        self.service.commit(token, 4)
        self.assertEqual(len(self.service.effects()), 1)

    def test_revocation_after_advisory_inspection_is_enforced_at_write(self) -> None:
        token = self.token(4)
        claims = self.service.inspect(token)
        self.admin.revoke(claims.jti)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(token, 4)
        self.assert_no_effect()

    def test_key_revocation_after_inspection(self) -> None:
        token = self.token(4)
        self.service.inspect(token)
        self.admin.deactivate_public_key(self.issuer.kid)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(token, 4)
        self.assert_no_effect()

    def test_expiry_now_equal_exp_is_rejected_at_dispatch(self) -> None:
        token = self.token(4, ttl=20)
        self.service.inspect(token)
        self.clock.now += 20
        with self.assertRaises(CapabilityRefused):
            self.service.commit(token, 4)
        self.assert_no_effect()

    def test_future_not_before_and_clock_contract(self) -> None:
        token = self.token(4, nbf=self.clock.now + 10)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(token, 4)
        self.clock.now += 10
        self.service.commit(token, 4)
        self.assertEqual(len(self.service.effects()), 1)
        remaining = self.token(4)
        self.clock.now = True
        with self.assertRaises(CapabilityRefused):
            self.service.inspect(remaining)

    def test_wrong_issuer_signing_key_and_public_key_rotation(self) -> None:
        attacker = ReferenceIssuer(Ed25519PrivateKey.generate(), kid=self.issuer.kid)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(self.token(4, issuer=attacker), 4)
        self.assert_no_effect()
        other = ReferenceIssuer(Ed25519PrivateKey.generate(), kid="issuer-2027")
        with self.assertRaises(CapabilityRefused):
            self.service.commit(self.token(4, issuer=other), 4)
        self.admin.install_public_key(other.kid, other.public_key_bytes())
        self.service.commit(self.token(4, issuer=other), 4)
        self.admin.deactivate_public_key(other.kid)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(self.token(4, issuer=other), 4)
        self.assertEqual(len(self.service.effects()), 1)

    def test_revocation_replay_id_retained_across_key_rotation(self) -> None:
        jti = "reused-across-issuers-0123456789"
        token = self.token(4, jti=jti)
        self.service.commit(token, 4)
        other = ReferenceIssuer(Ed25519PrivateKey.generate(), kid="new-key")
        self.admin.install_public_key(other.kid, other.public_key_bytes())
        with self.assertRaises(CapabilityRefused):
            self.service.commit(self.token(4, issuer=other, jti=jti), 4)
        self.assertEqual(len(self.service.effects()), 1)

    def test_signed_wrong_audience_and_resource_do_not_dispatch(self) -> None:
        token = self.token(4)
        parts = token.split(".")
        payload = json.loads(base64.urlsafe_b64decode(
            parts[1] + "=" * (-len(parts[1]) % 4),
        ))
        for field, altered in (
            ("aud", "attacker-audience"),
            ("iss", "untrusted-issuer"),
            ("op", "tenant.read"),
            ("resource", "other-resource"),
            ("v", 2),
        ):
            changed = dict(payload)
            changed[field] = altered
            packed = _json_bytes(changed)
            signed = self.issuer._private.sign(MESSAGE_CONTEXT + packed)
            forged = "cap1." + _b64url(packed) + "." + _b64url(signed)
            with self.subTest(field=field), self.assertRaises(CapabilityRefused):
                self.service.commit(forged, 4)
        self.assert_no_effect()

    def test_corrupted_signature_and_noncanonical_payload(self) -> None:
        token = self.token(4)
        prefix, body, signature = token.split(".")
        modified_sig = ("A" if signature[0] != "A" else "B") + signature[1:]
        with self.assertRaises(CapabilityRefused):
            self.service.commit(f"{prefix}.{body}.{modified_sig}", 4)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(token + "=", 4)
        with self.assertRaises(CapabilityRefused):
            self.service.commit("cap1.????.invalid", 4)
        with self.assertRaises(CapabilityRefused):
            self.service.commit("cap1." + "a" * 5000 + ".sig", 4)
        self.assert_no_effect()

    def test_claim_type_and_bound_rejections(self) -> None:
        for tenant in (-1, True, 2**64, "4"):
            with self.subTest(tenant=tenant), self.assertRaises(CapabilityRefused):
                self.token(tenant)
        with self.assertRaises(CapabilityRefused):
            self.token(ttl=121)
        with self.assertRaises(CapabilityRefused):
            self.token(ttl=0)
        with self.assertRaises(CapabilityRefused):
            self.service.commit(self.token(4), True)
        self.assert_no_effect()

    def test_concurrent_replay_has_exactly_one_persisted_effect(self) -> None:
        token = self.token(4)
        barrier = threading.Barrier(8)

        def one_commit(_: int) -> bool:
            barrier.wait(timeout=5)
            try:
                self.service.commit(token, 4)
                return True
            except CapabilityRefused:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            result = list(pool.map(one_commit, range(8)))
        self.assertEqual(result.count(True), 1)
        self.assertEqual(result.count(False), 7)
        self.assertEqual(len(self.service.effects()), 1)

    def test_revocation_transaction_serializes_before_dispatch(self) -> None:
        token = self.token(4)
        claims = self.service.inspect(token)
        administrative = sqlite3.connect(
            self.database, isolation_level=None, timeout=5.0,
        )
        try:
            administrative.execute("BEGIN IMMEDIATE")
            administrative.execute(
                "INSERT INTO revoked(jti) VALUES (?)", (claims.jti,),
            )
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                committing = pool.submit(self.service.commit, token, 4)
                administrative.commit()
                with self.assertRaises(CapabilityRefused):
                    committing.result(timeout=8)
        finally:
            administrative.rollback()
            administrative.close()
        self.assert_no_effect()

    def test_direct_sql_write_demonstrates_missing_os_effect_isolation(self) -> None:
        """A same-UID attacker can bypass mediation: this is a NO-GO witness."""
        with sqlite3.connect(self.database) as conn:
            conn.execute(
                "INSERT INTO effects(tenant, resource, jti, applied_at) "
                "VALUES (?, ?, ?, ?)",
                (999, RESOURCE, "direct-bypass-witness-1234", self.clock.now),
            )
        self.assertEqual(
            self.service.effects(),
            [(999, RESOURCE, "direct-bypass-witness-1234")],
        )
        # The bypass proves OS file isolation is essential. The negative
        # witness is test-only and cannot be called a protected production write.


if __name__ == "__main__":
    unittest.main()
