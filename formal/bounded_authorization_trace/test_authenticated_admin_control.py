"""Independent transactional tests for signed administration and effect order.

The tests use real SQLite transactions and Ed25519 signatures. They are
development evidence for one CPython/SQLite implementation, not a refinement
proof of the Lean transition system or deployed Linux security.
"""

from __future__ import annotations

import concurrent.futures
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authenticated_admin_control import (
    AdminRefused, AuthenticatedAdministrator, command_body, sign_command,
)
from transactional_effect_reference import (
    CapabilityRefused, ReferenceIssuer, ReferenceStore, RegistryAdministrator,
)


class AdminControlTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / "protected.sqlite3"
        self.now = 1800000000
        self.signer = Ed25519PrivateKey.generate()
        self.issuer = ReferenceIssuer(Ed25519PrivateKey.generate(), kid="issuer-2026")
        admin = RegistryAdministrator(self.database)
        admin.initialize()
        admin.install_public_key(self.issuer.kid, self.issuer.public_key_bytes())
        self.store = ReferenceStore(self.database, clock=lambda: self.now)
        self.control = AuthenticatedAdministrator(
            self.database, self.signer.public_key().public_bytes_raw(),
            clock=lambda: self.now,
        )
        self.control.initialize()

    def cap(self, jti: str, *, issuer: ReferenceIssuer | None = None) -> str:
        return (issuer or self.issuer).issue(
            tenant=4, jti=jti, issued_at=self.now, expires_at=self.now + 50,
        )

    def cmd(
        self, seq: int, action: str, subject: str, *,
        key: str | None = None, signer: Ed25519PrivateKey | None = None,
        issued_at: int | None = None, expires_at: int | None = None,
    ) -> bytes:
        body = command_body(
            sequence=seq, action=action, subject=subject, public_key=key,
            issued_at=self.now if issued_at is None else issued_at,
            expires_at=self.now + 50 if expires_at is None else expires_at,
        )
        return sign_command(signer or self.signer, body)

    def journal(self) -> list[tuple[str, str]]:
        with sqlite3.connect(self.database) as conn:
            return conn.execute(
                "SELECT kind, subject FROM boundary_journal ORDER BY serial"
            ).fetchall()

    def test_revocation_precedes_actual_effect(self) -> None:
        jti = "revoke-before-write-0001"
        token = self.cap(jti)
        self.store.inspect(token)
        self.assertEqual(self.control.apply(self.cmd(1, "revoke", jti)), 1)
        with self.assertRaises(CapabilityRefused):
            self.store.commit(token, 4)
        self.assertEqual(self.store.effects(), [])
        self.assertEqual(self.journal(), [("admin-revoke", jti)])

    def test_commit_precedes_revocation_and_history_survives(self) -> None:
        jti = "write-before-revoke-0001"
        token = self.cap(jti)
        self.store.commit(token, 4)
        self.control.apply(self.cmd(1, "revoke", jti))
        self.assertEqual(len(self.store.effects()), 1)
        self.assertEqual(
            self.journal(), [("effect", jti), ("admin-revoke", jti)],
        )

    def test_invalid_signature_does_not_advance_sequence(self) -> None:
        jti = "forged-revocation-0001"
        forged = Ed25519PrivateKey.generate()
        with self.assertRaises(AdminRefused):
            self.control.apply(self.cmd(1, "revoke", jti, signer=forged))
        self.assertEqual(self.journal(), [])
        self.assertEqual(self.control.apply(self.cmd(1, "revoke", jti)), 1)

    def test_replay_and_gap_refused(self) -> None:
        jti = "replay-admin-identifier-01"
        with self.assertRaises(AdminRefused):
            self.control.apply(self.cmd(2, "revoke", jti))
        message = self.cmd(1, "revoke", jti)
        self.control.apply(message)
        with self.assertRaises(AdminRefused):
            self.control.apply(message)
        self.assertEqual(self.journal(), [("admin-revoke", jti)])

    def test_expired_or_future_administration_refused(self) -> None:
        jti = "stale-administration-001"
        with self.assertRaises(AdminRefused):
            self.control.apply(
                self.cmd(1, "revoke", jti, issued_at=self.now - 70,
                         expires_at=self.now - 20)
            )
        with self.assertRaises(AdminRefused):
            self.control.apply(
                self.cmd(1, "revoke", jti, issued_at=self.now + 1,
                         expires_at=self.now + 30)
            )
        self.assertEqual(self.journal(), [])

    def test_deactivation_prevents_next_effect(self) -> None:
        token = self.cap("token-after-deactivation-01")
        self.control.apply(self.cmd(1, "deactivate", self.issuer.kid))
        with self.assertRaises(CapabilityRefused):
            self.store.commit(token, 4)
        self.assertEqual(self.store.effects(), [])

    def test_signed_key_installation_and_rotation(self) -> None:
        rotated = ReferenceIssuer(Ed25519PrivateKey.generate(), kid="rotated-issuer")
        token = self.cap("token-under-rotated-key-01", issuer=rotated)
        with self.assertRaises(CapabilityRefused):
            self.store.commit(token, 4)
        self.control.apply(self.cmd(
            1, "install", rotated.kid, key=rotated.public_key_bytes().hex(),
        ))
        self.store.commit(token, 4)
        self.assertEqual(len(self.store.effects()), 1)
        self.assertEqual(
            self.journal(),
            [("admin-install", rotated.kid), ("effect", "token-under-rotated-key-01")],
        )

    def test_noncanonical_packet_refused(self) -> None:
        packet = self.cmd(1, "revoke", "noncanonical-packet-0001")
        with self.assertRaises(AdminRefused):
            self.control.apply(packet.replace(b":", b": ", 1))
        with self.assertRaises(AdminRefused):
            self.control.apply(packet + b"\n")
        self.assertEqual(self.journal(), [])

    def test_concurrent_revoke_commit_order_is_reflected_in_journal(self) -> None:
        for i in range(16):
            jti = f"concurrent-race-{i:024d}"
            token = self.cap(jti)
            barrier = threading.Barrier(2)

            def commit() -> bool:
                barrier.wait(timeout=3)
                try:
                    self.store.commit(token, 4)
                    return True
                except CapabilityRefused:
                    return False

            def revoke() -> None:
                barrier.wait(timeout=3)
                self.control.apply(self.cmd(i + 1, "revoke", jti))

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(commit)
                f2 = pool.submit(revoke)
                accepted = f1.result(timeout=10)
                f2.result(timeout=10)
            with sqlite3.connect(self.database) as conn:
                history = conn.execute(
                    "SELECT kind FROM boundary_journal WHERE subject=? "
                    "ORDER BY serial", (jti,),
                ).fetchall()
            self.assertIn(history, [
                [("admin-revoke",)],
                [("effect",), ("admin-revoke",)],
            ])
            self.assertEqual(accepted, history[0] == ("effect",))


if __name__ == "__main__":
    unittest.main()
