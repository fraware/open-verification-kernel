"""Finite differential test of the Lean temporal transition contract vs SQLite.

The reference model here is independently written Python, not executable Lean.
This is empirical conformance evidence over selected three-action schedules,
and does not prove that the real DB, Ed25519 or clock implements the Lean model.
"""

from __future__ import annotations

import itertools
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from transactional_effect_reference import (
    CapabilityRefused, ReferenceIssuer, ReferenceStore, RegistryAdministrator,
    RESOURCE,
)


@dataclass
class ExpectedState:
    clock: int = 1800000000
    key_active: bool = True
    revoked: bool = False
    consumed: bool = False
    effects: list[tuple[int, str, str]] = field(default_factory=list)

    def commit(self, *, tenant: int, jti: str, expires_at: int) -> bool:
        accepted = (
            self.key_active and not self.revoked and not self.consumed
            and self.clock < expires_at
        )
        if accepted:
            self.consumed = True
            self.effects.append((tenant, RESOURCE, jti))
        return accepted


class Clock:
    def __init__(self) -> None:
        self.now = 1800000000

    def __call__(self) -> int:
        return self.now


class TemporalDifferentialTests(unittest.TestCase):
    def test_all_three_operation_schedules_against_persistent_effects(self) -> None:
        actions = ("commit", "revoke_token", "deactivate_key", "expire_clock")
        total_schedules = 0
        total_refused = 0
        for schedule in itertools.product(actions, repeat=3):
            total_schedules += 1
            with self.subTest(schedule=schedule), tempfile.TemporaryDirectory() as directory:
                db = Path(directory) / "transactional.sqlite3"
                clock = Clock()
                administrator = RegistryAdministrator(db, clock=clock)
                administrator.initialize()
                issuer = ReferenceIssuer(
                    Ed25519PrivateKey.generate(), kid="finite-issuer",
                )
                administrator.install_public_key(
                    issuer.kid, issuer.public_key_bytes(),
                )
                store = ReferenceStore(db, clock=clock)
                jti = "finite-temporal-test-token-12345"
                expires_at = clock.now + 60
                token = issuer.issue(
                    tenant=4, jti=jti, issued_at=clock.now, expires_at=expires_at,
                )
                expected = ExpectedState()
                for action in schedule:
                    if action == "commit":
                        should_accept = expected.commit(
                            tenant=4, jti=jti, expires_at=expires_at,
                        )
                        try:
                            store.commit(token, 4)
                            actually_accepted = True
                        except CapabilityRefused:
                            actually_accepted = False
                            total_refused += 1
                        self.assertEqual(actually_accepted, should_accept)
                    elif action == "revoke_token":
                        administrator.revoke(jti)
                        expected.revoked = True
                    elif action == "deactivate_key":
                        if expected.key_active:
                            administrator.deactivate_public_key(issuer.kid)
                            expected.key_active = False
                        else:
                            with self.assertRaises(CapabilityRefused):
                                administrator.deactivate_public_key(issuer.kid)
                    elif action == "expire_clock":
                        clock.now = expires_at
                        expected.clock = expires_at
                    self.assertEqual(store.effects(), expected.effects)
        self.assertEqual(total_schedules, 64)
        self.assertGreater(total_refused, 0)


if __name__ == "__main__":
    unittest.main()
