"""Research-only, signed administration of an isolated transactional effect store.

Authorization comprises a pinned administrator Ed25519 public key, a distinct
Linux peer UID (enforced by the socket server), a short-lived canonical
command and a persistent monotonically increasing sequence. Administrative
state mutations share SQLite's BEGIN IMMEDIATE writer lock with effect commits.
The SQLite trigger records effect INSERTs in the same transaction, enabling
independent readback of the actual serialization order.

The bootstrap administrator identity, OS, SQLite, clock and cryptographic
implementation are external trusted premises, not proven here.
"""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ADMIN_CONTEXT = b"OVK-ISOLATED-ADMIN-V1\x00"
ADMIN_AUDIENCE = "ovk-isolated-effect-administration"
MAX_ADMIN_COMMAND_BYTES = 4096
MAX_ADMIN_TTL_SECONDS = 60
_ALLOWED_ACTIONS = frozenset({"revoke", "deactivate", "install"})
_COMMAND_FIELDS = frozenset({
    "v", "aud", "sequence", "action", "subject", "public_key",
    "issued_at", "expires_at",
})
_IDENTIFIER = re.compile(r"[A-Za-z0-9._:-]{16,128}\Z")
_KID = re.compile(r"[A-Za-z0-9._-]{1,48}\Z")
_HEX_KEY = re.compile(r"[0-9a-f]{64}\Z")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+\Z")


class AdminRefused(ValueError):
    """Malformed, unauthenticated, stale or incorrectly ordered administration."""


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise AdminRefused(message)


def _canonical(obj: object) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unb64url(value: str) -> bytes:
    _check(
        type(value) is str and 1 <= len(value) <= 128 and
        _BASE64URL.fullmatch(value) is not None, "invalid signature encoding",
    )
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise AdminRefused("invalid signature encoding") from exc
    _check(_b64url(decoded) == value and len(decoded) == 64,
           "noncanonical or incorrectly sized signature")
    return decoded


def command_body(
    *, sequence: int, action: str, subject: str,
    issued_at: int, expires_at: int, public_key: str | None = None,
) -> dict[str, object]:
    """Construct one complete administrative command; no implicit defaults."""
    _check(type(sequence) is int and 1 <= sequence <= 2**63 - 1,
           "invalid command sequence")
    _check(type(action) is str and action in _ALLOWED_ACTIONS,
           "unsupported administration")
    _check(type(subject) is str, "invalid subject type")
    if action == "revoke":
        _check(_IDENTIFIER.fullmatch(subject) is not None, "invalid token ID")
    else:
        _check(_KID.fullmatch(subject) is not None, "invalid issuer key ID")
    if action == "install":
        _check(
            type(public_key) is str and _HEX_KEY.fullmatch(public_key) is not None,
            "invalid installed public key encoding",
        )
    else:
        _check(public_key is None, "unexpected public key on non-install command")
    _check(
        type(issued_at) is int and type(expires_at) is int and
        0 <= issued_at < expires_at <= 2**63 - 1 and
        expires_at - issued_at <= MAX_ADMIN_TTL_SECONDS,
        "invalid administrative validity interval",
    )
    return {
        "v": 1, "aud": ADMIN_AUDIENCE, "sequence": sequence,
        "action": action, "subject": subject, "public_key": public_key,
        "issued_at": issued_at, "expires_at": expires_at,
    }


def sign_command(private_key: Ed25519PrivateKey, body: dict[str, object]) -> bytes:
    """Sign the canonical command with a domain-separated administrator key."""
    payload = _canonical(body)
    signature = private_key.sign(ADMIN_CONTEXT + payload)
    return _canonical({"body": body, "signature": _b64url(signature)}) + b"\n"


class AuthenticatedAdministrator:
    """Authenticated admin mutations with exact SQL transactional ordering."""

    def __init__(
        self, database: Path, public_key: bytes,
        *, clock: Callable[[], int] | None = None,
    ) -> None:
        _check(type(public_key) is bytes and len(public_key) == 32,
               "expected a pinned Ed25519 public key")
        self.database = database
        self.verifier = Ed25519PublicKey.from_public_bytes(public_key)
        self.clock = clock if clock is not None else lambda: int(time.time())

    def _open(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.database, isolation_level=None, timeout=5.0)
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self) -> None:
        """Bootstrap once after the effect schema exists, before serving IPC."""
        conn = self._open()
        try:
            conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE admin_sequence (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    last_sequence INTEGER NOT NULL CHECK(last_sequence >= 0)
                );
                INSERT INTO admin_sequence(id, last_sequence) VALUES (1, 0);
                CREATE TABLE boundary_journal (
                    serial INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    subject TEXT NOT NULL
                );
                CREATE TRIGGER journal_effect_commit AFTER INSERT ON effects
                BEGIN
                    INSERT INTO boundary_journal(kind, subject)
                    VALUES ('effect', NEW.jti);
                END;
                COMMIT;
                """
            )
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def apply(self, wire: bytes) -> int:
        """Verify and commit command and sequence in one serialized transaction.

        Returns the committed command sequence. Authentication or sequencing
        failures perform no administrative mutation and consume no sequence.
        """
        _check(type(wire) is bytes and 0 < len(wire) <= MAX_ADMIN_COMMAND_BYTES,
               "invalid administrative message size")
        _check(wire.endswith(b"\n"), "administrative message lacks delimiter")
        try:
            packet = json.loads(wire[:-1].decode("ascii"))
            _check(type(packet) is dict and set(packet) == {"body", "signature"},
                   "malformed administrative packet")
            _check(_canonical(packet) == wire[:-1], "noncanonical packet")
            body = packet["body"]
            _check(type(body) is dict and set(body) == _COMMAND_FIELDS,
                   "unexpected or missing command fields")
            _check(
                type(body["v"]) is int and body["v"] == 1 and
                type(body["aud"]) is str and body["aud"] == ADMIN_AUDIENCE,
                "invalid administrative domain",
            )
            expected = command_body(
                sequence=body["sequence"], action=body["action"],
                subject=body["subject"], issued_at=body["issued_at"],
                expires_at=body["expires_at"], public_key=body["public_key"],
            )
            _check(body == expected, "noncanonical administrative body")
            signature = _unb64url(packet["signature"])
        except (UnicodeError, ValueError, TypeError, OverflowError) as exc:
            raise AdminRefused("invalid administrative command") from exc

        conn = self._open()
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                self.verifier.verify(signature, ADMIN_CONTEXT + _canonical(body))
            except InvalidSignature as exc:
                raise AdminRefused("administrator signature invalid") from exc

            now = self.clock()
            _check(type(now) is int and 0 <= now <= 2**63 - 1,
                   "untrusted administrative clock")
            _check(
                body["issued_at"] <= now < body["expires_at"],
                "administrator command expired or not yet valid",
            )
            current = conn.execute(
                "SELECT last_sequence FROM admin_sequence WHERE id=1"
            ).fetchone()
            _check(current is not None and body["sequence"] == current[0] + 1,
                   "stale, replayed or out-of-order administration")

            action, subject = body["action"], body["subject"]
            if action == "revoke":
                conn.execute("INSERT OR IGNORE INTO revoked(jti) VALUES (?)",
                             (subject,))
            elif action == "deactivate":
                changed = conn.execute(
                    "UPDATE issuer_keys SET active=0 WHERE kid=? AND active=1",
                    (subject,),
                )
                _check(changed.rowcount == 1, "unknown or inactive issuer key")
            else:
                pub = bytes.fromhex(body["public_key"])
                Ed25519PublicKey.from_public_bytes(pub)
                conn.execute(
                    "INSERT INTO issuer_keys(kid, public_key, active) "
                    "VALUES (?, ?, 1)", (subject, pub),
                )

            conn.execute("UPDATE admin_sequence SET last_sequence=? WHERE id=1",
                         (body["sequence"],))
            conn.execute(
                "INSERT INTO boundary_journal(kind,subject) VALUES (?,?)",
                ("admin-" + action, subject),
            )
            conn.commit()
            return body["sequence"]
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
