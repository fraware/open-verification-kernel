"""Ed25519 capability verification and transactional SQLite reference effect service.

Development-only reference implementation. The signing key is not stored in the
effect service: the server accepts only Ed25519 public keys. Revocation, expiry,
one-time replay protection, tenant matching and the protected SQL INSERT share
one SQLite BEGIN IMMEDIATE transaction, providing a serializable order for
these operations under the configured SQLite database.

A same-UID attacker with raw SQLite write access bypasses this code. It does
not prove complete effect mediation, trusted clocks, OS process isolation,
provider authenticity, CPython semantics or production reliance.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

ISSUER = "ovk-reference-issuer"
AUDIENCE = "ovk-protected-effect-reference"
OPERATION = "tenant.write"
RESOURCE = "account-record"
MAX_TTL_SECONDS = 120
MAX_TOKEN_BYTES = 3072
MESSAGE_CONTEXT = b"OVK-REFERENCE-CAPABILITY-V1\x00"
_CAP_FIELDS = frozenset({
    "v", "iss", "aud", "kid", "tenant", "op", "resource", "jti",
    "iat", "nbf", "exp",
})
_IDENTIFIER = re.compile(r"[A-Za-z0-9._:-]{16,128}\Z")
_KID = re.compile(r"[A-Za-z0-9._-]{1,48}\Z")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+\Z")


class CapabilityRefused(ValueError):
    """The capability or its transactional authorization is invalid."""


def _check(condition: bool, reason: str) -> None:
    if not condition:
        raise CapabilityRefused(reason)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(text: str, *, max_chars: int) -> bytes:
    _check(isinstance(text, str) and 1 <= len(text) <= max_chars,
           "invalid encoded token field size")
    _check(_BASE64URL.fullmatch(text) is not None, "non-URL-safe token encoding")
    try:
        value = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, binascii.Error) as exc:
        raise CapabilityRefused("invalid URL-safe base64") from exc
    _check(_b64url(value) == text, "noncanonical base64url")
    return value


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        _check(key not in result, "duplicate JSON claim key")
        result[key] = value
    return result


def _json_bytes(claims: dict[str, object]) -> bytes:
    return json.dumps(
        claims, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("ascii")


@dataclass(frozen=True)
class CapabilityClaims:
    tenant: int
    kid: str
    jti: str
    issued_at: int
    not_before: int
    expires_at: int

    def __post_init__(self) -> None:
        _check(type(self.tenant) is int and 0 <= self.tenant <= 2**63 - 1,
               "tenant must be a nonnegative SQLite-compatible integer")
        _check(isinstance(self.kid, str) and _KID.fullmatch(self.kid) is not None,
               "invalid issuer key identifier")
        _check(isinstance(self.jti, str) and _IDENTIFIER.fullmatch(self.jti) is not None,
               "invalid unique authorization identifier")
        for value in (self.issued_at, self.not_before, self.expires_at):
            _check(type(value) is int and 0 <= value <= 2**63 - 1,
                   "capability timestamps must be nonnegative integers")
        _check(self.issued_at <= self.not_before < self.expires_at,
               "capability interval is invalid")
        _check(self.expires_at - self.issued_at <= MAX_TTL_SECONDS,
               "capability validity exceeds maximum TTL")

    def payload(self) -> dict[str, object]:
        return {
            "v": 1, "iss": ISSUER, "aud": AUDIENCE, "kid": self.kid,
            "tenant": self.tenant, "op": OPERATION, "resource": RESOURCE,
            "jti": self.jti, "iat": self.issued_at, "nbf": self.not_before,
            "exp": self.expires_at,
        }


class ReferenceIssuer:
    """Test-only issuer: keep this private key outside the effect service."""

    def __init__(self, private_key: Ed25519PrivateKey, *, kid: str) -> None:
        _check(_KID.fullmatch(kid) is not None, "invalid key ID")
        self._private = private_key
        self.kid = kid

    def public_key_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def issue(
        self, *, tenant: int, jti: str, issued_at: int, expires_at: int,
        not_before: int | None = None,
    ) -> str:
        claims = CapabilityClaims(
            tenant=tenant, kid=self.kid, jti=jti, issued_at=issued_at,
            not_before=issued_at if not_before is None else not_before,
            expires_at=expires_at,
        )
        payload = _json_bytes(claims.payload())
        signature = self._private.sign(MESSAGE_CONTEXT + payload)
        return "cap1." + _b64url(payload) + "." + _b64url(signature)


def _decode_unsigned(token: str) -> tuple[dict[str, object], bytes, bytes]:
    _check(isinstance(token, str) and 0 < len(token) <= MAX_TOKEN_BYTES,
           "capability token exceeds bounded size")
    parts = token.split(".")
    _check(len(parts) == 3 and parts[0] == "cap1",
           "unsupported capability format")
    payload = _unb64url(parts[1], max_chars=2048)
    signature = _unb64url(parts[2], max_chars=96)
    _check(len(signature) == 64, "invalid Ed25519 signature length")
    try:
        parsed = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(CapabilityRefused("invalid number")),
        )
    except (UnicodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise CapabilityRefused("invalid JSON capability claims") from exc
    _check(type(parsed) is dict and frozenset(parsed) == _CAP_FIELDS,
           "unexpected or missing capability fields")
    _check(_json_bytes(parsed) == payload, "noncanonical signed JSON")
    _check(type(parsed["v"]) is int and parsed["v"] == 1, "wrong protocol version")
    _check(parsed["iss"] == ISSUER and type(parsed["iss"]) is str,
           "wrong issuer")
    _check(parsed["aud"] == AUDIENCE and type(parsed["aud"]) is str,
           "wrong audience")
    _check(parsed["op"] == OPERATION and type(parsed["op"]) is str,
           "wrong protected operation")
    _check(parsed["resource"] == RESOURCE and type(parsed["resource"]) is str,
           "wrong protected resource")
    return parsed, payload, signature


def _claims(parsed: dict[str, object]) -> CapabilityClaims:
    return CapabilityClaims(
        tenant=parsed["tenant"], kid=parsed["kid"], jti=parsed["jti"],
        issued_at=parsed["iat"], not_before=parsed["nbf"],
        expires_at=parsed["exp"],
    )


class _SQLiteAccess:
    """Shared SQLite connection mechanics, not an access-control boundary."""

    def __init__(
        self, database: Path, *,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.database = database
        self._clock = clock if clock is not None else lambda: int(time.time())

    def _open(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.database, isolation_level=None, timeout=5.0,
        )
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @staticmethod
    def _transaction(connection: sqlite3.Connection) -> None:
        connection.execute("BEGIN IMMEDIATE")



class RegistryAdministrator(_SQLiteAccess):
    """Explicit key/revocation administration, distinct from effect servicing.

    Python object separation does not isolate database privileges; the test
    process can access both roles. OS/service isolation remains outstanding.
    """

    def initialize(self) -> None:
        """Create a fresh reference database, never provision an issuer secret."""
        _check(not self.database.exists(), "database must be provisioned fresh")
        self.database.parent.mkdir(parents=True, exist_ok=True)
        conn = self._open()
        try:
            # sqlite3.executescript commits an existing transaction first.
            # Put BEGIN/COMMIT *inside* the script so schema setup is atomic.
            conn.executescript(
                """
                BEGIN IMMEDIATE;
                CREATE TABLE issuer_keys (
                    kid TEXT PRIMARY KEY NOT NULL,
                    public_key BLOB NOT NULL,
                    active INTEGER NOT NULL CHECK (active IN (0, 1))
                );
                CREATE TABLE revoked (
                    jti TEXT PRIMARY KEY NOT NULL
                );
                CREATE TABLE effects (
                    event_id INTEGER PRIMARY KEY,
                    tenant INTEGER NOT NULL CHECK (tenant >= 0),
                    resource TEXT NOT NULL,
                    jti TEXT NOT NULL UNIQUE,
                    applied_at INTEGER NOT NULL
                );
                COMMIT;
                """
            )
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def install_public_key(self, kid: str, public_key: bytes) -> None:
        """Reference administrative mutation, serialized with effect commits."""
        _check(isinstance(kid, str) and _KID.fullmatch(kid) is not None,
               "invalid key ID")
        _check(isinstance(public_key, bytes) and len(public_key) == 32,
               "Ed25519 public key must have exactly 32 bytes")
        Ed25519PublicKey.from_public_bytes(public_key)
        conn = self._open()
        try:
            self._transaction(conn)
            conn.execute(
                "INSERT INTO issuer_keys(kid, public_key, active) VALUES (?, ?, 1)",
                (kid, public_key),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def deactivate_public_key(self, kid: str) -> None:
        conn = self._open()
        try:
            self._transaction(conn)
            result = conn.execute(
                "UPDATE issuer_keys SET active=0 WHERE kid=? AND active=1",
                (kid,),
            )
            _check(result.rowcount == 1, "unknown or already inactive key")
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def revoke(self, jti: str) -> None:
        _check(isinstance(jti, str) and _IDENTIFIER.fullmatch(jti) is not None,
               "invalid revocation ID")
        conn = self._open()
        try:
            self._transaction(conn)
            conn.execute("INSERT OR IGNORE INTO revoked(jti) VALUES (?)", (jti,))
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()



class ReferenceStore(_SQLiteAccess):
    """Public-key verifier and durable effect dispatcher; no admin methods.

    A same-UID attacker with raw SQLite write access still bypasses this
    reference. Provisioning must occur under a distinct operating identity.
    """

    def _verify_locked(
        self, conn: sqlite3.Connection, token: str,
    ) -> tuple[CapabilityClaims, int]:
        raw, encoded, signature = _decode_unsigned(token)
        claim = _claims(raw)
        row = conn.execute(
            "SELECT public_key, active FROM issuer_keys WHERE kid=?",
            (claim.kid,),
        ).fetchone()
        _check(row is not None and row[1] == 1,
               "issuer key not trusted or revoked")
        try:
            Ed25519PublicKey.from_public_bytes(row[0]).verify(
                signature, MESSAGE_CONTEXT + encoded,
            )
        except (InvalidSignature, ValueError) as exc:
            raise CapabilityRefused("signature authentication failed") from exc
        now = self._clock()
        _check(type(now) is int and 0 <= now <= 2**63 - 1,
               "trusted clock returned invalid value")
        _check(claim.issued_at <= now and claim.not_before <= now < claim.expires_at,
               "capability expired or not yet valid")
        _check(
            conn.execute("SELECT 1 FROM revoked WHERE jti=?", (claim.jti,)).fetchone()
            is None, "capability revoked",
        )
        _check(
            conn.execute("SELECT 1 FROM effects WHERE jti=?", (claim.jti,)).fetchone()
            is None, "capability already consumed",
        )
        return claim, now

    def inspect(self, token: str) -> CapabilityClaims:
        """Advisory early verification; dispatch MUST revalidate transactionally."""
        conn = self._open()
        try:
            self._transaction(conn)
            claim, _now = self._verify_locked(conn, token)
            conn.commit()
            return claim
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def commit(self, token: str, requested_tenant: int) -> int:
        """The protected SQLite write and all auth checks linearize in one TX."""
        _check(type(requested_tenant) is int and 0 <= requested_tenant <= 2**63 - 1,
               "requested tenant is outside the modeled Nat/SQLite domain")
        conn = self._open()
        try:
            self._transaction(conn)
            claim, now = self._verify_locked(conn, token)
            _check(claim.tenant == requested_tenant,
                   "capability tenant does not match intended effect tenant")
            cursor = conn.execute(
                "INSERT INTO effects(tenant, resource, jti, applied_at) "
                "VALUES (?, ?, ?, ?)",
                (claim.tenant, RESOURCE, claim.jti, now),
            )
            event_id = cursor.lastrowid
            _check(type(event_id) is int, "effect event ID unavailable")
            conn.commit()
            return event_id
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def effects(self) -> list[tuple[int, str, str]]:
        """Read actual persisted writes; not an enforcement mechanism."""
        conn = self._open()
        try:
            return [
                (tenant, resource, jti)
                for tenant, resource, jti in conn.execute(
                    "SELECT tenant, resource, jti FROM effects ORDER BY event_id"
                )
            ]
        finally:
            conn.close()
