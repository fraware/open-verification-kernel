#!/usr/bin/env python3
"""Development-only multi-UID issuer/admin/dispatch test client.

The runner stages two independent ephemeral identities: an ordinary application
issuer and an administrator signer owned by a different test UID. No private
administrator key is passed to the application or effect worker. A privileged
CI setup account is still trusted and is explicitly outside this experiment's
attacker model.
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import socket
import struct
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authenticated_admin_control import command_body, sign_command
from test_isolated_effect_client import _call as effect_call
from transactional_effect_reference import ReferenceIssuer

INITIAL_KID = "isolated-test-key"
ROTATED_KID = "rotated-test-key"
RACE_COUNT = 8
RACE_PREFIX = "race-candidate-"


def _write(path: Path, data: bytes, mode: int) -> None:
    with path.open("xb") as handle:
        handle.write(data)
    os.chmod(path, mode)


def _token(issuer: ReferenceIssuer, jti: str, now: int) -> str:
    return issuer.issue(
        tenant=4, jti=jti, issued_at=now, expires_at=now + 110,
    )


def prepare_issuer(directory: Path) -> None:
    """Create app-held opaque tokens and public keys only, no stored issuer key."""
    if not directory.is_dir():
        raise ValueError("issuer output directory must already exist")
    initial = ReferenceIssuer(Ed25519PrivateKey.generate(), kid=INITIAL_KID)
    rotated = ReferenceIssuer(Ed25519PrivateKey.generate(), kid=ROTATED_KID)
    now = int(time.time())
    tokens = {
        "pre": _token(initial, "revoke-before-write-00000001", now),
        "post": _token(initial, "write-before-revoke-00000001", now),
        "deactivated": _token(initial, "after-key-disable-00000001", now),
        "rotated": _token(rotated, "rotated-key-write-00000001", now),
    }
    for i in range(RACE_COUNT):
        tokens[f"race{i}"] = _token(
            initial, f"{RACE_PREFIX}{i:016d}", now,
        )
    _write(directory / "public-key.hex",
           (initial.public_key_bytes().hex() + "\n").encode("ascii"), 0o644)
    _write(directory / "rotated-public-key.hex",
           (rotated.public_key_bytes().hex() + "\n").encode("ascii"), 0o644)
    _write(directory / "bearer-admin-test.json",
           (json.dumps(tokens, sort_keys=True) + "\n").encode("ascii"), 0o600)


def prepare_admin(directory: Path) -> None:
    """Run as the separately provisioned administrator UID."""
    mode = directory.stat().st_mode & 0o777
    if not directory.is_dir() or directory.stat().st_uid != os.geteuid() or mode != 0o700:
        raise ValueError("administrator key directory must be UID-owned mode 0700")
    signer = Ed25519PrivateKey.generate()
    _write(
        directory / "secret.raw",
        signer.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        0o600,
    )
    _write(
        directory / "public-key.hex",
        (signer.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex() + "\n").encode("ascii"),
        0o644,
    )


def _admin_call(path: Path, wire: bytes) -> dict[str, object]:
    if len(wire) > 4096:
        raise ValueError("bounded admin IPC command exceeded limit")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4.0)
        conn.connect(str(path))
        raw_peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        _pid, peer_uid, _gid = struct.unpack("3i", raw_peer)
        if peer_uid != pwd.getpwnam("nobody").pw_uid:
            raise AssertionError("administrative endpoint has untrusted service UID")
        conn.sendall(wire)
        with conn.makefile("rb") as stream:
            reply = stream.readline(4097)
    if not reply or len(reply) > 4096 or not reply.endswith(b"\n"):
        raise AssertionError("missing or malformed admin reply")
    parsed = json.loads(reply)
    if type(parsed) is not dict:
        raise AssertionError("invalid admin reply type")
    return parsed


def _wait_for_socket(path: Path) -> None:
    for _ in range(160):
        if path.is_socket():
            return
        time.sleep(0.05)
    raise RuntimeError(f"socket never appeared: {path}")


def _check_response(response: dict[str, object], expect: str) -> None:
    if expect == "allow" and response.get("ok") is not True:
        raise AssertionError(f"expected success, saw: {response}")
    if expect == "deny" and response != {
        "ok": False, "reason": "authorization_refused"
    }:
        raise AssertionError(f"expected refusal, saw: {response}")
    if expect == "either" and type(response.get("ok")) is not bool:
        raise AssertionError(f"invalid race response: {response}")
    print(json.dumps(response, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("prepare-issuer", "prepare-admin"):
        p = sub.add_parser(name)
        p.add_argument("--out", type=Path, required=True)
    effect = sub.add_parser("effect")
    effect.add_argument("--out", type=Path, required=True)
    effect.add_argument("--socket", type=Path, required=True)
    effect.add_argument("--name", required=True)
    effect.add_argument("--expect", choices=("allow", "deny", "either"), required=True)
    admin = sub.add_parser("admin")
    admin.add_argument("--out", type=Path, required=True)
    admin.add_argument("--socket", type=Path, required=True)
    admin.add_argument("--action", choices=("revoke", "deactivate", "install"), required=True)
    admin.add_argument("--subject", required=True)
    admin.add_argument("--sequence", type=int, required=True)
    admin.add_argument("--public-key-file", type=Path)
    admin.add_argument("--expect", choices=("allow", "deny"), required=True)
    attack = sub.add_parser("app-attack")
    attack.add_argument("--socket", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.mode == "prepare-issuer":
        prepare_issuer(args.out)
    elif args.mode == "prepare-admin":
        prepare_admin(args.out)
    elif args.mode == "effect":
        _wait_for_socket(args.socket)
        tokens = json.loads((args.out / "bearer-admin-test.json").read_text(
            encoding="ascii",
        ))
        token = tokens[args.name]
        _check_response(effect_call(args.socket, token, 4), args.expect)
    elif args.mode == "admin":
        _wait_for_socket(args.socket)
        private_path = args.out / "secret.raw"
        if private_path.stat().st_uid != os.geteuid():
            raise PermissionError("administrator signing key is not UID-owned")
        key = Ed25519PrivateKey.from_private_bytes(private_path.read_bytes())
        public_key = None
        if args.public_key_file is not None:
            public_key = args.public_key_file.read_text(encoding="ascii").strip()
        now = int(time.time())
        body = command_body(
            sequence=args.sequence, action=args.action, subject=args.subject,
            issued_at=now, expires_at=now + 45, public_key=public_key,
        )
        _check_response(
            _admin_call(args.socket, sign_command(key, body)), args.expect,
        )
    else:
        _wait_for_socket(args.socket)
        # An application lacking the separately approved UID must fail even
        # when presenting a syntactically valid-looking administrative request.
        _check_response(
            _admin_call(args.socket, b'{"body":{},"signature":"bogus"}\n'),
            "deny",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
