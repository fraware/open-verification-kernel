#!/usr/bin/env python3
"""Unprivileged Linux client for the separate-UID reference effect service.

Two modes:
- prepare: generate a fresh in-memory Ed25519 issuer and short-lived signed
  tenant capability; export only its public key and bearer token.
- exercise: run four bounded socket requests and demonstrate lack of raw DB
  file access from the application's OS identity.

This test relies on an externally provisioned OS user and filesystem ACLs;
the test harness uses sudo only to provision and later inspect the server UID.
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import socket
import struct
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from transactional_effect_reference import ReferenceIssuer

KEY_ID = "isolated-test-key"


def prepare(directory: Path) -> None:
    if not directory.is_dir():
        raise ValueError("the test data output directory must already exist")
    issuer = ReferenceIssuer(Ed25519PrivateKey.generate(), kid=KEY_ID)
    now = int(time.time())
    token = issuer.issue(
        tenant=4,
        issued_at=now,
        expires_at=now + 90,
        jti="isolated-service-capability-1234567",
    )
    public_path = directory / "public-key.hex"
    public_path.write_text(issuer.public_key_bytes().hex() + "\n", encoding="ascii")
    os.chmod(public_path, 0o644)
    bearer_path = directory / "bearer.json"
    bearer_path.write_text(json.dumps({"token": token}) + "\n", encoding="ascii")
    os.chmod(bearer_path, 0o600)
    print("prepared test-only issuer; no private key material persisted")


def _call(path: Path, token: str, tenant: int) -> dict[str, object]:
    record = (json.dumps({"token": token, "tenant": tenant}) + "\n").encode("utf-8")
    if len(record) > 4096:
        raise AssertionError("protocol request is over budget")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4.0)
        conn.connect(str(path))
        # The client independently expects the service to run under nobody,
        # not under the unprivileged application's own OS identity.
        credentials = conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, 12,
        )
        _pid, server_uid, _server_gid = struct.unpack("3i", credentials)
        if server_uid != pwd.getpwnam("nobody").pw_uid:
            raise AssertionError("connected endpoint has untrusted service UID")
        conn.sendall(record)
        with conn.makefile("rb") as handle:
            raw = handle.readline(4097)
    if not raw or len(raw) > 4096 or not raw.endswith(b"\n"):
        raise AssertionError("worker response is missing or oversized")
    response = json.loads(raw)
    if type(response) is not dict or set(response) not in (
        {"ok", "event_id"}, {"ok", "reason"},
    ):
        raise AssertionError("invalid bounded worker response")
    return response


def exercise(directory: Path, socket_path: Path, private_db_path: Path) -> None:
    token = json.loads((directory / "bearer.json").read_text(encoding="ascii"))["token"]

    # Wait for the worker-owned IPC file; do not contact the private DB.
    for _ in range(120):
        if socket_path.is_socket():
            break
        time.sleep(0.05)
    if not socket_path.is_socket():
        raise AssertionError("worker IPC endpoint did not become ready")

    if os.geteuid() == 0:
        raise AssertionError("application test must run as nonroot")
    # Ownership of a child socket directory is insufficient if the client
    # can rename the directory through a writable parent directory.
    try:
        os.rename(
            socket_path.parent,
            socket_path.parent.with_name("app-controlled-hijack"),
        )
    except PermissionError:
        pass
    else:
        raise AssertionError("application could replace the service socket directory")
    for protected_file in (
        directory / "code" / "isolated_effect_worker.py",
        directory / "public-key.hex",
    ):
        try:
            with protected_file.open("ab") as output:
                output.write(b"altered")
        except PermissionError:
            pass
        else:
            raise AssertionError(f"unprivileged app could modify {protected_file}")
    try:
        private_db_path.parent.iterdir().__next__()
    except PermissionError:
        pass
    else:
        raise AssertionError("application identity can traverse the private DB directory")

    try:
        connection = sqlite3.connect(private_db_path)
    except sqlite3.OperationalError:
        pass
    else:
        connection.close()
        raise AssertionError("application identity has direct SQLite database access")

    # Exactly four socket connections: wrong tenant, authorized effect,
    # consumed nonce replay, and corrupted capability.
    wrong = _call(socket_path, token, 5)
    if wrong != {"ok": False, "reason": "authorization_refused"}:
        raise AssertionError(f"cross-tenant effect incorrectly permitted: {wrong}")

    correct = _call(socket_path, token, 4)
    if correct != {"ok": True, "event_id": 1}:
        raise AssertionError(f"signed effect did not commit exactly once: {correct}")

    replay = _call(socket_path, token, 4)
    if replay != {"ok": False, "reason": "authorization_refused"}:
        raise AssertionError(f"same-credential replay incorrectly permitted: {replay}")

    corrupt = _call(socket_path, token + "!", 4)
    if corrupt != {"ok": False, "reason": "authorization_refused"}:
        raise AssertionError(f"corrupt credential incorrectly permitted: {corrupt}")

    print("separate-UID effect boundary: denied raw DB, signed one-write effect passed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("exercise")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--socket", type=Path, required=True)
    p.add_argument("--db", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.mode == "prepare":
        prepare(args.out)
    else:
        exercise(args.out, args.socket, args.db)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
