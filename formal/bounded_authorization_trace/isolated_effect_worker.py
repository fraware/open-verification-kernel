#!/usr/bin/env python3
"""Linux-only development reference: signed effects in a distinct OS identity.

The daemon accepts ONLY a bounded JSON {tenant, token} dispatch request over a
Unix socket. It owns a SQLite database in an owner-only directory and keeps
only a provisioned Ed25519 public key. An unprivileged application UID must be
different from this service UID, and raw SQLite writes from the application
are denied by file-system permissions.

This is not a hardened production daemon: it uses a test bootstrap, lacks a
real independently authenticated key provisioning channel, rate limiting,
supervision, audit/log retention and deployed software supply-chain attestation.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import socketserver
import stat
import struct
import sys
from pathlib import Path
from typing import Any

from transactional_effect_reference import (
    CapabilityRefused, ReferenceStore, RegistryAdministrator,
)

MAX_REQUEST_BYTES = 4096
MAX_RESPONSES = 16


def _validate_owned_path(path: Path, *, mode: int) -> None:
    meta = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(meta.st_mode):
        raise ValueError(f"{path} is not a plain directory")
    if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != mode:
        raise ValueError(f"{path} is not isolated under expected owner and mode")


class _SocketHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        worker: "IsolatedEffectServer" = self.server  # type: ignore[assignment]
        self.request.settimeout(4.0)
        result: dict[str, Any]
        try:
            if not hasattr(socket, "SO_PEERCRED"):
                raise CapabilityRefused("Linux peer identity unavailable")
            raw_peer = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            _pid, peer_uid, _peer_gid = struct.unpack("3i", raw_peer)
            if peer_uid != worker.client_uid:
                raise CapabilityRefused("unexpected unprivileged client UID")

            raw = self.rfile.readline(MAX_REQUEST_BYTES + 1)
            if not raw or len(raw) > MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
                raise CapabilityRefused("invalid bounded protocol record")
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeError, ValueError, TypeError) as exc:
                raise CapabilityRefused("invalid JSON request") from exc
            if type(payload) is not dict or set(payload) != {"tenant", "token"}:
                raise CapabilityRefused("unexpected request operation")
            if type(payload["tenant"]) is not int:
                raise CapabilityRefused("tenant must be a strict integer")
            if type(payload["token"]) is not str:
                raise CapabilityRefused("opaque capability must be a string")
            event_id = worker.store.commit(payload["token"], payload["tenant"])
            result = {"ok": True, "event_id": event_id}
        except (CapabilityRefused, ValueError, OSError):
            result = {"ok": False, "reason": "authorization_refused"}
        response = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.wfile.write(response + b"\n")
        worker.processed_requests += 1


class IsolatedEffectServer(socketserver.UnixStreamServer):
    allow_reuse_address = False

    def __init__(
        self, path: str, store: ReferenceStore, client_uid: int,
    ) -> None:
        self.store = store
        self.client_uid = client_uid
        self.processed_requests = 0
        super().__init__(path, _SocketHandler)
        self.timeout = 6.0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--public-key-hex", required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--client-uid", type=int, required=True)
    parser.add_argument("--max-requests", type=int, default=4)
    args = parser.parse_args(argv)

    if not sys.platform.startswith("linux") or os.geteuid() == 0:
        parser.error("service must run as nonroot Linux user")
    if args.client_uid in (0, os.geteuid()) or args.client_uid < 0:
        parser.error("app process must have a separate, nonroot OS UID")
    if args.max_requests < 1 or args.max_requests > MAX_RESPONSES:
        parser.error("bounded test server accepts 1-16 requests")

    db_dir = args.db.parent.resolve()
    socket_dir = args.socket.parent.resolve()
    _validate_owned_path(db_dir, mode=0o700)
    _validate_owned_path(socket_dir, mode=0o755)
    if args.db.is_symlink() or args.socket.is_symlink():
        parser.error("symlinked database or socket is unsupported")
    if args.db.exists() or args.socket.exists():
        parser.error("effect store and IPC endpoint must be fresh")
    try:
        public_key = bytes.fromhex(args.public_key_hex)
    except ValueError:
        parser.error("invalid public key encoding")
    if len(public_key) != 32:
        parser.error("expected exact raw Ed25519 32-byte public key")

    # Admin code is used for one-time, test-only service bootstrap. No
    # administrative request is exposed over the unprivileged IPC protocol.
    administrator = RegistryAdministrator(args.db)
    administrator.initialize()
    administrator.install_public_key(args.key_id, public_key)
    os.chmod(args.db, 0o600)
    store = ReferenceStore(args.db)
    with IsolatedEffectServer(str(args.socket), store, args.client_uid) as server:
        os.chmod(args.socket, 0o666)
        for expected_count in range(1, args.max_requests + 1):
            server.handle_request()
            if server.processed_requests != expected_count:
                raise RuntimeError(
                    "effect service timed out or failed to handle every expected request"
                )
    args.socket.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
