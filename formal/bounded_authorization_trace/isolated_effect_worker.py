#!/usr/bin/env python3
"""Development-only Linux separate-UID effect and authenticated admin worker.

The application socket dispatches only signed tenant effects. An optional
separate admin socket admits Ed25519-signed, short-lived, sequence-checked
revoke/deactivate/install commands from a different Linux UID. Both kinds of
mutation serialize under the same SQLite BEGIN IMMEDIATE writer lock.

This is a scoped experiment, not a production-hardened daemon or proof of the
Python/SQLite implementation's refinement to the Lean temporal model.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import socketserver
import sqlite3
import stat
import struct
import sys
import threading
from pathlib import Path
from typing import Any

from authenticated_admin_control import (
    AdminRefused,
    AuthenticatedAdministrator,
    MAX_ADMIN_COMMAND_BYTES,
)
from transactional_effect_reference import (
    CapabilityRefused,
    ReferenceStore,
    RegistryAdministrator,
)

MAX_REQUEST_BYTES = 4096
MAX_RESPONSES = 64
MAX_ADMIN_REQUESTS = 64


def _validate_owned_path(path: Path, *, mode: int) -> None:
    meta = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(meta.st_mode):
        raise ValueError(f"{path} is not a plain directory")
    if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != mode:
        raise ValueError(f"{path} is not isolated under expected owner and mode")


def _peer_uid(connection: socket.socket) -> int:
    if not hasattr(socket, "SO_PEERCRED"):
        raise CapabilityRefused("Linux peer identity unavailable")
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    _pid, peer_uid, _peer_gid = struct.unpack("3i", raw)
    return peer_uid


class _SocketHandler(socketserver.StreamRequestHandler):
    """The application has only one operation: commit a guarded effect."""

    def handle(self) -> None:
        worker: IsolatedEffectServer = self.server  # type: ignore[assignment]
        self.request.settimeout(4.0)
        result: dict[str, Any]
        try:
            if _peer_uid(self.request) != worker.client_uid:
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
        response = json.dumps(
            result, sort_keys=True, separators=(",", ":")
        ).encode("ascii")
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
        self.timeout = 20.0


class _AdminHandler(socketserver.StreamRequestHandler):
    """Administrative authority is independent of the application channel."""

    def handle(self) -> None:
        service: IsolatedAdminServer = self.server  # type: ignore[assignment]
        self.request.settimeout(4.0)
        result: dict[str, Any]
        try:
            if _peer_uid(self.request) != service.admin_uid:
                raise AdminRefused("unexpected administrator OS identity")
            wire = self.rfile.readline(MAX_ADMIN_COMMAND_BYTES + 1)
            if (
                not wire or len(wire) > MAX_ADMIN_COMMAND_BYTES or
                not wire.endswith(b"\n")
            ):
                raise AdminRefused("invalid bounded administration record")
            sequence = service.control.apply(wire)
            result = {"ok": True, "sequence": sequence}
        except (AdminRefused, sqlite3.Error, ValueError, OSError):
            result = {"ok": False, "reason": "authorization_refused"}
        response = json.dumps(
            result, sort_keys=True, separators=(",", ":")
        ).encode("ascii")
        self.wfile.write(response + b"\n")
        service.processed_requests += 1


class IsolatedAdminServer(socketserver.UnixStreamServer):
    allow_reuse_address = False

    def __init__(
        self, path: str, control: AuthenticatedAdministrator, admin_uid: int,
    ) -> None:
        self.control = control
        self.admin_uid = admin_uid
        self.processed_requests = 0
        super().__init__(path, _AdminHandler)
        self.timeout = 20.0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--public-key-hex", required=True)
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--client-uid", type=int, required=True)
    parser.add_argument("--max-requests", type=int, default=4)
    parser.add_argument("--admin-socket", type=Path)
    parser.add_argument("--admin-public-key-hex")
    parser.add_argument("--admin-uid", type=int)
    parser.add_argument("--max-admin-requests", type=int, default=0)
    args = parser.parse_args(argv)

    if not sys.platform.startswith("linux") or os.geteuid() == 0:
        parser.error("service must run as nonroot Linux user")
    if args.client_uid in (0, os.geteuid()) or args.client_uid < 0:
        parser.error("application must have a separate, nonroot OS UID")
    if not 1 <= args.max_requests <= MAX_RESPONSES:
        parser.error("bounded service accepts 1-64 effect requests")
    admin_settings = (
        args.admin_socket is not None,
        args.admin_public_key_hex is not None,
        args.admin_uid is not None,
        args.max_admin_requests != 0,
    )
    if any(admin_settings) and not all(admin_settings):
        parser.error("partial administrator configuration is forbidden")
    admin_enabled = all(admin_settings)
    if admin_enabled and (
        args.admin_uid in (0, os.geteuid(), args.client_uid) or
        args.admin_uid < 0 or not 1 <= args.max_admin_requests <= MAX_ADMIN_REQUESTS
    ):
        parser.error("administrator must be a third, nonroot OS identity")

    db_dir = args.db.parent.resolve()
    socket_dir = args.socket.parent.resolve()
    _validate_owned_path(db_dir, mode=0o700)
    _validate_owned_path(socket_dir, mode=0o755)
    if (
        args.db.is_symlink() or args.socket.is_symlink() or
        args.db.exists() or args.socket.exists()
    ):
        parser.error("database and application socket must be fresh plain paths")

    try:
        issuer_public = bytes.fromhex(args.public_key_hex)
    except ValueError:
        parser.error("invalid issuer public key encoding")
    if len(issuer_public) != 32:
        parser.error("expected exact raw Ed25519 32-byte issuer key")

    control: AuthenticatedAdministrator | None = None
    if admin_enabled:
        if (
            args.admin_socket.parent.resolve() != socket_dir or
            args.admin_socket.is_symlink() or args.admin_socket.exists() or
            args.admin_socket == args.socket
        ):
            parser.error("fresh admin socket must share protected socket directory")
        try:
            admin_public = bytes.fromhex(args.admin_public_key_hex)
        except ValueError:
            parser.error("invalid administrator public key")
        if len(admin_public) != 32:
            parser.error("expected raw Ed25519 administrator key")
        control = AuthenticatedAdministrator(args.db, admin_public)

    # Root-controlled test harness stages the public bootstrap keys. This
    # bootstrapping mechanism is not independently attested production custody.
    administrator = RegistryAdministrator(args.db)
    administrator.initialize()
    administrator.install_public_key(args.key_id, issuer_public)
    os.chmod(args.db, 0o600)
    if control is not None:
        control.initialize()
    store = ReferenceStore(args.db)

    admin_server: IsolatedAdminServer | None = None
    admin_thread: threading.Thread | None = None
    try:
        if control is not None:
            admin_server = IsolatedAdminServer(
                str(args.admin_socket), control, args.admin_uid,
            )
            os.chmod(args.admin_socket, 0o666)
            admin_thread = threading.Thread(
                target=admin_server.serve_forever,
                kwargs={"poll_interval": 0.1},
                name="authenticated-admin",
                daemon=True,
            )
            admin_thread.start()
        with IsolatedEffectServer(
            str(args.socket), store, args.client_uid,
        ) as server:
            os.chmod(args.socket, 0o666)
            for expected_count in range(1, args.max_requests + 1):
                server.handle_request()
                if server.processed_requests != expected_count:
                    raise RuntimeError(
                        "effect service timed out or missed a bounded request"
                    )
    finally:
        if admin_server is not None:
            admin_server.shutdown()
            if admin_thread is not None:
                admin_thread.join(timeout=5.0)
                if admin_thread.is_alive():
                    raise RuntimeError("administrator thread did not terminate")
            admin_server.server_close()
            args.admin_socket.unlink(missing_ok=True)
        args.socket.unlink(missing_ok=True)

    if (
        admin_server is not None and
        admin_server.processed_requests != args.max_admin_requests
    ):
        raise RuntimeError("unexpected administrative request count")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
