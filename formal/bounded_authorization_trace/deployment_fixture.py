"""Two-role, single-launch qualification harness. Trust the CI supervisor.

Run with -I -B from an immutable, root-staged directory. Public pins come
from the supervisor, never from the application or the signed statement.
The launch nonce is the fresh supervisor-created run directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)


def measurement(root: Path, commit: str, app: int, admin: int, service: int) -> bytes:
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("invalid Git identity")
    if len({app, admin, service}) != 3 or min(app, admin, service) <= 0:
        raise ValueError("invalid runtime identities")
    code = root / "code"
    files = sorted(code.iterdir())
    for item in (root, code, *files):
        if item.is_symlink() or item.stat().st_uid or item.stat().st_mode & 0o022:
            raise PermissionError("mutable or indirect staging path")
    if any(p.suffix != ".py" or not p.is_file() for p in files):
        raise ValueError("unexpected staged artifact")
    keys = [(root / name).read_text("ascii").strip() for name in
            ("public-key.hex", "rotated-public-key.hex", "administrator.hex")]
    if len(set(keys)) != 3 or any(not re.fullmatch("[0-9a-f]{64}", k) for k in keys):
        raise ValueError("invalid operational key set")
    manifest = {
        "domain": "ovk.isolated-test.v1", "run": str(root), "commit": commit,
        "app": app, "admin": admin, "service": service,
        "initial": keys[0], "rotated": keys[1], "administrator": keys[2],
        "python": hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),
        "files": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
    }
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def verify(payload: bytes, release_pin: bytes, authority_pin: bytes,
           release_sig: bytes, authority_sig: bytes) -> None:
    if release_pin == authority_pin:
        raise ValueError("separate roots required")
    Ed25519PublicKey.from_public_bytes(release_pin).verify(
        release_sig, b"release/" + payload)
    Ed25519PublicKey.from_public_bytes(authority_pin).verify(
        authority_sig, b"authority/" + payload)


def main() -> None:
    mode, commit, app, admin, service, *proof = sys.argv[1:]
    code = Path(__file__).resolve().parent
    root = code.parent
    payload = measurement(root, commit, int(app), int(admin), int(service))
    if mode in ("release", "authority"):
        # Independent test UIDs. Supervisor captures each public pin directly.
        key = Ed25519PrivateKey.generate()
        print(key.public_key().public_bytes_raw().hex(),
              key.sign(mode.encode() + b"/" + payload).hex())
        return
    if mode != "launch" or os.geteuid() != int(service):
        raise PermissionError("wrong launch identity")
    verify(payload, *(bytes.fromhex(x) for x in proof))
    config = json.loads(payload)
    print("Approved fixture", payload.decode(), flush=True)
    sys.path.insert(0, str(code))
    from isolated_effect_worker import main as worker

    raise SystemExit(worker([
        "--db", str(root / "private/protected.sqlite3"),
        "--socket", str(root / "socket/effects.sock"),
        "--public-key-hex", config["initial"], "--key-id", "isolated-test-key",
        "--client-uid", app, "--max-requests", "14",
        "--admin-socket", str(root / "socket/admin.sock"),
        "--admin-public-key-hex", config["administrator"],
        "--admin-uid", admin, "--max-admin-requests", "14",
    ]))


if __name__ == "__main__":
    main()
