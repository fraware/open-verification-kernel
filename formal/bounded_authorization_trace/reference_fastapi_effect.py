"""Reference FastAPI adapter around the transactional, signed-capability service.

This is a test-only integration with exact Lean-generated source. The token is
validated by an async FastAPI dependency and *again* inside the transactional
SQLite protected-effect boundary. A ContextVar carries the opaque token to
the synchronous handler's effect callback; it does not carry authority: the
effect service independently verifies the signature and current revocation.

No OS isolation from direct database writes is established.
"""

from __future__ import annotations

import hashlib
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from unittest.mock import patch

from transactional_effect_reference import (
    CapabilityRefused, ReferenceStore,
)

SAFE_CANONICAL_SHA256 = "55ea023bf8998416e37849252a5d3e34822757edca38e87fa0e979f9efec8e3a"


@contextmanager
def reference_app(source_bytes: bytes, store: ReferenceStore) -> Iterator[object]:
    """Load exact canonical source with an explicit reference provider/sink.

    Dependency and effect callbacks are trusted *only inside this test fixture*;
    their externally authenticated provenance and deployment isolation are not
    established by this context manager.
    """
    import fastapi
    from fastapi import FastAPI, Header, HTTPException

    if fastapi.__version__ != "0.168.3":
        raise RuntimeError("runtime adapter is tested against exact FastAPI 0.168.3")
    if hashlib.sha256(source_bytes).hexdigest() != SAFE_CANONICAL_SHA256:
        raise RuntimeError("unapproved Python source bytes")
    active_capability: ContextVar[str | None] = ContextVar(
        "ovk_reference_request_capability", default=None,
    )

    async def require_authenticated_tenant(authorization: str = Header(default="")):
        """Test-only provider: signed claim identifies tenant, no request tenant."""
        if not authorization.startswith("Bearer ") or authorization.count(" ") != 1:
            raise HTTPException(status_code=401, detail="missing capability")
        opaque = authorization[7:]
        try:
            claim = store.inspect(opaque)
        except (CapabilityRefused, ValueError):
            raise HTTPException(status_code=403, detail="capability refused") from None
        reset = active_capability.set(opaque)
        try:
            yield claim.tenant
        finally:
            active_capability.reset(reset)

    def protected_write(requested_tenant: int) -> int:
        """All reference writes pass through a fresh transactional check."""
        opaque = active_capability.get()
        if opaque is None:
            raise HTTPException(status_code=403, detail="missing dispatch capability")
        try:
            return store.commit(opaque, requested_tenant)
        except (CapabilityRefused, ValueError):
            raise HTTPException(status_code=403, detail="effect refused") from None

    module = types.ModuleType("reviewed_auth")
    module.require_authenticated_tenant = require_authenticated_tenant
    globals_: dict[str, object] = {
        "__name__": "ovk_reference_canonical_test_app",
        "protected_write": protected_write,
    }
    # The mock import namespace is limited to this fixture. A real loader
    # requires independently audited module resolution and process isolation.
    with patch.dict(sys.modules, {"reviewed_auth": module}):
        exec(
            compile(
                source_bytes, "<exact-canonical-reference-source>", "exec",
                dont_inherit=True, optimize=0,
            ),
            globals_, globals_,
        )
        app = FastAPI()
        app.include_router(globals_["router"])
        yield app
