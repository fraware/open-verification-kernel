"""Development-only runtime binding audit for one Lean-generated FastAPI handler.

This is an independently executed *snapshot* of the actual Python code object,
FastAPI route and dependency graph, and runtime global bindings. It binds them
to exact Git source and an externally supplied expected canonical source hash.

It is not a continuous runtime monitor, a formal CPython semantics proof, an
authenticated issuer, or an approval for production reliance.
"""

from __future__ import annotations

import builtins
import hashlib
import marshal
import sys
import types
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from source_subset import UnsupportedSource, parse_source, read_exact_git_subject


class RuntimeBindingRefusal(ValueError):
    """The actual runtime fails an expected code/binding/route obligation."""


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeBindingRefusal(message)


def _handler_code_from_git(raw: bytes, *, filename: str) -> types.CodeType:
    """Compile exact source bytes to obtain the expected function code object."""
    try:
        compiled = compile(raw, filename, "exec", dont_inherit=True, optimize=0)
    except (SyntaxError, ValueError, UnicodeError) as exc:
        raise RuntimeBindingRefusal("source cannot be compiled under expected Python version") from exc
    matches = [
        item for item in compiled.co_consts
        if isinstance(item, types.CodeType) and item.co_name == "handle"
    ]
    _check(len(matches) == 1, "exact source does not define one canonical handler code object")
    return matches[0]


def _effective_canonical_routes(app: Any) -> list[Any]:
    """Traverse pinned FastAPI 0.168.3's *effective* lazy router contexts.

    This runtime uses _IncludedRouter rather than eagerly copying child
    APIRoutes into app.routes. Checking original routes alone would miss
    inherited dependencies, prefixes or route shadows. Explicitly refuse
    unsupported route types that collide with the canonical endpoint.
    """
    from fastapi.routing import APIRoute, _EffectiveRouteContext, _IncludedRouter

    qualified: list[Any] = []
    visited = 0

    def walk(route: Any, *, depth: int) -> None:
        nonlocal visited
        visited += 1
        if depth > 8 or visited > 256:
            raise RuntimeBindingRefusal("lazy route graph exceeds bounded audit envelope")

        if isinstance(route, _IncludedRouter):
            for candidate in route.effective_candidates():
                walk(candidate, depth=depth + 1)
            for candidate in route.effective_low_priority_routes():
                walk(candidate, depth=depth + 1)
            return

        if isinstance(route, _EffectiveRouteContext):
            path = route.path
            methods = route.methods
            if path == "/protected/{requested_tenant}" and "POST" in methods:
                _check(
                    isinstance(route.original_route, APIRoute),
                    "unsupported effective route shadows canonical POST endpoint",
                )
                qualified.append(route)
            return

        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None) or ()
        if path == "/protected/{requested_tenant}" and "POST" in methods:
            _check(isinstance(route, APIRoute),
                   "unsupported direct route shadows canonical POST endpoint")
            qualified.append(route)

    for item in getattr(app, "routes", ()):
        walk(item, depth=0)
    return qualified


def verify_runtime_binding(
    *,
    app: Any,
    source_module_globals: Mapping[str, Any],
    expected_handler: Callable[..., Any],
    expected_auth_provider: Callable[..., Any],
    expected_effect: Callable[..., Any],
    expected_auth_code_sha256: str,
    expected_effect_code_sha256: str,
    source_path: Path,
    repo_root: Path,
    expected_head_sha: str,
    expected_source_sha256: str,
) -> dict[str, Any]:
    """Fail closed on version, exact code object, dependency and globals drift.

    Expected values must be independently acquired from a trusted bootstrapping
    context. Giving an attacker control of both expected and observed values
    defeats identity checks; trust-root provisioning is a separate obligation.
    """
    if sys.version_info[:2] != (3, 11):
        raise RuntimeBindingRefusal("runtime qualification is pinned to CPython 3.11")
    try:
        import fastapi
        from typing import Annotated
    except ImportError as exc:
        raise RuntimeBindingRefusal("pinned FastAPI implementation unavailable") from exc
    _check(fastapi.__version__ == "0.168.3", "FastAPI version differs from tested runtime")
    _check(isinstance(expected_source_sha256, str) and len(expected_source_sha256) == 64,
           "expected source SHA-256 must be independently supplied")

    try:
        raw, git_subject = read_exact_git_subject(
            source_path, repo_root=repo_root, expected_head=expected_head_sha,
        )
        parsed, _ = parse_source(raw)
    except (UnsupportedSource, OSError, TypeError) as exc:
        raise RuntimeBindingRefusal("exact Git source or admitted fragment check failed") from exc
    _check(not parsed.abstract_result()[1], "canonical source model is not safe")
    observed_digest = hashlib.sha256(raw).hexdigest()
    _check(observed_digest == expected_source_sha256,
           "exact Git source differs from independent canonical source identity")

    _check(isinstance(source_module_globals, Mapping),
           "actual handler module globals are missing")
    _check(isinstance(expected_handler, types.FunctionType),
           "canonical handler must be a directly defined Python function")
    globals_ = expected_handler.__globals__
    _check(globals_ is source_module_globals,
           "handler module global environment does not match inspected instance")
    _check(globals_.get("handle") is expected_handler,
           "canonical handler name was rebound after registration")
    _check(globals_.get("protected_write") is expected_effect,
           "sensitive effect target differs from independently expected implementation")
    for label, fn, expected_digest in (
        ("authentication provider", expected_auth_provider, expected_auth_code_sha256),
        ("sensitive effect", expected_effect, expected_effect_code_sha256),
    ):
        _check(isinstance(fn, types.FunctionType),
               f"{label} must be a directly inspected Python function")
        _check(isinstance(expected_digest, str) and len(expected_digest) == 64,
               f"{label} requires an independently supplied code-object SHA-256")
        actual_digest = hashlib.sha256(marshal.dumps(fn.__code__)).hexdigest()
        _check(actual_digest == expected_digest,
               f"{label} code object changed relative to expected implementation")
    _check(globals_.get("require_authenticated_tenant") is expected_auth_provider,
           "imported authentication binding differs from independently expected provider")
    auth_module = sys.modules.get("reviewed_auth")
    _check(isinstance(auth_module, types.ModuleType),
           "reviewed authentication source module is absent or not a module")
    _check(
        getattr(auth_module, "require_authenticated_tenant", None)
        is expected_auth_provider,
        "authentication module exported callable differs from expected binding",
    )
    _check("PermissionError" not in globals_,
           "global PermissionError was shadowed")
    runtime_builtins = globals_.get("__builtins__", builtins)
    if isinstance(runtime_builtins, dict):
        actual_permission_error = runtime_builtins.get("PermissionError")
    elif isinstance(runtime_builtins, types.ModuleType):
        actual_permission_error = getattr(runtime_builtins, "PermissionError", None)
    else:
        raise RuntimeBindingRefusal("unrecognized builtin lookup environment")
    _check(actual_permission_error is builtins.PermissionError,
           "effective PermissionError builtin differs from trusted primitive")
    _check(globals_.get("Path") is fastapi.Path,
           "FastAPI Path validator was rebound")
    _check(globals_.get("Depends") is fastapi.Depends,
           "FastAPI Depends constructor was rebound")
    _check(globals_.get("APIRouter") is fastapi.APIRouter,
           "FastAPI APIRouter constructor was rebound")
    _check(globals_.get("Annotated") is Annotated,
           "typing.Annotated was rebound")
    _check(not expected_handler.__closure__,
           "unexpected handler closure or dynamically captured runtime bindings")

    expected_code = _handler_code_from_git(raw, filename=expected_handler.__code__.co_filename)
    actual_code = expected_handler.__code__
    _check(marshal.dumps(expected_code) == marshal.dumps(actual_code),
           "live canonical handler bytecode does not match compilation of exact Git source")

    _check(getattr(app, "dependency_overrides", None) == {},
           "FastAPI dependency override map must be empty")
    matching = _effective_canonical_routes(app)
    _check(len(matching) == 1, "canonical POST route missing or ambiguous")
    route = matching[0]
    _check(
        getattr(route, "dependency_overrides_provider", None) is app,
        "effective FastAPI route uses a foreign dependency-override provider",
    )
    _check(route.methods == {"POST"}, "canonical route exposes unexpected HTTP methods")
    _check(getattr(route, "path", None) == "/protected/{requested_tenant}",
           "effective route prefix differs from canonical declaration")
    _check(route.endpoint is expected_handler, "FastAPI route bound to a different endpoint")
    dependant = getattr(route, "dependant", None)
    _check(dependant is not None and dependant.call is expected_handler,
           "FastAPI dependency graph targets a different handler")
    dependencies = dependant.dependencies
    _check(len(dependencies) == 1 and dependencies[0].call is expected_auth_provider,
           "FastAPI handler does not use exactly the independently expected auth dependency")
    _check(not dependencies[0].dependencies,
           "nested authentication dependency closure is not qualified")
    _check(any(item.name == "requested_tenant" for item in dependant.path_params),
           "canonical requested tenant path parameter is absent")
    _check(any(item.name == "feature_flag" for item in dependant.query_params),
           "canonical Boolean flag query parameter is absent")

    return {
        "schema_version": "ovk.canonical_runtime_binding_snapshot.v1-development",
        "status": "locally_consistent_at_inspection_time",
        "subject": git_subject,
        "reviewer_expected_source_sha256": expected_source_sha256,
        "runtime_handler_code_sha256": hashlib.sha256(marshal.dumps(actual_code)).hexdigest(),
        "runtime_provider_code_sha256": expected_auth_code_sha256,
        "runtime_sensitive_effect_code_sha256": expected_effect_code_sha256,
        "python_minor": "3.11",
        "fastapi_version": fastapi.__version__,
        "checked_obligations": [
            "exact_git_source_and_external_digest",
            "source_fragment_model_safe",
            "handler_code_object_matches_exact_source",
            "direct_handler_globals_match_expected_callables",
            "reviewer_expected_provider_and_sink_code_object_digests",
            "imported_authentication_module_export_identity",
            "no_dependency_overrides_at_inspection",
            "effective_route_override_provider_is_expected_app",
            "route_and_method_identity",
            "direct_single_auth_dependency_identity",
            "unshadowed_exception_and_framework_symbols",
        ],
        "snapshot_valid_after_runtime_mutation": False,
        "authenticated_expected_provider_provenance": False,
        "authenticated_expected_sink_provenance": False,
        "complete_deployed_effect_closure_proved": False,
        "cpython_fastapi_operational_refinement_proved": False,
        "ovk_assurance_ir_correspondence_proved": False,
        "production_reliance_authorized": False,
    }
