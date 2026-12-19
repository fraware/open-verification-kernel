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


def verify_runtime_binding(
    *,
    app: Any,
    source_module_globals: Mapping[str, Any],
    expected_handler: Callable[..., Any],
    expected_auth_provider: Callable[..., Any],
    expected_effect: Callable[..., Any],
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
        from fastapi.routing import APIRoute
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
    _check(globals_.get("require_authenticated_tenant") is expected_auth_provider,
           "imported authentication binding differs from independently expected provider")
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
    routes = [
        route for route in getattr(app, "routes", ())
        if isinstance(route, APIRoute)
        and ("POST" in route.methods or route.path == "/protected/{requested_tenant}")
    ]
    # Other application POST routes are not forbidden: this contract is only
    # a *local* handler scope, never a global whole-program effect census.
    matching = [
        route for route in routes
        if "POST" in route.methods and route.path == "/protected/{requested_tenant}"
    ]
    _check(len(matching) == 1, "canonical POST route missing or ambiguous")
    route = matching[0]
    _check(route.methods == {"POST"}, "canonical route exposes unexpected HTTP methods")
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
        "python_minor": "3.11",
        "fastapi_version": fastapi.__version__,
        "checked_obligations": [
            "exact_git_source_and_external_digest",
            "source_fragment_model_safe",
            "handler_code_object_matches_exact_source",
            "direct_handler_globals_match_expected_callables",
            "no_dependency_overrides_at_inspection",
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
