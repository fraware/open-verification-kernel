"""Independent, conservative syntactic census for configured Python sinks.

This module deliberately does not import the FastAPI extractor, its route
summary index, or its incremental planner. It looks for *syntactically direct*
calls to declared sensitive functions in an independently supplied complete
source-file snapshot and compares their origins with the Assurance IR.

A match establishes only a bounded **source/IR occurrence census**. It does
not establish semantic reachability, alias closure, correct authorization,
Python runtime behavior, dependency implementation, or specification adequacy.
Unresolved cases cannot qualify a complete source-correspondence claim.
"""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
from typing import Mapping

from ovk.core.assurance_ir import AssuranceIR

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_DYNAMIC_NAMES = frozenset({
    "eval", "exec", "getattr", "setattr", "delattr", "__import__",
    "globals", "locals", "vars", "compile",
})


@dataclass(frozen=True)
class SourceEffectCensus:
    """Scoped independent occurrence comparison, not a proof of source semantics."""

    status: str
    observed_calls: int
    modeled_effects: int
    unmatched_source_calls: tuple[str, ...]
    unexplained_ir_effects: tuple[str, ...]
    reasons: tuple[str, ...]
    source_files_seen: int

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": "ovk.source_effect_census.v1-development",
            "status": self.status,
            "observed_calls": self.observed_calls,
            "modeled_effects": self.modeled_effects,
            "unmatched_source_calls": list(self.unmatched_source_calls),
            "unexplained_ir_effects": list(self.unexplained_ir_effects),
            "reasons": list(self.reasons),
            "source_files_seen": self.source_files_seen,
            "complete_python_runtime_semantics_proved": False,
            "import_and_alias_effect_closure_proved": False,
            "authorization_property_proved_by_census": False,
            "production_reliance_authorized": False,
        }


def _name(node: ast.AST) -> str | None:
    """Return dotted identifier syntax only; reject computed callee expressions."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base is not None else None
    return None


def _literal_route(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    """Recognize only one literal FastAPI-style route, excluding wrapper claims."""
    matches = [
        decorator
        for decorator in node.decorator_list
        if isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and decorator.func.attr in _HTTP_METHODS
        and isinstance(decorator.func.value, ast.Name)
        and bool(decorator.args)
        and isinstance(decorator.args[0], ast.Constant)
        and isinstance(decorator.args[0].value, str)
    ]
    if len(matches) != 1 or len(node.decorator_list) != 1:
        return None
    decorator = matches[0]
    return f"{decorator.func.attr.upper()} {decorator.args[0].value}"


def _path_line_effect(path: str, line: int, effect: str) -> str:
    return f"{path}:{line}:{effect}"


def compare_configured_effect_census(
    *,
    source_files: Mapping[str, str],
    ir: AssuranceIR,
    sink_effects: Mapping[str, str],
) -> SourceEffectCensus:
    """Cross-check every direct configured call against its modeled source span.

    This is an independently implemented AST census of a *declared sink set*,
    not a complete list of all potential effects. Code using dynamic calls,
    aliases, nested/nonroute sinks, ambiguous same-line calls or syntax outside
    the declared scanner envelope produces unresolved coverage.
    """
    if not source_files:
        return SourceEffectCensus("unresolved", 0, len(ir.protected_effects), (), (),
                                  ("empty_source_universe",), 0)
    if not sink_effects or any(not name or not effect for name, effect in sink_effects.items()):
        return SourceEffectCensus("unresolved", 0, len(ir.protected_effects), (), (),
                                  ("missing_configured_sink_semantics",), len(source_files))

    observed: Counter[str] = Counter()
    observed_routes: dict[str, set[str]] = {}
    modeled: Counter[str] = Counter()
    modeled_routes: dict[str, set[str]] = {}
    reasons: set[str] = set()
    parsed_count = 0

    for path, content in sorted(source_files.items()):
        if not path.endswith(".py") or path.startswith("/") or ".." in path.split("/"):
            reasons.add(f"invalid_python_source_path:{path}")
            continue
        try:
            tree = ast.parse(content, filename=path, type_comments=True)
        except (SyntaxError, ValueError, UnicodeError):
            reasons.add(f"unparseable_python_source:{path}")
            continue
        parsed_count += 1
        parents: dict[int, ast.AST] = {
            id(child): parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }

        for node in ast.walk(tree):
            if isinstance(node, (ast.Call,)):
                callee = _name(node.func)
                if callee in _DYNAMIC_NAMES:
                    reasons.add(f"dynamic_python_dispatch:{path}:{node.lineno}")
                if callee is not None and callee in sink_effects:
                    if node.keywords and any(item.arg is None for item in node.keywords):
                        reasons.add(f"dynamic_sink_keywords:{path}:{node.lineno}")
                    if any(isinstance(arg, ast.Starred) for arg in node.args):
                        reasons.add(f"dynamic_sink_arguments:{path}:{node.lineno}")
                    # Never silently interpret a sink hidden in a nonroute
                    # callable, class method, nested helper, or lambda.
                    ancestor = parents.get(id(node))
                    nearest: ast.AST | None = None
                    while ancestor is not None:
                        if isinstance(ancestor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                            nearest = ancestor
                            break
                        ancestor = parents.get(id(ancestor))
                    if nearest is None or isinstance(nearest, ast.Lambda):
                        reasons.add(f"sink_outside_route:{path}:{node.lineno}")
                    else:
                        outer = parents.get(id(nearest))
                        if not isinstance(outer, ast.Module):
                            reasons.add(f"sink_outside_literal_route:{path}:{node.lineno}")
                        else:
                            route = _literal_route(nearest)
                            if route is None:
                                reasons.add(f"sink_outside_literal_route:{path}:{node.lineno}")
                            else:
                                occurrence = _path_line_effect(
                                    path, node.lineno, sink_effects[callee]
                                )
                                observed_routes.setdefault(occurrence, set()).add(route)
                    observed[_path_line_effect(path, node.lineno, sink_effects[callee])] += 1

            if isinstance(node, (ast.Name, ast.Attribute)):
                target = _name(node)
                if target not in sink_effects:
                    continue
                parent = parents.get(id(node))
                # Each leaf Name of a dotted call is not a stand-alone alias.
                if isinstance(parent, ast.Attribute) and parent.value is node:
                    continue
                if isinstance(parent, ast.Call) and parent.func is node:
                    continue
                reasons.add(f"noncall_sink_reference:{path}:{node.lineno}")

    by_effect = {effect.effect_id: effect.name for effect in ir.effects}
    if len(by_effect) != len(ir.effects):
        reasons.add("duplicate_ir_effect_reference_identity")
    for effect in ir.protected_effects:
        origin = effect.origin
        span = origin.source_range
        name = by_effect.get(effect.effect_id)
        if name is None or span is None or span.start_line is None:
            reasons.add(f"unbound_ir_effect:{effect.protected_effect_id}")
            continue
        occurrence = _path_line_effect(origin.path, span.start_line, name)
        modeled[occurrence] += 1
        modeled_routes.setdefault(occurrence, set()).update(
            path.entrypoint
            for path in ir.paths
            if effect.protected_effect_id in path.protected_effect_ids
        )
    for occurrence, routes in observed_routes.items():
        if occurrence in modeled and not routes.issubset(modeled_routes.get(occurrence, set())):
            reasons.add(f"source_route_not_represented_in_ir:{occurrence}")
    # Syntactically identical multiple calls on one source line cannot be
    # disambiguated by this deliberately small reference scanner.
    for occurrences in (observed, modeled):
        for key, count in occurrences.items():
            if count > 1:
                reasons.add(f"ambiguous_duplicate_effect_occurrence:{key}")

    missing = tuple(sorted((observed - modeled).elements()))
    extra = tuple(sorted((modeled - observed).elements()))
    if missing:
        reasons.add("configured_source_sink_omitted_from_ir")
    if extra:
        reasons.add("ir_effect_not_explained_by_direct_source_call")

    status = (
        "mismatch" if missing or extra
        else "unresolved" if reasons
        else "matched" if observed
        else "no_governed_calls"
    )
    return SourceEffectCensus(
        status=status,
        observed_calls=sum(observed.values()),
        modeled_effects=sum(modeled.values()),
        unmatched_source_calls=missing,
        unexplained_ir_effects=extra,
        reasons=tuple(sorted(reasons)),
        source_files_seen=parsed_count,
    )
