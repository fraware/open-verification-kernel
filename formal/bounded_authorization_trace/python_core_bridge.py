#!/usr/bin/env python3
"""Independent AST-to-PythonCore certificate frontend for the closed FastAPI subset.

The existing source_subset parser is used as a *separate* admission check.
This bridge then parses the actual Python AST again and preserves the literal
inequality branch, raise, direct sensitive call, sequence and feature branch as
distinct nodes. Lean proves the lowering from this richer language.

Neither the Python AST parser nor this frontend is verified by Lean. The
imported authentication dependency, runtime behavior and production policy
remain explicit, unproved trust assumptions.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from source_subset import (
    Stmt,
    UnsupportedSource,
    _atomic_text_output,
    parse_source,
    read_exact_git_subject,
)

CoreTag = Literal[
    "noop", "raisePermission", "protectedCall", "seq",
    "ifTenantMismatch", "ifFeature",
]


@dataclass(frozen=True)
class PythonCoreStmt:
    """Canonical representation of the restricted Python statement grammar."""

    tag: CoreTag
    children: tuple["PythonCoreStmt", ...] = ()

    def __post_init__(self) -> None:
        count = 2 if self.tag in {"seq", "ifFeature"} else 1 if self.tag == "ifTenantMismatch" else 0
        if len(self.children) != count:
            raise ValueError(f"{self.tag} expects {count} statement children")

    def as_json(self) -> dict[str, object]:
        return {"tag": self.tag, "children": [child.as_json() for child in self.children]}

    def as_lean(self) -> str:
        root = "BoundedAuthorizationTrace.PythonCore.Stmt"
        parts = " ".join(child.as_lean() for child in self.children)
        return f"({root}.{self.tag}{' ' + parts if parts else ''})"

    def as_prior_source(self) -> Stmt:
        """Independently project the syntax into the older source model."""
        if self.tag == "noop":
            return Stmt("noop")
        if self.tag == "protectedCall":
            return Stmt("protectedWrite")
        if self.tag == "raisePermission":
            return Stmt("checkTenant")
        if self.tag == "ifTenantMismatch":
            return self.children[0].as_prior_source()
        if self.tag == "seq":
            return Stmt("seq", tuple(child.as_prior_source() for child in self.children))
        return Stmt("branch", tuple(child.as_prior_source() for child in self.children))


def _identifier(node: ast.AST, name: str) -> bool:
    return type(node) is ast.Name and node.id == name


def _direct_call(node: ast.AST, name: str, argument: str | None = None) -> bool:
    if type(node) is not ast.Call or not _identifier(node.func, name) or node.keywords:
        return False
    if argument is None:
        return len(node.args) == 0
    return len(node.args) == 1 and _identifier(node.args[0], argument)


def _literal_mismatch(node: ast.AST) -> bool:
    return (
        type(node) is ast.Compare
        and _identifier(node.left, "requested_tenant")
        and len(node.ops) == 1 and type(node.ops[0]) is ast.NotEq
        and len(node.comparators) == 1
        and _identifier(node.comparators[0], "authenticated_tenant")
    )


def _read_node(node: ast.stmt, *, depth: int) -> PythonCoreStmt:
    if depth > 12:
        raise UnsupportedSource("core Python statement depth exceeded")
    if type(node) is ast.Pass:
        return PythonCoreStmt("noop")
    if type(node) is ast.Expr and _direct_call(node.value, "protected_write", "requested_tenant"):
        return PythonCoreStmt("protectedCall")
    if type(node) is ast.Raise and node.cause is None and _direct_call(node.exc, "PermissionError"):
        return PythonCoreStmt("raisePermission")
    if type(node) is ast.If:
        if _literal_mismatch(node.test) and not node.orelse:
            return PythonCoreStmt(
                "ifTenantMismatch",
                (_read_block(node.body, depth=depth + 1),),
            )
        if _identifier(node.test, "feature_flag") and node.body and node.orelse:
            return PythonCoreStmt(
                "ifFeature",
                (
                    _read_block(node.body, depth=depth + 1),
                    _read_block(node.orelse, depth=depth + 1),
                ),
            )
    raise UnsupportedSource(
        f"unrecognized Python core AST: {type(node).__name__} at line {node.lineno}"
    )


def _read_block(nodes: list[ast.stmt], *, depth: int) -> PythonCoreStmt:
    if not nodes:
        raise UnsupportedSource("core Python block is empty")
    current = _read_node(nodes[0], depth=depth)
    for node in nodes[1:]:
        current = PythonCoreStmt("seq", (current, _read_node(node, depth=depth)))
    return current


def parse_python_core(data: bytes) -> tuple[PythonCoreStmt, dict[str, str]]:
    """Parse independently and demand exact structural agreement with admission."""
    admitted, identities = parse_source(data)
    # This parser is deliberately independent of the source_subset statement
    # classifier. Its only shared component is the outer source admission gate.
    try:
        tree = ast.parse(data.decode("utf-8", errors="strict"), feature_version=(3, 11))
    except (UnicodeError, ValueError, SyntaxError) as error:
        raise UnsupportedSource("secondary core Python AST parse failed") from error
    if len(tree.body) != 5 or type(tree.body[4]) is not ast.FunctionDef:
        raise UnsupportedSource("secondary AST module/handler shape differs")
    core = _read_block(tree.body[4].body, depth=0)
    if core.as_prior_source() != admitted:
        raise UnsupportedSource("independent Python-core parser and prior source admission disagree")
    return core, identities


def generate_core_lean(core: PythonCoreStmt, source_sha256: str, status: str) -> str:
    """Emit kernel-checkable results and, for safe terms, an actual safety theorem.

    A computed false Boolean alone does not state the full semantic safety
    property. The additional theorem quantifies over every unauthorized
    context and every trace of the formal Python-core execution relation.
    Its applicability to CPython is a separate, unproved premise.
    """
    verdict = "false" if status == "safe" else "true"
    lean_text = (
        "import BoundedAuthorizationTrace\n\n"
        "-- Input exact source SHA-256: " + source_sha256 + "\n"
        "-- The Python runtime and AST frontend are NOT proved by this theorem.\n"
        "def boundedPythonCore : BoundedAuthorizationTrace.PythonCore.Stmt :=\n"
        f"  {core.as_lean()}\n\n"
        "theorem bounded_python_core_result :\n"
        "    (BoundedAuthorizationTrace.analyze\n"
        "      (BoundedAuthorizationTrace.Source.lower\n"
        "        (BoundedAuthorizationTrace.PythonCore.lowerUnauthorized boundedPythonCore))).mayEmit = "
        f"{verdict} := by decide\n\n"
        "#check BoundedAuthorizationTrace.PythonCore.executes_refines_source\n"
        "#check BoundedAuthorizationTrace.PythonCore.no_unauthorized_write\n"
    )
    if status == "safe":
        lean_text += (
            "\n/-- Conditional safety for every execution in the formal Python-core semantics. -/\n"
            "theorem bounded_core_no_unauthorized_write\n"
            "    {ctx : BoundedAuthorizationTrace.Source.Context}\n"
            "    {flag : Bool}\n"
            "    {trace : List BoundedAuthorizationTrace.Source.Event}\n"
            "    {outcome : BoundedAuthorizationTrace.Source.Outcome}\n"
            "    (unauthorized : ctx.requested ≠ ctx.authenticated)\n"
            "    (execution : BoundedAuthorizationTrace.PythonCore.Executes\n"
            "      ctx flag boundedPythonCore trace outcome) :\n"
            "    BoundedAuthorizationTrace.Source.Event.protectedWrite ∉ trace := by\n"
            "  exact BoundedAuthorizationTrace.PythonCore.no_unauthorized_write\n"
            "    unauthorized (by decide) execution\n"
        )
    return lean_text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--lean-output", type=Path, required=True)
    parser.add_argument("--json-output", type=Path, required=True)
    parser.add_argument("--expect", choices=("safe", "potential_effect"), required=True)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--git-head", type=str, required=True)
    args = parser.parse_args(argv)
    outputs = (args.lean_output, args.json_output)
    safe_outputs: tuple[Path, Path] | None = None
    try:
        if args.source.is_symlink() or not args.source.is_file():
            raise UnsupportedSource("source input must be an ordinary file")
        if any(path.is_symlink() or (path.exists() and not path.is_file()) for path in outputs):
            raise UnsupportedSource("unsafe certificate output target")
        resolved = (args.source.resolve(), *(path.resolve() for path in outputs))
        if len(set(resolved)) != 3:
            raise UnsupportedSource("source and generated outputs must be distinct")
        safe_outputs = outputs
        for path in outputs:
            path.unlink(missing_ok=True)

        data, subject = read_exact_git_subject(
            args.source, repo_root=args.repo_root, expected_head=args.git_head,
        )
        core, identities = parse_python_core(data)
        _, possible = core.as_prior_source().abstract_result()
        status = "potential_effect" if possible else "safe"
        if status != args.expect:
            raise UnsupportedSource("requested verdict disagrees with conservatively rechecked model")
        report = {
            "schema_version": "ovk.python_core_refinement.v1-development",
            **identities,
            **subject,
            "python_core_ast": core.as_json(),
            "nonnegative_path_constraint_syntax_checked": True,
            "nonnegative_path_validation_runtime_machine_proved": False,
            "model_status": status,
            "python_ast_frontend_machine_proved": False,
            "concrete_cpython_execution_machine_proved": False,
            "imported_authentication_provider_proved": False,
            "current_ovk_assurance_ir_correspondence_proved": False,
            "lean_result_verified_by_this_frontend": False,
            "production_reliance_authorized": False,
        }
        _atomic_text_output(
            args.lean_output,
            generate_core_lean(core, identities["source_sha256"], status),
        )
        _atomic_text_output(args.json_output, json.dumps(report, indent=2, sort_keys=True) + "\n")
    except (OSError, ValueError, TypeError) as exc:
        if safe_outputs is not None:
            for path in safe_outputs:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
        parser.exit(status=2, message=f"Python-core certificate refused: {exc}\n")
    print(f"Python-core model admitted: {status}; independent Lean check required")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
