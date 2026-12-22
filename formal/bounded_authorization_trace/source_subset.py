#!/usr/bin/env python3
"""Fail-closed Python AST recognizer for one formally modeled FastAPI fragment.

Acceptance recognizes syntax only. The output is a model expression and a Lean
proof obligation; no Python runtime equivalence or production relying authority
is established by this script. The runtime binding assumptions in the JSON
report need independent enforcement and verification.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

MAX_SOURCE_BYTES = 64 * 1024
MAX_DEPTH = 12
MAX_STATEMENTS = 96
SCHEMA = "ovk.bounded_fastapi_source_fragment.v1-development"

ASSUMPTIONS = [
    "request and authenticated tenant values are exact builtin nonnegative integers",
    "FastAPI Depends(require_authenticated_tenant) must resolve to a separately reviewed fail-closed server authentication provider",
    "the builtin PermissionError constructor is unshadowed and raising it exits this handler",
    "protected_write is the fixed reviewed sink; its call emits exactly one modeled protected write",
    "the router and FastAPI route attachment resolve to the reviewed static application",
    "feature_flag is an exact builtin bool and evaluating the branch condition has no effects",
    "no monkeypatching, rebinding, reflection, instrumentation or unmodeled middleware affects this handler",
]


class UnsupportedSource(ValueError):
    """Source lies outside the explicitly modeled syntactic language."""


@dataclass(frozen=True)
class Stmt:
    """Normalized syntax for the bounded Lean Source.Stmt language."""

    tag: Literal["noop", "checkTenant", "protectedWrite", "seq", "branch"]
    children: tuple["Stmt", ...] = ()

    def __post_init__(self) -> None:
        expected = 2 if self.tag in {"seq", "branch"} else 0
        if len(self.children) != expected:
            raise ValueError(f"{self.tag} expects {expected} children")

    def as_json(self) -> dict[str, object]:
        return {"tag": self.tag, "children": [child.as_json() for child in self.children]}

    def as_lean(self) -> str:
        root = "BoundedAuthorizationTrace.Source.Stmt"
        if not self.children:
            return f"({root}.{self.tag})"
        return f"({root}.{self.tag} {self.children[0].as_lean()} {self.children[1].as_lean()})"

    def abstract_result(self) -> tuple[bool, bool]:
        """Mirror the small abstract checker to select the Lean obligation."""
        if self.tag == "noop":
            return True, False
        if self.tag == "checkTenant":
            return False, False
        if self.tag == "protectedWrite":
            return True, True
        a, b = (child.abstract_result() for child in self.children)
        if self.tag == "seq":
            return a[0] and b[0], a[1] or (a[0] and b[1])
        return a[0] or b[0], a[1] or b[1]


def _name(node: ast.AST, value: str) -> bool:
    return isinstance(node, ast.Name) and node.id == value


def _call(node: ast.AST, name: str, argument: str | None = None) -> bool:
    if not isinstance(node, ast.Call) or not _name(node.func, name) or node.keywords:
        return False
    if argument is None:
        return not node.args
    return len(node.args) == 1 and _name(node.args[0], argument)


def _bounded_tenant_annotation(node: ast.AST) -> bool:
    """Admit only Annotated[int, Path(ge=0)] for HTTP path tenant inputs.

    This proves the literal validator syntax was declared, not that an external
    FastAPI installation executes its validation correctly. Runtime checks and
    a separately qualified dependency binding are still necessary.
    """
    if not (
        isinstance(node, ast.Subscript)
        and _name(node.value, "Annotated")
        and isinstance(node.slice, ast.Tuple)
        and len(node.slice.elts) == 2
        and _name(node.slice.elts[0], "int")
    ):
        return False
    contract = node.slice.elts[1]
    return (
        isinstance(contract, ast.Call)
        and _name(contract.func, "Path")
        and not contract.args
        and len(contract.keywords) == 1
        and contract.keywords[0].arg == "ge"
        and isinstance(contract.keywords[0].value, ast.Constant)
        and type(contract.keywords[0].value.value) is int
        and contract.keywords[0].value.value == 0
    )


def _guard(node: ast.If) -> bool:
    test = node.test
    if not (
        isinstance(test, ast.Compare)
        and _name(test.left, "requested_tenant")
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.NotEq)
        and len(test.comparators) == 1
        and _name(test.comparators[0], "authenticated_tenant")
        and len(node.body) == 1
        and not node.orelse
    ):
        return False
    statement = node.body[0]
    return (
        isinstance(statement, ast.Raise)
        and statement.cause is None
        and _call(statement.exc, "PermissionError")
    )


def _parse_stmt(node: ast.stmt, *, depth: int) -> Stmt:
    if depth > MAX_DEPTH:
        raise UnsupportedSource("AST nesting exceeds the supported bound")
    if isinstance(node, ast.Pass):
        return Stmt("noop")
    if isinstance(node, ast.Expr) and _call(node.value, "protected_write", "requested_tenant"):
        return Stmt("protectedWrite")
    if isinstance(node, ast.If):
        if _guard(node):
            return Stmt("checkTenant")
        if _name(node.test, "feature_flag") and node.body and node.orelse:
            return Stmt(
                "branch",
                (_parse_block(node.body, depth=depth + 1),
                 _parse_block(node.orelse, depth=depth + 1)),
            )
    raise UnsupportedSource(
        f"unsupported statement/guard/call: {type(node).__name__} at line {node.lineno}"
    )


def _parse_block(nodes: list[ast.stmt], *, depth: int) -> Stmt:
    if not nodes:
        raise UnsupportedSource("empty source block is unsupported")
    parts = [_parse_stmt(node, depth=depth) for node in nodes]
    result = parts[0]
    for statement in parts[1:]:
        result = Stmt("seq", (result, statement))
    return result


def _function_shape(node: ast.AST) -> ast.FunctionDef:
    if not isinstance(node, ast.FunctionDef) or node.name != "handle":
        raise UnsupportedSource("expected one synchronous handler named handle")
    args = node.args
    if (
        args.posonlyargs or args.kwonlyargs or args.vararg is not None
        or args.kwarg is not None or len(args.defaults) != 1 or args.kw_defaults
        or node.returns is not None or node.type_comment is not None
        or getattr(node, "type_params", [])
        or len(args.args) != 3
    ):
        raise UnsupportedSource("handler signature is outside the trusted fragment")
    expected = (
        ("requested_tenant", "nonnegative_path_int"),
        ("feature_flag", "bool"),
        ("authenticated_tenant", "int"),
    )
    if any(
        item.arg != name
        or (
            not _bounded_tenant_annotation(item.annotation)
            if annotation == "nonnegative_path_int"
            else not _name(item.annotation, annotation)
        )
        or item.type_comment is not None
        for item, (name, annotation) in zip(args.args, expected, strict=True)
    ):
        raise UnsupportedSource("handler parameters or annotations do not match model contract")
    # An annotation is not authentication: insist that the trusted tenant
    # parameter is a FastAPI dependency, not an ordinary request value.
    dependency = args.defaults[0]
    if not _call(dependency, "Depends", "require_authenticated_tenant"):
        raise UnsupportedSource("authenticated tenant must be an explicit reviewed dependency")
    if len(node.decorator_list) != 1:
        raise UnsupportedSource("only one static FastAPI route decorator is supported")
    decorator = node.decorator_list[0]
    if not (
        isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and _name(decorator.func.value, "router")
        and decorator.func.attr == "post"
        and len(decorator.args) == 1
        and isinstance(decorator.args[0], ast.Constant)
        and decorator.args[0].value == "/protected/{requested_tenant}"
        and not decorator.keywords
    ):
        raise UnsupportedSource("handler route is not the fixed declared endpoint")
    return node


def parse_source(data: bytes) -> tuple[Stmt, dict[str, str]]:
    """Recognize the complete, fixed-shape module and return its normalized AST."""
    if len(data) > MAX_SOURCE_BYTES:
        raise UnsupportedSource("source exceeds bounded 64 KiB limit")
    try:
        source = data.decode("utf-8", errors="strict")
        tree = ast.parse(source, mode="exec", feature_version=(3, 11))
    except (UnicodeError, SyntaxError, ValueError) as exc:
        raise UnsupportedSource("source does not parse as UTF-8 Python 3.11 syntax") from exc
    if len(list(ast.walk(tree))) > MAX_STATEMENTS:
        raise UnsupportedSource("source AST exceeds the bounded node budget")
    if len(tree.body) != 5:
        raise UnsupportedSource("module must contain exact type, FastAPI, reviewed-auth imports, router and handler")
    type_import, imported, auth_import, initialized, declared = tree.body
    if not (
        isinstance(type_import, ast.ImportFrom)
        and type_import.module == "typing" and type_import.level == 0
        and len(type_import.names) == 1
        and type_import.names[0].name == "Annotated"
        and type_import.names[0].asname is None
    ):
        raise UnsupportedSource("missing exact Annotated type contract import")
    if not (
        isinstance(imported, ast.ImportFrom)
        and imported.module == "fastapi" and imported.level == 0
        and len(imported.names) == 3
        and [item.name for item in imported.names] == ["APIRouter", "Depends", "Path"]
        and all(item.asname is None for item in imported.names)
    ):
        raise UnsupportedSource("module import is not the reviewed FastAPI constructor")
    if not (
        isinstance(auth_import, ast.ImportFrom)
        and auth_import.module == "reviewed_auth" and auth_import.level == 0
        and len(auth_import.names) == 1
        and auth_import.names[0].name == "require_authenticated_tenant"
        and auth_import.names[0].asname is None
    ):
        raise UnsupportedSource("authentication dependency import is unreviewed or modified")
    if not (
        isinstance(initialized, ast.Assign)
        and len(initialized.targets) == 1
        and _name(initialized.targets[0], "router")
        and _call(initialized.value, "APIRouter")
    ):
        raise UnsupportedSource("router construction is not the fixed static form")
    handler = _function_shape(declared)
    statement = _parse_block(handler.body, depth=0)
    return statement, {
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "normalized_ast_sha256": hashlib.sha256(
            ast.dump(tree, annotate_fields=True, include_attributes=False).encode("utf-8")
        ).hexdigest(),
    }


def generate_lean(stmt: Stmt, *, digest: str, predicted_write: bool) -> str:
    """Generate an independently Lean-checked model verdict proposition."""
    expected = "true" if predicted_write else "false"
    return (
        "import BoundedAuthorizationTrace\n\n"
        "-- Bounded source AST SHA-256: " + digest + "\n"
        "-- This file certifies the Lean source model, not the Python AST frontend.\n"
        "def boundedSourceHandler : BoundedAuthorizationTrace.Source.Stmt :=\n"
        f"  {stmt.as_lean()}\n\n"
        "theorem bounded_source_model_result :\n"
        "    (BoundedAuthorizationTrace.analyze\n"
        "      (BoundedAuthorizationTrace.Source.lower boundedSourceHandler)).mayEmit = "
        + expected + " := by decide\n\n"
        "#check BoundedAuthorizationTrace.Source.no_unauthorized_source_write\n"
    )


def read_exact_git_subject(
    source_path: Path, *, repo_root: Path, expected_head: str
) -> tuple[bytes, dict[str, object]]:
    """Read the exact Git blob independently of mutable checkout contents.

    The expected commit must come from the reviewer or trusted CI event, not
    solely from the generated report. Git object identity is not authentication
    of the remote, installed Python interpreter, or source-model semantics.
    """
    if re.fullmatch(r"[a-f0-9]{40}", expected_head) is None:
        raise UnsupportedSource("expected Git commit must be 40 lowercase hex digits")
    root = repo_root.resolve()
    try:
        relative = source_path.resolve().relative_to(root).as_posix()
    except ValueError as exc:
        raise UnsupportedSource("source path lies outside the specified Git checkout") from exc
    if not relative or relative.startswith("/") or ".." in Path(relative).parts:
        raise UnsupportedSource("invalid repository-relative source path")

    def git(*args: str) -> bytes:
        try:
            completed = subprocess.run(
                ["git", "--no-replace-objects", "-C", str(root), *args],
                capture_output=True, check=False, timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise UnsupportedSource("Git object acquisition failed") from exc
        if completed.returncode != 0:
            raise UnsupportedSource(f"Git {args[0]} source identity check failed")
        return completed.stdout.strip() if args[0] == "rev-parse" else completed.stdout

    try:
        top = git("rev-parse", "--show-toplevel").decode("utf-8")
        head = git("rev-parse", "--verify", "HEAD").decode("ascii")
        tree = git("rev-parse", "--verify", expected_head + "^{tree}").decode("ascii")
        blob_id = git("rev-parse", "--verify", f"{expected_head}:{relative}").decode("ascii")
        size = int(git("cat-file", "-s", blob_id).decode("ascii").strip())
    except (UnicodeError, ValueError) as exc:
        raise UnsupportedSource("Git tree or blob metadata is malformed") from exc
    if Path(top).resolve() != root or head != expected_head:
        raise UnsupportedSource("checked-out Git HEAD differs from independent expected commit")
    if len(tree) != 40 or len(blob_id) != 40:
        raise UnsupportedSource("Git tree or blob identity is incomplete")
    if size > MAX_SOURCE_BYTES:
        raise UnsupportedSource("committed Python source exceeds bounded size")
    raw = git("show", f"{expected_head}:{relative}")
    if len(raw) != size:
        raise UnsupportedSource("Git blob byte count mismatch")
    if raw != source_path.read_bytes():
        raise UnsupportedSource("workspace Python source differs from exact Git blob")
    return raw, {
        "git_subject_bound": True,
        "git_head_commit": expected_head,
        "git_head_tree": tree,
        "git_source_path": relative,
        "git_source_blob": blob_id,
    }


def _atomic_text_output(path: Path, payload: str) -> None:
    """Write an output under a fresh temporary name, then replace atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n",
            prefix=".bounded-source-", suffix=".tmp",
            dir=path.parent, delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(payload)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--lean-output", type=Path, required=True)
    parser.add_argument("--json-output", type=Path, required=True)
    parser.add_argument("--expect", choices=["safe", "potential_effect"], required=True)
    parser.add_argument("--git-head", help="Independently supplied exact Git HEAD SHA40")
    parser.add_argument("--repo-root", type=Path, help="Trusted local checkout root for Git binding")
    args = parser.parse_args(argv)
    # Initialized only after input/output alias safety has been checked.
    safe_outputs: tuple[Path, Path] | None = None
    try:
        if args.source.is_symlink() or not args.source.is_file():
            raise UnsupportedSource("source must be an ordinary file")
        outputs = (args.lean_output, args.json_output)
        if any(path.is_symlink() or (path.exists() and not path.is_file()) for path in outputs):
            raise UnsupportedSource("unsafe output destination")
        resolved = (args.source.resolve(), *(path.resolve() for path in outputs))
        if len(set(resolved)) != 3:
            raise UnsupportedSource("output may not alias input source or another output")
        safe_outputs = outputs
        # Invalid or aborted repeat invocations must not preserve an earlier
        # successful certificate or its accompanying status sidecar.
        for path in safe_outputs:
            path.unlink(missing_ok=True)
        if args.git_head is not None or args.repo_root is not None:
            if args.git_head is None or args.repo_root is None:
                raise UnsupportedSource("--git-head and --repo-root must be supplied together")
            raw_source, git_identity = read_exact_git_subject(
                args.source, repo_root=args.repo_root, expected_head=args.git_head,
            )
        else:
            if args.source.stat().st_size > MAX_SOURCE_BYTES:
                raise UnsupportedSource("source exceeds bounded 64 KiB limit")
            raw_source, git_identity = args.source.read_bytes(), {"git_subject_bound": False}
        stmt, identity = parse_source(raw_source)
        _, may_emit = stmt.abstract_result()
        observed = "potential_effect" if may_emit else "safe"
        if observed != args.expect:
            raise UnsupportedSource(
                f"expected {args.expect}, but conservative model reports {observed}"
            )
        report = {
            "schema_version": SCHEMA,
            **identity,
            **git_identity,
            "python_ast_feature_version": "3.11",
            "nonnegative_path_constraint_syntax_checked": True,
            "nonnegative_path_validation_runtime_machine_proved": False,
            "source_model": stmt.as_json(),
            "model_predicted_status": observed,
            "lean_claim_source_model_only": True,
            "checked_by_lean": False,
            "python_frontend_correspondence_machine_proved": False,
            "concrete_python_runtime_soundness_machine_proved": False,
            "production_reliance_authorized": False,
            "runtime_contract_assumptions": ASSUMPTIONS,
        }
        _atomic_text_output(
            args.lean_output,
            generate_lean(
                stmt, digest=identity["source_sha256"], predicted_write=may_emit
            ),
        )
        _atomic_text_output(
            args.json_output,
            json.dumps(report, sort_keys=True, indent=2) + "\n",
        )
    except (UnsupportedSource, OSError, ValueError) as error:
        if safe_outputs is not None:
            for path in safe_outputs:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
        parser.exit(status=2, message=f"source fragment unqualified: {error}\n")
    print(f"bounded model translated: {observed}; Lean proof check still required")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
