"""Evaluate incremental Protected Effect planning on frozen upstream revisions.

The corpus vendors exact MIT-licensed source blobs from FastAPI's official
full-stack template.  Git blob identities are recomputed before compilation.
An independent, source-level AST oracle classifies sink-bearing route handlers
without importing OVK's Assurance IR, planner, or semantic-slice code.  The
oracle is a conservative second implementation, not an external adjudication
or a proof of source-extraction soundness.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ovk.compilers.authorization.material_loader import AuthMaterials
from ovk.compilers.authorization.protected_effect_fastapi_dependency import (
    FastApiDependencyEffectExtractor,
    FastApiDependencyEffectProfile,
)
from ovk.core.incremental_assurance import plan_incremental_assurance
from ovk.core.protected_effect_evaluation import evaluate_protected_effect_integrity


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "benchmarks/pe_reuse_source_corpus/manifest.v1.json"
HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "options", "head"})
SINK_NAME = "session.delete"
EFFECT_NAME = "user.delete"
PROFILE = FastApiDependencyEffectProfile(
    sink_effects={SINK_NAME: EFFECT_NAME},
    sink_static_resources={SINK_NAME: "user_record"},
    route_dependency_guard_resources={
        "get_current_active_superuser": "user_record",
    },
    route_dependency_guard_effects={
        "get_current_active_superuser": (EFFECT_NAME,),
    },
    principal_parameter="$authenticated_user",
)


@dataclass(frozen=True)
class SourceEffect:
    """One source-level sink occurrence, independent of Assurance IR identity."""

    key: str
    handler_fingerprint: str
    line: int


def _git_blob_sha(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()  # noqa: S324 - Git object identity


def _route(handler: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str] | None:
    for decorator in handler.decorator_list:
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            continue
        method = decorator.func.attr.lower()
        if method not in HTTP_METHODS or not decorator.args:
            continue
        path = decorator.args[0]
        if isinstance(path, ast.Constant) and isinstance(path.value, str):
            return method.upper(), path.value
    return None


def _source_effects(source: str, *, path: str) -> list[SourceEffect]:
    """Build stable source keys and location-free handler fingerprints."""

    tree = ast.parse(source, filename=path)
    found: list[SourceEffect] = []
    for handler in tree.body:
        if not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route = _route(handler)
        if route is None:
            continue
        method, route_path = route
        calls = sorted(
            (
                node
                for statement in handler.body
                for node in ast.walk(statement)
                if isinstance(node, ast.Call) and ast.unparse(node.func) == SINK_NAME
            ),
            key=lambda node: (node.lineno, node.col_offset),
        )
        if not calls:
            continue
        normalized_handler = ast.dump(handler, include_attributes=False)
        fingerprint = hashlib.sha256(normalized_handler.encode("utf-8")).hexdigest()
        for ordinal, call in enumerate(calls):
            argument = ast.dump(call.args[0], include_attributes=False) if call.args else "missing"
            key = f"{path}|{method} {route_path}|{handler.name}|{ordinal}|{argument}"
            found.append(SourceEffect(key=key, handler_fingerprint=fingerprint, line=call.lineno))
    return found


def _oracle_partition(
    base: list[SourceEffect],
    head: list[SourceEffect],
) -> tuple[set[str], set[str], set[str]]:
    base_by_key = {item.key: item for item in base}
    head_by_key = {item.key: item for item in head}
    if len(base_by_key) != len(base) or len(head_by_key) != len(head):
        raise ValueError("source oracle keys must be unique")
    reusable = {
        key
        for key in base_by_key.keys() & head_by_key.keys()
        if base_by_key[key].handler_fingerprint == head_by_key[key].handler_fingerprint
    }
    reverify = set(head_by_key) - reusable
    removed = set(base_by_key) - set(head_by_key)
    return reusable, reverify, removed


def _load_source(relative_path: str, expected_blob: str) -> str:
    path = (ROOT / relative_path).resolve()
    corpus_root = (ROOT / "benchmarks/pe_reuse_source_corpus").resolve()
    if not path.is_relative_to(corpus_root):
        raise ValueError(f"corpus source escapes corpus root: {relative_path}")
    data = path.read_bytes()
    actual = _git_blob_sha(data)
    if actual != expected_blob:
        raise ValueError(
            "upstream Git blob mismatch for "
            f"{relative_path}: expected {expected_blob}, got {actual}"
        )
    return data.decode("utf-8")


def _compile(case: dict[str, Any], base_source: str, head_source: str):
    upstream_path = case["upstream_path"]
    base_materials = AuthMaterials(
        base_files={upstream_path: base_source},
        head_files={upstream_path: base_source},
        repo=case["repository"],
        base_revision=case["base_revision"],
        head_revision=case["base_revision"],
    )
    head_materials = AuthMaterials(
        base_files={upstream_path: base_source},
        head_files={upstream_path: head_source},
        repo=case["repository"],
        base_revision=case["base_revision"],
        head_revision=case["head_revision"],
    )
    extractor = FastApiDependencyEffectExtractor()
    return (
        extractor.compile(base_materials, PROFILE),
        extractor.compile(head_materials, PROFILE),
    )


def _effect_keys_for_ids(ir, source_effects: list[SourceEffect], effect_ids: set[str]) -> set[str]:
    by_line: dict[int, str] = {}
    for item in source_effects:
        if item.line in by_line:
            raise ValueError(f"multiple governed sinks share source line {item.line}")
        by_line[item.line] = item.key
    effects = {item.protected_effect_id: item for item in ir.protected_effects}
    keys: set[str] = set()
    for effect_id in effect_ids:
        effect = effects.get(effect_id)
        if effect is None:
            raise ValueError(f"planner references unknown head effect {effect_id}")
        line = effect.origin.source_range.start_line
        if line is None or line not in by_line:
            raise ValueError(f"cannot bind Assurance IR effect {effect_id} to source oracle")
        keys.add(by_line[line])
    return keys


def _all_effect_keys(ir, source_effects: list[SourceEffect]) -> set[str]:
    return _effect_keys_for_ids(
        ir,
        source_effects,
        {item.protected_effect_id for item in ir.protected_effects},
    )


def _evaluation_statuses(ir, source_effects: list[SourceEffect]) -> dict[str, str]:
    by_line = {item.line: item.key for item in source_effects}
    effects = {item.protected_effect_id: item for item in ir.protected_effects}
    statuses: dict[str, str] = {}
    for result in evaluate_protected_effect_integrity(ir):
        effect = effects[result.protected_effect_id]
        line = effect.origin.source_range.start_line
        if line is None or line not in by_line:
            raise ValueError("evaluation cannot be bound to source oracle")
        statuses[by_line[line]] = result.status
    return dict(sorted(statuses.items()))



def _source_key_to_ir_effect_id(ir, source_effects: list[SourceEffect]) -> dict[str, str]:
    """Bind the independent source key to the compiled sink occurrence."""
    by_line = {item.line: item.key for item in source_effects}
    if len(by_line) != len(source_effects):
        raise ValueError("ambiguous source-sink lines in diagnostic")
    result: dict[str, str] = {}
    for effect in ir.protected_effects:
        source_range = effect.origin.source_range
        line = source_range.start_line if source_range is not None else None
        if line not in by_line:
            raise ValueError("compiled effect origin absent from source diagnostic")
        key = by_line[line]
        if key in result:
            raise ValueError("source key mapped to multiple compiled effects")
        result[key] = effect.protected_effect_id
    return result


def _changed_leaf_paths(base: Any, head: Any, prefix: str = "") -> list[str]:
    """Describe exact structured support changes, never infer equivalence."""
    if type(base) is not type(head):
        return [prefix or "$"]
    if isinstance(base, dict):
        changed: list[str] = []
        for key in sorted(base.keys() | head.keys()):
            field = f"{prefix}.{key}" if prefix else str(key)
            if key not in base or key not in head:
                changed.append(field)
            else:
                changed.extend(_changed_leaf_paths(base[key], head[key], field))
        return changed
    if isinstance(base, list):
        if len(base) != len(head):
            return [f"{prefix}.length"]
        return [
            field
            for index, (left, right) in enumerate(zip(base, head))
            for field in _changed_leaf_paths(left, right, f"{prefix}[{index}]")
        ]
    return [prefix or "$"] if base != head else []


def _source_reuse_support_deltas(
    base_ir, head_ir,
    base_source_effects: list[SourceEffect],
    head_source_effects: list[SourceEffect],
    oracle_reuse: set[str],
) -> dict[str, list[str]]:
    """Expose exactly why the IR planner diverges from a source-AST oracle.

    This diagnostic intentionally retains every location and CFG digest.
    It has no effect on semantic reuse or evidence-cache admission.
    """
    from ovk.core.incremental_assurance import protected_effect_semantic_slice

    base_ids = _source_key_to_ir_effect_id(base_ir, base_source_effects)
    head_ids = _source_key_to_ir_effect_id(head_ir, head_source_effects)
    diagnostics: dict[str, list[str]] = {}
    for key in sorted(oracle_reuse & base_ids.keys() & head_ids.keys()):
        previous = protected_effect_semantic_slice(base_ir, base_ids[key])
        current = protected_effect_semantic_slice(head_ir, head_ids[key])
        diagnostics[key] = _changed_leaf_paths(previous, current)
    return diagnostics


def run_corpus(manifest_path: Path, output_dir: Path) -> dict[str, Any]:
    """Run provenance, oracle, planner, and same-checker outcome controls."""

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "ovk.pe_reuse_source_corpus.v1":
        raise ValueError("unsupported source corpus manifest")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise ValueError("source corpus output directory must be empty")

    rows: list[dict[str, Any]] = []
    for case in manifest["cases"]:
        base_source = _load_source(case["base_file"], case["base_blob_sha"])
        head_source = _load_source(case["head_file"], case["head_blob_sha"])
        base_source_effects = _source_effects(base_source, path=case["upstream_path"])
        head_source_effects = _source_effects(head_source, path=case["upstream_path"])
        oracle_reuse, oracle_reverify, oracle_removed = _oracle_partition(
            base_source_effects,
            head_source_effects,
        )
        expected = case["expected_source_oracle"]
        observed_counts = {
            "base_effects": len(base_source_effects),
            "head_effects": len(head_source_effects),
            "reuse": len(oracle_reuse),
            "reverify": len(oracle_reverify),
            "removed": len(oracle_removed),
        }
        if observed_counts != expected:
            raise AssertionError(
                f"source-oracle expectation mismatch for {case['case_id']}: "
                f"expected {expected}, observed {observed_counts}"
            )

        base_ir, head_ir = _compile(case, base_source, head_source)
        base_modeled_keys = _all_effect_keys(base_ir, base_source_effects)
        head_modeled_keys = _all_effect_keys(head_ir, head_source_effects)
        plan = plan_incremental_assurance(base_ir, head_ir)
        planner_reuse = _effect_keys_for_ids(
            head_ir,
            head_source_effects,
            set(plan.semantic_reuse_candidates),
        )
        planner_reverify = _effect_keys_for_ids(
            head_ir,
            head_source_effects,
            set(plan.reverify_effects),
        )
        if planner_reuse | planner_reverify != head_modeled_keys:
            raise AssertionError("planner partition does not cover every modeled head effect")
        unsafe_reuse = planner_reuse - oracle_reuse
        conservative_excess = (oracle_reuse & head_modeled_keys) - planner_reuse
        unmodeled_base = {item.key for item in base_source_effects} - base_modeled_keys
        unmodeled_head = {item.key for item in head_source_effects} - head_modeled_keys

        source_support_deltas = _source_reuse_support_deltas(
            base_ir, head_ir,
            base_source_effects, head_source_effects,
            oracle_reuse,
        )

        rows.append(
            {
                "case_id": case["case_id"],
                "repository": case["repository"],
                "upstream_path": case["upstream_path"],
                "base_revision": case["base_revision"],
                "head_revision": case["head_revision"],
                "base_blob_sha": case["base_blob_sha"],
                "head_blob_sha": case["head_blob_sha"],
                "upstream_git_blobs_verified": True,
                "source_oracle": {
                    "reuse_keys": sorted(oracle_reuse),
                    "reverify_keys": sorted(oracle_reverify),
                    "removed_keys": sorted(oracle_removed),
                },
                "planner": plan.model_dump(mode="json"),
                "planner_source_keys": {
                    "reuse_keys": sorted(planner_reuse),
                    "reverify_keys": sorted(planner_reverify),
                },
                "extractor_coverage": {
                    "base_modeled_keys": sorted(base_modeled_keys),
                    "head_modeled_keys": sorted(head_modeled_keys),
                    "unmodeled_base_source_keys": sorted(unmodeled_base),
                    "unmodeled_head_source_keys": sorted(unmodeled_head),
                },
                "source_oracle_reuse_support_changed_paths": source_support_deltas,
                "unsafe_reuse_keys": sorted(unsafe_reuse),
                "conservative_excess_reverification_keys": sorted(conservative_excess),
                "head_same_checker_statuses": _evaluation_statuses(head_ir, head_source_effects),
            }
        )

    for row in rows:
        details = row["source_oracle_reuse_support_changed_paths"]
        print(
            "Source support deltas:",
            row["case_id"],
            json.dumps(details, sort_keys=True),
        )

    report = {
        "schema": "ovk.pe_reuse_source_corpus.report.v1",
        "scope": "exploratory source-derived applicability corpus; non-controlling",
        "profile": {
            "sink": SINK_NAME,
            "effect": EFFECT_NAME,
            "route_dependency": "get_current_active_superuser",
        },
        "production_reliance_authorized": False,
        "limitations": [
            "The source AST oracle is a project-maintained second implementation, "
            "not a blinded external adjudication.",
            "The repository-local profile assigns security meaning to session.delete "
            "and get_current_active_superuser.",
            "Only one vendored source path is compiled; imported dependency "
            "implementation semantics are absent.",
            "Source sinks omitted by the narrow extractor are reported as coverage "
            "gaps and excluded from planner-reuse comparisons.",
            "Same-checker head statuses do not establish historical-certificate "
            "applicability or runtime security.",
        ],
        "cases": rows,
    }
    (output_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# Source-derived Protected Effect reuse corpus",
        "",
        "| Case | Oracle reuse | Planner reuse | Unsafe reuse | Conservative excess |",
        "|---|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            "| {case_id} | {oracle} | {planner} | {unsafe} | {excess} |".format(
                case_id=row["case_id"],
                oracle=len(row["source_oracle"]["reuse_keys"]),
                planner=len(row["planner_source_keys"]["reuse_keys"]),
                unsafe=len(row["unsafe_reuse_keys"]),
                excess=len(row["conservative_excess_reverification_keys"]),
            )
        )
    lines.extend(
        [
            "",
            "Production reliance authorized: false.",
            "",
            *[f"- {item}" for item in report["limitations"]],
        ]
    )
    (output_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    report = run_corpus(args.manifest, args.output_dir)
    unsafe = sum(len(case["unsafe_reuse_keys"]) for case in report["cases"])
    excess = sum(
        len(case["conservative_excess_reverification_keys"])
        for case in report["cases"]
    )
    print(
        f"Source corpus cases: {len(report['cases'])}; "
        f"unsafe reuse: {unsafe}; conservative excess: {excess}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
