"""Exploratory cross-repository Protected Effect revision corpus.

Sources were copied from MIT/Apache-2.0 upstream repositories and are checked
against their original Git blob identities. An independently implemented AST
source census identifies route-local sink occurrences. This second
*implementation* is project-maintained and is not independent human
adjudication. Incomplete source closure cannot establish runtime security.

A whole-handler fingerprint provides a deliberately conservative source-only
reuse oracle: any AST change to a governed handler invalidates its effects.
It tests the planner's suppression of re-verification, not semantic equivalence
of arbitrary Python code or historical certificate soundness.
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
CORPUS_ROOT = ROOT / "benchmarks" / "pe_cross_repo_corpus"
MANIFEST_PATH = CORPUS_ROOT / "manifest.v1.json"
_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})


@dataclass(frozen=True)
class SourceOccurrence:
    """One route-local configured sink, identified independently of OVK IR."""

    key: str
    line: int
    handler_fingerprint: str


def _git_blob_sha(data: bytes) -> str:
    """Compute Git's SHA-1 object identity over exact source bytes."""
    header = ("blob " + str(len(data)) + "\0").encode("ascii")
    return hashlib.sha1(header + data).hexdigest()  # noqa: S324 - Git SHA-1 format


def _load_snapshot(snapshot: dict[str, str]) -> str:
    """Load exact vendored bytes and refuse path escapes or blob substitutions."""
    relative = snapshot["copy_path"]
    path = (ROOT / relative).resolve()
    if not path.is_relative_to(CORPUS_ROOT.resolve()):
        raise ValueError("source snapshot escapes pinned corpus root")
    if not path.is_file() or path.suffix != ".py":
        raise ValueError("source snapshot absent or not Python")
    digest = _git_blob_sha(path.read_bytes())
    if digest != snapshot["git_blob_sha"]:
        raise ValueError("upstream Git blob mismatch: " + relative)
    if len(snapshot["commit_sha"]) != 40:
        raise ValueError("upstream commit SHA must be complete")
    if not snapshot["repository"] or not snapshot["upstream_path"]:
        raise ValueError("upstream identity incomplete")
    return path.read_text(encoding="utf-8")


def _static_route(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str] | None:
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            continue
        method = decorator.func.attr.lower()
        if method not in _METHODS or not decorator.args:
            continue
        arg = decorator.args[0]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return method.upper(), arg.value
    return None


def _source_occurrences(
    source: str, *, path: str, sink_names: frozenset[str],
) -> list[SourceOccurrence]:
    """Independently enumerate route-local exact-call sinks in parsed Python AST."""
    tree = ast.parse(source, filename=path)
    found: list[SourceOccurrence] = []
    for handler in tree.body:
        if not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route = _static_route(handler)
        if route is None:
            continue
        method, route_path = route
        calls = sorted(
            (
                call for statement in handler.body for call in ast.walk(statement)
                if isinstance(call, ast.Call) and ast.unparse(call.func) in sink_names
            ),
            key=lambda call: (call.lineno, call.col_offset),
        )
        if not calls:
            continue
        fingerprint = hashlib.sha256(
            ast.dump(handler, include_attributes=False).encode("utf-8")
        ).hexdigest()
        for ordinal, call in enumerate(calls):
            # Include arguments: a changed target argument never keeps an old
            # identity merely because the same sink function was invoked.
            syntax = ast.dump(call, include_attributes=False)
            key = (
                f"{path}|{method} {route_path}|{handler.name}|"
                f"{ordinal}|{ast.unparse(call.func)}|{syntax}"
            )
            found.append(SourceOccurrence(key, call.lineno, fingerprint))
    if len({item.key for item in found}) != len(found):
        raise ValueError("duplicate source occurrence identity")
    if len({item.line for item in found}) != len(found):
        raise ValueError("distinct source effects on same line require explicit adjudication")
    return found


def _partition(
    base: list[SourceOccurrence], head: list[SourceOccurrence],
) -> tuple[set[str], set[str], set[str]]:
    before = {item.key: item for item in base}
    after = {item.key: item for item in head}
    reusable = {
        key for key in before.keys() & after.keys()
        if before[key].handler_fingerprint == after[key].handler_fingerprint
    }
    return reusable, set(after) - reusable, set(before) - set(after)


def _effect_keys(
    ir, occurrences: list[SourceOccurrence], effect_ids: set[str],
) -> set[str]:
    """Bind effect identities to independently found source lines; reject ambiguity."""
    by_line = {item.line: item.key for item in occurrences}
    if len(by_line) != len(occurrences):
        raise ValueError("ambiguous source origin")
    by_id = {effect.protected_effect_id: effect for effect in ir.protected_effects}
    if len(by_id) != len(ir.protected_effects):
        raise ValueError("duplicate protected effect ID")
    keys: set[str] = set()
    for effect_id in effect_ids:
        effect = by_id.get(effect_id)
        if effect is None or effect.origin.source_range is None:
            raise ValueError("planner effect missing from head IR")
        line = effect.origin.source_range.start_line
        if line not in by_line:
            raise ValueError("IR effect cannot be bound to source occurrence")
        key = by_line[line]
        if key in keys:
            raise ValueError("multiple IR effects mapped to one source occurrence")
        keys.add(key)
    return keys


def _compile_pair(
    case: dict[str, str],
    snapshots: dict[str, dict[str, str]],
    profile: FastApiDependencyEffectProfile,
    base_source: str,
    head_source: str,
):
    base = snapshots[case["base_source"]]
    head = snapshots[case["head_source"]]
    if base["repository"] != head["repository"] or base["upstream_path"] != head["upstream_path"]:
        raise ValueError("cross-repository pairs must retain repository and source path")
    path = head["upstream_path"]
    extractor = FastApiDependencyEffectExtractor()
    base_ir = extractor.compile(
        AuthMaterials(
            base_files={path: base_source}, head_files={path: base_source},
            repo=base["repository"], base_revision=base["commit_sha"],
            head_revision=base["commit_sha"],
        ),
        profile,
    )
    head_ir = extractor.compile(
        AuthMaterials(
            base_files={path: base_source}, head_files={path: head_source},
            repo=head["repository"], base_revision=base["commit_sha"],
            head_revision=head["commit_sha"],
        ),
        profile,
    )
    return base_ir, head_ir



def _source_support_deltas(
    old_ir, new_ir,
    old_occurrences: list[SourceOccurrence],
    new_occurrences: list[SourceOccurrence],
    reusable: set[str],
) -> dict[str, list[str]]:
    """Record all differences for source-identical effects, without relaxing reuse."""
    from ovk.core.incremental_assurance import protected_effect_semantic_slice
    from scripts.run_pe_source_revision_corpus import _changed_leaf_paths

    def ids(ir, occurrences):
        by_line = {item.line: item.key for item in occurrences}
        result = {}
        for item in ir.protected_effects:
            span = item.origin.source_range
            if span is None or span.start_line not in by_line:
                continue
            result[by_line[span.start_line]] = item.protected_effect_id
        return result

    old_ids, new_ids = ids(old_ir, old_occurrences), ids(new_ir, new_occurrences)
    report = {}
    for key in sorted(reusable & old_ids.keys() & new_ids.keys()):
        old_support = protected_effect_semantic_slice(old_ir, old_ids[key])
        new_support = protected_effect_semantic_slice(new_ir, new_ids[key])
        report[key] = _changed_leaf_paths(old_support, new_support)
    return report



def _source_checker_statuses(
    ir, occurrences: list[SourceOccurrence],
) -> dict[str, str]:
    """Bind fresh checker results to source keys; never infer a certificate."""
    by_line = {item.line: item.key for item in occurrences}
    effects = {item.protected_effect_id: item for item in ir.protected_effects}
    results = evaluate_protected_effect_integrity(ir)
    if len(results) != len(effects):
        raise AssertionError("checker result count differs from represented effects")
    statuses = {}
    for evaluation in results:
        effect = effects[evaluation.protected_effect_id]
        source_range = effect.origin.source_range
        line = source_range.start_line if source_range is not None else None
        if line not in by_line:
            raise ValueError("checker result lacks source-bound occurrence")
        key = by_line[line]
        if key in statuses:
            raise ValueError("multiple checker results mapped to one source occurrence")
        statuses[key] = evaluation.status
    return dict(sorted(statuses.items()))


def run_corpus(manifest_path: Path, output_dir: Path) -> dict[str, Any]:
    """Evaluate every historical revision pair; retain disagreements and gaps."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "ovk.pe_cross_repo_corpus.v1":
        raise ValueError("unsupported corpus manifest")
    if manifest.get("production_reliance_authorized") is not False:
        raise ValueError("development corpus may not assert production authorization")
    snapshots = manifest["snapshots"]
    profiles = manifest["profiles"]
    cases = manifest["cases"]
    if len({case["case_id"] for case in cases}) != len(cases):
        raise ValueError("duplicate corpus case ID")

    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise ValueError("output must be an empty directory")
    sources = {key: _load_snapshot(value) for key, value in snapshots.items()}

    rows = []
    for case in cases:
        base_meta = snapshots[case["base_source"]]
        head_meta = snapshots[case["head_source"]]
        profile_config = profiles[case["profile"]]
        sink_effects = profile_config["sink_effects"]
        static_resources = profile_config["sink_static_resources"]
        if not sink_effects or set(sink_effects) != set(static_resources):
            raise ValueError("every governed sink must have a declared static resource")
        profile = FastApiDependencyEffectProfile(
            sink_effects=sink_effects, sink_static_resources=static_resources,
            principal_parameter="$authenticated_principal",
        )
        source_path = head_meta["upstream_path"]
        old_source = sources[case["base_source"]]
        new_source = sources[case["head_source"]]
        old_occurrences = _source_occurrences(
            old_source, path=source_path, sink_names=frozenset(sink_effects)
        )
        new_occurrences = _source_occurrences(
            new_source, path=source_path, sink_names=frozenset(sink_effects)
        )
        oracle_reuse, oracle_reverify, oracle_removed = _partition(
            old_occurrences, new_occurrences
        )
        old_ir, new_ir = _compile_pair(
            case, snapshots, profile, old_source, new_source
        )
        old_modelled = _effect_keys(
            old_ir, old_occurrences,
            {effect.protected_effect_id for effect in old_ir.protected_effects},
        )
        new_modelled = _effect_keys(
            new_ir, new_occurrences,
            {effect.protected_effect_id for effect in new_ir.protected_effects},
        )
        plan = plan_incremental_assurance(old_ir, new_ir)
        selected_reuse = _effect_keys(
            new_ir, new_occurrences, set(plan.semantic_reuse_candidates)
        )
        selected_fresh = _effect_keys(
            new_ir, new_occurrences, set(plan.reverify_effects)
        )
        if selected_reuse & selected_fresh:
            raise AssertionError("overlapping planner selections")
        if selected_reuse | selected_fresh != new_modelled:
            raise AssertionError("planner omits modeled effect")
        unsafe = sorted(selected_reuse - oracle_reuse)
        conservative = sorted((oracle_reuse & new_modelled) - selected_reuse)
        unmodeled_base = sorted({item.key for item in old_occurrences} - old_modelled)
        unmodeled_head = sorted({item.key for item in new_occurrences} - new_modelled)
        # A source-identical effect is not an eligible historical certificate.
        # Record fresh base/head checker statuses independently and explicitly:
        # only a source effect with a prior PASS even has the possibility of
        # certified reuse, pending signed evidence and strict admission checks.
        base_statuses = _source_checker_statuses(old_ir, old_occurrences)
        head_statuses = _source_checker_statuses(new_ir, new_occurrences)
        baseline_pass_keys = {
            key for key, status in base_statuses.items() if status == "pass"
        }
        source_pass_candidates = oracle_reuse & baseline_pass_keys
        planner_pass_candidates = selected_reuse & baseline_pass_keys
        support_deltas = _source_support_deltas(
            old_ir, new_ir, old_occurrences, new_occurrences, oracle_reuse
        )
        row = {
            "case_id": case["case_id"],
            "repository": head_meta["repository"],
            "upstream_path": source_path,
            "profile": case["profile"],
            "base_commit": base_meta["commit_sha"],
            "head_commit": head_meta["commit_sha"],
            "base_blob_sha": base_meta["git_blob_sha"],
            "head_blob_sha": head_meta["git_blob_sha"],
            "upstream_blobs_reverified": True,
            "source_oracle": {
                "base_count": len(old_occurrences),
                "head_count": len(new_occurrences),
                "reuse_keys": sorted(oracle_reuse),
                "reverify_keys": sorted(oracle_reverify),
                "removed_keys": sorted(oracle_removed),
            },
            "planner": plan.model_dump(mode="json"),
            "planner_source_keys": {
                "reuse_keys": sorted(selected_reuse),
                "reverify_keys": sorted(selected_fresh),
            },
            "coverage": {
                "base_modelled": len(old_modelled),
                "head_modelled": len(new_modelled),
                "unmodeled_base_source_keys": unmodeled_base,
                "unmodeled_head_source_keys": unmodeled_head,
                "base_coverage": old_ir.coverage.status,
                "head_coverage": new_ir.coverage.status,
                "head_unsupported": new_ir.coverage.unsupported_constructs,
            },
            "source_oracle_reuse_support_changed_paths": support_deltas,
            "base_same_checker_source_statuses": base_statuses,
            "head_same_checker_source_statuses": head_statuses,
            "base_checker_pass_source_keys": sorted(baseline_pass_keys),
            "source_oracle_reusable_with_base_checker_pass_keys": sorted(source_pass_candidates),
            "planner_reusable_with_base_checker_pass_keys": sorted(planner_pass_candidates),
            "signed_prior_pass_evidence_supplied": False,
            "unsafe_reuse_keys": unsafe,
            "conservative_excess_reverification_keys": conservative,
            "head_same_checker_statuses": head_statuses,
        }
        rows.append(row)
        print(
            case["case_id"],
            "source", len(old_occurrences), "->", len(new_occurrences),
            "oracle", len(oracle_reuse),
            "reused", len(selected_reuse),
            "unsafe", len(unsafe),
            "prior_checker_PASS", len(baseline_pass_keys),
            "potential_PASS_reuse", len(planner_pass_candidates),
            "unmodeled", len(unmodeled_base), len(unmodeled_head),
            flush=True,
        )
        for key, changed in support_deltas.items():
            print(
                "Cross-repo support delta:",
                case["case_id"], key,
                json.dumps(changed[:100]), "count=", len(changed),
                flush=True,
            )
        if unsafe:
            raise AssertionError(
                "unsafe reuse relative to conservative source AST oracle: "
                + case["case_id"]
            )

    report = {
        "schema": "ovk.pe_cross_repo_corpus.report.v1",
        "scope": "exploratory non-controlling cross-repository source evaluation",
        "production_reliance_authorized": False,
        "independently_adjudicated": False,
        "adjudication_status": "not_collected",
        "repositories": sorted({row["repository"] for row in rows}),
        "baseline_checker_pass_total": sum(
            len(item["base_checker_pass_source_keys"]) for item in rows
        ),
        "potential_pass_reuse_total": sum(
            len(item["planner_reusable_with_base_checker_pass_keys"]) for item in rows
        ),
        "actual_certified_cache_reuses": 0,
        "cases": rows,
        "limitations": [
            "The source-only AST oracle is project-maintained and deliberately conservative.",
            "Only one source file per repository revision is compiled; imported dependencies are untrusted and absent.",
            "Source profiles assign synthetic static resources for occurrence tracking, not actual authorization semantics.",
            "Unsupported source constructs, dynamic routes and unmodeled sinks are not proof of safe behavior.",
            "Full checker results do not independently certify historical reuse applicability.",
            "A source-identical occurrence with a baseline FAIL/UNKNOWN is not a reusable PASS certificate.",
            "No sealed historical PASS evidence was seeded; semantic reuse selections are not actual cache hits.",
            "No blinded external labels or consenting external adoption are established.",
        ],
    }
    (output_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        "# Cross-repository source revision applicability",
        "",
        "| Case | Source effects (base → head) | Oracle reuse | Planner reuse | Unsafe | Unmodeled head |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        source = row["source_oracle"]
        lines.append(
            f"| {row['case_id']} | {source['base_count']} → {source['head_count']}"
            f" | {len(source['reuse_keys'])}"
            f" | {len(row['planner_source_keys']['reuse_keys'])}"
            f" | {len(row['unsafe_reuse_keys'])}"
            f" | {len(row['coverage']['unmodeled_head_source_keys'])} |"
        )
    lines.extend(["", "Independent adjudication: NOT COLLECTED.", "Production reliance: false.",
                  "", *["- " + item for item in report["limitations"]]])
    (output_dir / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=MANIFEST_PATH)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    report = run_corpus(args.manifest, args.output_dir)
    print(
        "Cross-repository corpus:", len(report["cases"]),
        "cases,", len(report["repositories"]), "repositories;",
        "independently adjudicated: false",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
