"""Analyze matched same-runner performance blocks and frozen-baseline regressions."""
from __future__ import annotations

import argparse
import json
import pstats
import statistics
import xml.etree.ElementTree as ET
from pathlib import Path

CASES = {
    "test_changed_cfg_dominance_invalidates_prior_pass",
    "test_unlisted_pair_binding_invalidates_prior_pass",
    "test_removed_collective_cut_invalidates_prior_pass",
    "test_removed_interpretation_compatibility_invalidates_prior_pass",
}
HOTSPOTS = {
    "assurance_ir_digest", "canonical_payload", "protected_effect_semantic_slice",
    "protected_effect_semantic_digest", "compile_protected_effect_integrity",
    "evaluate_protected_effect_integrity", "protected_effect_evaluation_to_evidence",
    "reissue_reused_protected_effect_evidence", "evaluate_protected_effect_evidence_reuse",
    "plan_incremental_assurance", "content_digest",
}


def assert_historical_failures(path: Path) -> None:
    cases = ET.parse(path).findall(".//testcase")
    assert len(cases) == len(CASES), len(cases)
    assert {case.attrib["name"] for case in cases} == CASES
    for case in cases:
        failure = case.find("failure")
        assert failure is not None, case.attrib["name"]
        assert case.find("error") is None and case.find("skipped") is None
        text = failure.attrib.get("message", "") + (failure.text or "")
        if case.attrib["name"] == "test_removed_interpretation_compatibility_invalidates_prior_pass":
            assert "missing semantic invalidation despite prior runtime refusal" in text, text
            print("Observed historical support omission with independent runtime refusal:", case.attrib["name"])
        else:
            assert "stale reuse outcome" in text, text
            assert "assert 'pass' ==" in text, text
            print("Observed historical stale PASS:", case.attrib["name"])


def _samples(path: Path) -> dict:
    report = json.loads(path.read_text(encoding="utf-8"))
    rows = report["samples"]
    indexed = {(row["effects"], row["case"], row["repeat"]): row for row in rows}
    assert len(indexed) == len(rows) == 20
    return indexed


def _profile(path: Path) -> list[dict]:
    stats = pstats.Stats(str(path))
    output = []
    for (filename, line, name), (primitive, calls, own, cumulative, _) in stats.stats.items():
        normalized = filename.replace("\\", "/")
        if name in HOTSPOTS and "/ovk/" in normalized:
            output.append({
                "module": normalized.rsplit("/ovk/", 1)[-1],
                "function": name, "line": line, "primitive_calls": primitive,
                "calls": calls, "self_seconds": own, "cumulative_seconds": cumulative,
            })
    return sorted(output, key=lambda row: (-row["cumulative_seconds"], row["module"]))


def compare(root: Path) -> dict:
    assert_historical_failures(root / "historical-mutations.xml")
    observed = {}
    for block in (1, 2):
        before = _samples(root / f"baseline-{block}" / "report.json")
        after = _samples(root / f"optimized-{block}" / "report.json")
        assert before.keys() == after.keys()
        for key in sorted(before):
            a, b = before[key], after[key]
            for field in ("source_revision", "target_revision", "source_ir_digest",
                          "target_ir_digest", "full_statuses", "incremental_statuses",
                          "full_effect_evaluations", "incremental_effect_evaluations",
                          "incremental_evaluator_calls", "reused_effects"):
                assert a[field] == b[field], (key, field)
            observed.setdefault(key[:2], []).append({
                "block": block, "repeat": key[2],
                "baseline_full_ns": a["full_ns"], "optimized_full_ns": b["full_ns"],
                "baseline_incremental_ns": a["incremental_ns"],
                "optimized_incremental_ns": b["incremental_ns"],
            })
    summary = []
    print("| Effects | Condition | Full optimized/base | Incremental optimized/base |")
    print("|---:|---|---:|---:|")
    for (n, case), rows in sorted(observed.items()):
        full = statistics.median(row["optimized_full_ns"] / row["baseline_full_ns"] for row in rows)
        inc = statistics.median(row["optimized_incremental_ns"] / row["baseline_incremental_ns"] for row in rows)
        summary.append({"effects": n, "case": case, "samples": rows,
                        "median_full_ratio": full, "median_incremental_ratio": inc})
        print(f"| {n} | {case} | {full:.3f} | {inc:.3f} |")
    profiles = {name: _profile(root / f"{name}.prof") for name in ("baseline", "optimized")}
    for name, profile in profiles.items():
        print(f"Profile {name} (instrumented, not latency comparison):")
        for row in profile[:12]:
            print(f"{row['module']}:{row['function']} calls={row['calls']} cumulative={row['cumulative_seconds']:.4f}s")
    return {"schema": "ovk.development.pe_optimization_comparison.v1",
            "support_v2_baseline": "a3919560a374ff679e1974e1979130e29f097104",
            "historical_mutation_baseline": "3d360229196092319af74e0c6129a045c8b799a8",
            "matched_pairs": sum(len(rows) for rows in observed.values()),
            "historical_stale_pass_controls": sorted(CASES - {"test_removed_interpretation_compatibility_invalidates_prior_pass"}),
            "historical_support_omission_with_runtime_refusal": "test_removed_interpretation_compatibility_invalidates_prior_pass",
            "summary": summary, "profiles": profiles,
            "limitations": ["ABBA block order on one hosted runner; descriptive timing only.",
                            "Same generated fixtures and checker; no independent semantic oracle.",
                            "Profiling includes setup and I/O; profile times excluded from comparisons."]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.root)
    (args.root / "comparison.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("Matched optimization pairs:", result["matched_pairs"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
