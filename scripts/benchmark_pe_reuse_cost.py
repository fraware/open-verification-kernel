"""Paired development benchmark: full PE verification versus warm incremental reuse.

All source is generated and committed locally. The reference is the same PE
checker with fresh evaluation and sealed evidence for every effect. This tests
execution equivalence and cost, not the independent historical-certificate
oracle or real-world security accuracy. No artificial solver delays.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from ovk.compilers.authorization.material_loader import AuthMaterials
from ovk.compilers.authorization.protected_effect_fastapi import (
    FastApiProtectedEffectExtractor,
    ProtectedEffectProfile,
)
from ovk.core.assurance_ir import AssuranceIR
from ovk.core.incremental_protected_effect_execution import execute_incremental_protected_effect_assurance
from ovk.core.models import VerificationEvidence
from ovk.core.protected_effect_evaluation import evaluate_protected_effect_integrity
from ovk.core.protected_effect_evidence import (
    PROTECTED_EFFECT_CHECKER_ID,
    PROTECTED_EFFECT_GUARANTEE,
    ProtectedEffectEvidenceCache,
    ProtectedEffectReusePolicy,
    build_execution_fingerprint,
    protected_effect_evaluation_to_evidence,
)
from ovk.core.result_cache import HardenedResultCache
from scripts.demo_guarantee_transport import KEY, POLICY, RUNTIME, _commit, _git, _write


def _source(i: int, removed: bool = False) -> str:
    guard = (
        "    # authorization guard removed"
        if removed else f'    authorize(user, "billing.refund.{i}", invoice_{i})'
    )
    return (
        "from fastapi import FastAPI\napp = FastAPI()\n\n"
        f'@app.post("/invoices/{i}/{{invoice_id}}/refund")\n'
        f"def refund_{i}(invoice_id: str, user):\n"
        f"    invoice_{i} = load_invoice(invoice_id)\n"
        f"{guard}\n"
        f"    issue_refund_{i}(invoice_{i})\n"
    )


def _compile(repo: Path, base: str, head: str, n: int) -> AssuranceIR:
    files = [f"route_{i:04d}.py" for i in range(n)]
    def at(revision: str) -> dict[str, str]:
        return {path: _git(repo, "show", f"{revision}:{path}") for path in files}
    profile = ProtectedEffectProfile(
        sink_effects={f"issue_refund_{i}": f"billing.refund.{i}" for i in range(n)},
        resource_loader_identity_args={"load_invoice": 0},
    )
    ir = FastApiProtectedEffectExtractor().compile(
        AuthMaterials(
            base_files=at(base), head_files=at(head), base_revision=base,
            head_revision=head, repo=f"development/reuse-cost-{n}",
        ),
        profile,
    )
    assert ir.coverage.status == "complete", ir.coverage
    assert len(ir.protected_effects) == n
    return ir


def _fingerprint(evaluation):
    return build_execution_fingerprint(
        evaluation, environment_digest=RUNTIME.environment_digest,
        tool_digest=RUNTIME.tool_digest, worker_image_digest=RUNTIME.worker_image_digest,
        native_execution=RUNTIME.native_execution,
    )


def _fresh(ir: AssuranceIR):
    evaluations = evaluate_protected_effect_integrity(ir)
    return [
        protected_effect_evaluation_to_evidence(
            ir, evaluation, policy_digest=POLICY,
            execution_fingerprint=_fingerprint(evaluation), signing_key=KEY,
        )
        for evaluation in evaluations
    ], evaluations


def _statuses(evidence: list[VerificationEvidence], ir: AssuranceIR) -> dict[str, str]:
    result = {}
    for record in evidence:
        effect_id = record.intent["protected_effect_id"]
        assert effect_id not in result, effect_id
        claims = [
            claim for claim in record.backend_claims
            if claim.backend == PROTECTED_EFFECT_CHECKER_ID
            and claim.guarantee_type == PROTECTED_EFFECT_GUARANTEE
        ]
        assert len(claims) == 1 and claims[0].required is False
        assert record.subject["head_sha"] == ir.subject.head_sha
        assert record.decision["decision_state"] == "needs_review"
        assert not record.decision.get("controlling_finding_ids")
        result[effect_id] = claims[0].status.value
    assert set(result) == {effect.protected_effect_id for effect in ir.protected_effects}
    return result


def _timed(function):
    start = time.perf_counter_ns()
    value = function()
    return value, time.perf_counter_ns() - start


def run_benchmark(output: Path, *, sizes: tuple[int, ...], repeats: int) -> dict[str, Any]:
    """Pair executions on identical target IRs; persist every sample and fixture."""
    if not sizes or any(n < 2 or n > 128 for n in sizes) or len(set(sizes)) != len(sizes):
        raise ValueError("sizes must be distinct integers in [2,128]")
    if not 1 <= repeats <= 20:
        raise ValueError("repeats must be in [1,20]")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("benchmark output directory must be empty")
    rows = []
    cohorts = []
    with tempfile.TemporaryDirectory(prefix="ovk-reuse-cost-") as folder:
        root = Path(folder)
        for n in sizes:
            repo = root / f"repo-{n}"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            for i in range(n):
                _write(repo / f"route_{i:04d}.py", _source(i))
            initial = _commit(repo, "initial modeled route corpus")
            _write(repo / "README.md", "Controlled verification-cost fixture\n")
            source_sha = _commit(repo, "establish base revision")
            source_ir, source_compile_ns = _timed(lambda: _compile(repo, initial, source_sha, n))
            seeded_root = root / f"seed-{n}"
            cache = ProtectedEffectEvidenceCache(HardenedResultCache(seeded_root))

            def seed():
                evidence, evaluations = _fresh(source_ir)
                assert set(_statuses(evidence, source_ir).values()) == {"pass"}
                for record, evaluation in zip(evidence, evaluations, strict=True):
                    cache.put(
                        ir=source_ir, protected_effect_id=evaluation.protected_effect_id,
                        policy_digest=POLICY, execution_fingerprint=_fingerprint(evaluation),
                        evidence=record, signature_key=KEY,
                    )
                return evidence

            source_evidence, seed_ns = _timed(seed)
            seed_bytes = sum(p.stat().st_size for p in seeded_root.rglob("*") if p.is_file())
            by_effect = {effect.protected_effect_id: effect.origin.path for effect in source_ir.protected_effects}
            revoked = [source_evidence[0].evidence_digest]
            assert revoked[0]
            cases = [("unchanged", 0), ("one_guard_removed", 1),
                     ("half_guards_removed", n // 2), ("all_guards_removed", n),
                     ("one_record_revoked", 0)]
            for case_index, (case, changed) in enumerate(cases):
                _git(repo, "checkout", "-b", case, source_sha)
                _write(repo / "README.md", f"Target {case}\n")
                for i in range(changed):
                    _write(repo / f"route_{i:04d}.py", _source(i, removed=True))
                target_sha = _commit(repo, case)
                target_ir, compile_ns = _timed(lambda: _compile(repo, source_sha, target_sha, n))
                changed_paths = {f"route_{i:04d}.py" for i in range(changed)}
                expected = {
                    effect_id: "fail" if path in changed_paths else "pass"
                    for effect_id, path in by_effect.items()
                }
                expected_fresh = {
                    effect_id for effect_id, status in expected.items() if status == "fail"
                }
                if case == "one_record_revoked":
                    expected_fresh.add(source_evidence[0].intent["protected_effect_id"])
                policy = ProtectedEffectReusePolicy(
                    revoked_evidence_digests=revoked if case == "one_record_revoked" else [],
                )
                for repeat in range(repeats):
                    trial_root = root / f"trial-{n}-{case}-{repeat}"
                    shutil.copytree(seeded_root, trial_root)
                    trial_cache = ProtectedEffectEvidenceCache(HardenedResultCache(trial_root))
                    calls: list[list[str]] = []

                    def instrument(ir, *, protected_effect_ids):
                        ids = list(protected_effect_ids)
                        calls.append(ids)
                        return evaluate_protected_effect_integrity(ir, protected_effect_ids=ids)

                    def incremental():
                        return execute_incremental_protected_effect_assurance(
                            source_ir, target_ir, policy_digest=POLICY,
                            runtime_fingerprint_provider=lambda _effect_id: RUNTIME,
                            evidence_cache=trial_cache, signature_key=KEY, signing_key=KEY,
                            reuse_policy=policy, evaluator=instrument,
                        )

                    # Alternate order to limit systematic first-run bias.
                    incremental_first = (case_index + repeat) % 2 == 1
                    if incremental_first:
                        inc, inc_ns = _timed(incremental)
                        (fresh, evaluations), full_ns = _timed(lambda: _fresh(target_ir))
                    else:
                        (fresh, evaluations), full_ns = _timed(lambda: _fresh(target_ir))
                        inc, inc_ns = _timed(incremental)
                    full_statuses = _statuses(fresh, target_ir)
                    inc_statuses = _statuses(inc.evidence, target_ir)
                    requested = [effect_id for call in calls for effect_id in call]
                    assert len(evaluations) == n
                    assert full_statuses == expected == inc_statuses, (case, n, expected, inc_statuses)
                    assert len(requested) == len(set(requested))
                    assert set(requested) == set(inc.fresh_effects) == expected_fresh, (case, n, inc.plan)
                    assert set(inc.reused_effects) == set(expected) - expected_fresh
                    assert not inc.cache_store_failures, inc.cache_store_failures
                    rows.append({
                        "effects": n, "case": case, "repeat": repeat,
                        "source_revision": source_sha, "target_revision": target_sha,
                        "source_ir_digest": source_ir.assurance_ir_digest,
                        "target_ir_digest": target_ir.assurance_ir_digest,
                        "order": "incremental_first" if incremental_first else "full_first",
                        "full_ns": full_ns, "incremental_ns": inc_ns,
                        "target_compile_ns": compile_ns,
                        "full_effect_evaluations": len(evaluations),
                        "incremental_effect_evaluations": len(requested),
                        "incremental_evaluator_calls": calls,
                        "reused_effects": inc.reused_effects,
                        "full_statuses": full_statuses, "incremental_statuses": inc_statuses,
                        "incremental_evidence_digests": [e.evidence_digest for e in inc.evidence],
                        "revoked_source_digests": policy.revoked_evidence_digests,
                    })
                    shutil.rmtree(trial_root)
                print(f"effects={n} case={case}: {repeats} paired observations", flush=True)
            bundle = output / f"fixture-{n}.git.bundle"
            _git(repo, "bundle", "create", str(bundle), "--all")
            _git(repo, "bundle", "verify", str(bundle))
            cohorts.append({
                "effects": n, "source_revision": source_sha, "source_compile_ns": source_compile_ns,
                "seed_full_evaluation_and_cache_ns": seed_ns, "seed_cache_bytes": seed_bytes,
                "git_bundle": bundle.name, "git_bundle_sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(),
            })
    summary = []
    for n in sizes:
        for case in dict.fromkeys(row["case"] for row in rows):
            samples = [row for row in rows if row["effects"] == n and row["case"] == case]
            ratios = [row["incremental_ns"] / row["full_ns"] for row in samples]
            summary.append({
                "effects": n, "case": case, "samples": len(samples),
                "median_full_ms": statistics.median(row["full_ns"] for row in samples) / 1e6,
                "median_incremental_ms": statistics.median(row["incremental_ns"] for row in samples) / 1e6,
                "median_paired_incremental_over_full": statistics.median(ratios),
                "min_paired_ratio": min(ratios), "max_paired_ratio": max(ratios),
                "fresh_effects_avoided": n - samples[0]["incremental_effect_evaluations"],
            })
    report = {
        "schema": "ovk.development.pe_reuse_cost.v1",
        "scope": "generated straight-line FastAPI fixtures; same-checker reference; exploratory",
        "python": sys.version, "platform": platform.platform(),
        "production_reliance_authorized": False,
        "cohorts": cohorts, "samples": rows, "summary": summary,
        "limitations": [
            "Both methods consume identical precompiled target IR; compilation recorded separately.",
            "Full baseline evaluates every effect and seals evidence, with no planning or cache writes.",
            "Incremental includes planning, cache reads and integrity checks, reissue and applicable fresh cache writes.",
            "Cache copy outside timing; initial evaluation and seeding separately measured.",
            "No artificial latency and no claimed native solver execution; profile uses trivial resource identity.",
            "Public fixture key and synthetic runtime identity; no independent source or oracle.",
            "Same-checker agreement is not a soundness proof. Timing is descriptive for this runner only.",
        ],
    }
    _write(output / "report.json", json.dumps(report, indent=2, sort_keys=True) + "\n")
    lines = ["# Paired PE verification cost (development)", "",
             "| Effects | Case | Avoided evaluations | Full ms | Incremental ms | Paired ratio (inc/full) |",
             "|---:|---|---:|---:|---:|---:|"]
    for row in summary:
        lines.append(
            f"| {row['effects']} | {row['case']} | {row['fresh_effects_avoided']} | "
            f"{row['median_full_ms']:.2f} | {row['median_incremental_ms']:.2f} | "
            f"{row['median_paired_incremental_over_full']:.3f} |"
        )
    lines.extend(["", *["- " + item for item in report["limitations"]]])
    _write(output / "report.md", "\n".join(lines) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sizes", nargs="+", type=int, default=[4, 16, 32])
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    report = run_benchmark(args.output_dir, sizes=tuple(args.sizes), repeats=args.repeats)
    print(f"Paired observations: {len(report['samples'])}")
    print((args.output_dir / "report.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
