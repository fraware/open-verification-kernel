"""Paired incremental-reuse benchmark with one native Z3 call per binding.

This benchmark-specific binding evaluator implements OVK's restricted equality
model directly with z3-solver.  It deliberately bypasses the production
evaluator's structural-equality fast path so that avoided Protected Effect
checks correspond to observed native solver invocations.  The workload is
synthetic, the signer and runtime provenance are development fixtures, and
timings are descriptive observations rather than release thresholds.
"""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from ovk.adapters.z3.resource_binding import (
    RESOURCE_BINDING_CHECKER_ID,
    RESOURCE_BINDING_CHECKER_VERSION,
)
from ovk.compilers.authorization.material_loader import AuthMaterials
from ovk.compilers.authorization.protected_effect_fastapi import (
    FastApiProtectedEffectExtractor,
    ProtectedEffectProfile,
)
from ovk.core.assurance_ir import AssuranceIR, ResourceBinding, ResourceRef
from ovk.core.incremental_protected_effect_execution import (
    execute_incremental_protected_effect_assurance,
)
from ovk.core.models import VerificationEvidence
from ovk.core.protected_effect_evaluation import evaluate_protected_effect_integrity
from ovk.core.protected_effect_evidence import (
    PROTECTED_EFFECT_CHECKER_ID,
    PROTECTED_EFFECT_GUARANTEE,
    ProtectedEffectEvidenceCache,
    ProtectedEffectRuntimeFingerprint,
    build_execution_fingerprint,
    protected_effect_evaluation_to_evidence,
)
from ovk.core.resource_identity import ResourceIdentityTerm
from ovk.core.result_cache import HardenedResultCache


KEY = b"public-ovk-native-solver-reuse-benchmark-key"
POLICY = "development-native-solver-reuse-v1"


def _source(index: int, *, mismatched_scope: bool = False) -> str:
    scope = "fallback_workspace_id" if mismatched_scope else "workspace_id"
    return (
        "from fastapi import FastAPI\napp = FastAPI()\n\n"
        f'@app.get("/workspaces/{{workspace_id}}/agents/{index}/{{agent_id}}")\n'
        f"def read_agent_{index}(workspace_id: str, agent_id: str, "
        "fallback_workspace_id: str, user):\n"
        f'    authorize_workspace(user, "workspace.agent.read.{index}", workspace_id)\n'
        f"    agent_{index} = load_agent_in_workspace({scope}, agent_id)\n"
        f"    read_agent_{index}(agent_{index})\n"
    )


def _compile(
    *,
    base_files: dict[str, str],
    head_files: dict[str, str],
    base_revision: str,
    head_revision: str,
    size: int,
) -> AssuranceIR:
    profile = ProtectedEffectProfile(
        sink_effects={f"read_agent_{i}": f"workspace.agent.read.{i}" for i in range(size)},
        guard_functions=frozenset({"authorize_workspace"}),
        resource_loader_identity_args={"load_agent_in_workspace": 1},
        resource_loader_scope_args={"load_agent_in_workspace": 0},
        sink_binding_relations={f"read_agent_{i}": "same_tenant" for i in range(size)},
        sink_authorized_projections={f"read_agent_{i}": "identity" for i in range(size)},
        sink_acted_projections={f"read_agent_{i}": "scope" for i in range(size)},
    )
    ir = FastApiProtectedEffectExtractor().compile(
        AuthMaterials(
            base_files=base_files,
            head_files=head_files,
            repo=f"development/native-solver-reuse-{size}",
            base_revision=base_revision,
            head_revision=head_revision,
        ),
        profile,
    )
    if ir.coverage.status != "complete" or len(ir.protected_effects) != size:
        raise AssertionError("native solver benchmark extraction is incomplete")
    return ir


def _projection(
    resource: ResourceRef,
    name: str,
    attribute: str | None,
) -> ResourceIdentityTerm | None:
    if name == "identity":
        return resource.identity_term
    if name == "scope":
        return resource.scope_term
    if name == "attribute" and attribute is not None:
        return resource.attribute_terms.get(attribute)
    return None


class NativeZ3BindingEvaluator:
    """Counted, benchmark-only native evaluator for equality-style bindings."""

    def __init__(self) -> None:
        try:
            import z3  # type: ignore
        except Exception as exc:  # pragma: no cover - exercised by CLI environment
            raise RuntimeError("z3-solver is required for the native benchmark") from exc
        self.z3 = z3
        self.calls = 0
        self.tool_version = str(z3.get_version_string())

    def __call__(self, ir: AssuranceIR, binding: ResourceBinding) -> dict[str, Any]:
        if binding.relation not in {"equal", "same_tenant"}:
            raise AssertionError(f"unsupported benchmark relation: {binding.relation}")
        resources = {resource.resource_id: resource for resource in ir.resources}
        authorized = resources[binding.authorized_resource_id]
        acted = resources[binding.acted_resource_id]
        left = _projection(authorized, binding.authorized_projection, binding.authorized_attribute)
        right = _projection(acted, binding.acted_projection, binding.acted_attribute)
        if left is None or right is None:
            raise AssertionError("benchmark binding projection is absent")

        self.calls += 1
        z3 = self.z3
        symbols: dict[str, Any] = {}

        def encode(term: ResourceIdentityTerm):
            if term.kind == "literal":
                return z3.StringVal(term.value)
            key = term.value if term.interpretation is None else term.term_id
            symbols.setdefault(key, z3.String(f"rid_{len(symbols)}"))
            return symbols[key]

        solver = z3.Solver()
        solver.add(encode(left) != encode(right))
        result = solver.check()
        checker = {
            "checker_id": RESOURCE_BINDING_CHECKER_ID,
            "checker_version": RESOURCE_BINDING_CHECKER_VERSION,
            "engine": "z3",
            "tool_version": self.tool_version,
        }
        if result == z3.unsat:
            return {
                "status": "pass",
                "reason": "native Z3 found no counterexample to required equality",
                "counterexample": None,
                "checker": checker,
            }
        if result == z3.unknown:
            return {
                "status": "unknown",
                "reason": solver.reason_unknown(),
                "counterexample": None,
                "checker": checker,
            }
        model = solver.model()
        return {
            "status": "fail",
            "reason": "native Z3 found a counterexample to required equality",
            "counterexample": {
                "symbol_assignment": {
                    key: str(model.eval(symbol, model_completion=True))
                    for key, symbol in sorted(symbols.items())
                }
            },
            "checker": checker,
        }


def _evaluate(ir: AssuranceIR, counter: NativeZ3BindingEvaluator, effect_ids=None):
    return evaluate_protected_effect_integrity(
        ir,
        resource_binding_evaluator=counter,
        protected_effect_ids=effect_ids,
    )


def _runtime(version: str) -> ProtectedEffectRuntimeFingerprint:
    return ProtectedEffectRuntimeFingerprint(
        environment_digest=f"python:{platform.python_version()}:{platform.platform()}",
        tool_digest=f"z3:{version}",
        worker_image_digest="development:hosted-runner-unattested",
        native_execution=True,
    )


def _fingerprint(evaluation, runtime: ProtectedEffectRuntimeFingerprint):
    return build_execution_fingerprint(
        evaluation,
        environment_digest=runtime.environment_digest,
        tool_digest=runtime.tool_digest,
        worker_image_digest=runtime.worker_image_digest,
        native_execution=runtime.native_execution,
    )


def _seed_cache(
    root: Path,
    ir: AssuranceIR,
    evaluations,
    runtime: ProtectedEffectRuntimeFingerprint,
) -> ProtectedEffectEvidenceCache:
    cache = ProtectedEffectEvidenceCache(HardenedResultCache(root))
    for evaluation in evaluations:
        if evaluation.status != "pass":
            raise AssertionError("base native-solver evidence must pass")
        fingerprint = _fingerprint(evaluation, runtime)
        evidence = protected_effect_evaluation_to_evidence(
            ir,
            evaluation,
            policy_digest=POLICY,
            execution_fingerprint=fingerprint,
            signing_key=KEY,
        )
        cache.put(
            ir=ir,
            protected_effect_id=evaluation.protected_effect_id,
            policy_digest=POLICY,
            execution_fingerprint=fingerprint,
            evidence=evidence,
            signature_key=KEY,
        )
    return cache


def _evaluation_statuses(evaluations) -> dict[str, str]:
    return {item.protected_effect_id: item.status for item in evaluations}


def _evidence_statuses(evidence: list[VerificationEvidence]) -> dict[str, str]:
    statuses: dict[str, str] = {}
    for record in evidence:
        effect_id = str(record.intent["protected_effect_id"])
        claims = [
            claim
            for claim in record.backend_claims
            if claim.backend == PROTECTED_EFFECT_CHECKER_ID
            and claim.guarantee_type == PROTECTED_EFFECT_GUARANTEE
        ]
        if len(claims) != 1:
            raise AssertionError("expected one Protected Effect claim")
        statuses[effect_id] = claims[0].status.value
    return statuses


def _timed(function):
    start = time.perf_counter_ns()
    value = function()
    return value, time.perf_counter_ns() - start


def run_benchmark(output_dir: Path, *, sizes: tuple[int, ...], repeats: int) -> dict[str, Any]:
    """Run AB/BA paired full and incremental native-solver evaluations."""

    if not sizes or any(size < 2 or size > 32 for size in sizes) or len(set(sizes)) != len(sizes):
        raise ValueError("sizes must be distinct integers in [2,32]")
    if not 1 <= repeats <= 10:
        raise ValueError("repeats must be in [1,10]")
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise ValueError("native solver benchmark output directory must be empty")

    samples: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="ovk-native-solver-reuse-") as directory:
        root = Path(directory)
        for size in sizes:
            base_files = {f"route_{i:04d}.py": _source(i) for i in range(size)}
            base_ir = _compile(
                base_files=base_files,
                head_files=base_files,
                base_revision="initial",
                head_revision="base",
                size=size,
            )
            seed_counter = NativeZ3BindingEvaluator()
            seed_evaluations = _evaluate(base_ir, seed_counter)
            if (
                seed_counter.calls != size
                or set(_evaluation_statuses(seed_evaluations).values()) != {"pass"}
            ):
                raise AssertionError(
                    "base cohort did not execute one passing native solver call per effect"
                )
            runtime = _runtime(seed_counter.tool_version)

            cases = (
                ("unchanged", set()),
                ("one_scope_changed", {0}),
                ("half_scopes_changed", set(range(size // 2))),
            )
            for case_name, changed in cases:
                head_files = {
                    f"route_{i:04d}.py": _source(i, mismatched_scope=i in changed)
                    for i in range(size)
                }
                head_ir = _compile(
                    base_files=base_files,
                    head_files=head_files,
                    base_revision="base",
                    head_revision=f"{case_name}-head",
                    size=size,
                )
                for repeat in range(repeats):
                    full_counter = NativeZ3BindingEvaluator()
                    incremental_counter = NativeZ3BindingEvaluator()
                    cache = _seed_cache(
                        root / f"cache-{size}-{case_name}-{repeat}",
                        base_ir,
                        seed_evaluations,
                        runtime,
                    )

                    def full_run():
                        return _evaluate(head_ir, full_counter)

                    def incremental_run():
                        return execute_incremental_protected_effect_assurance(
                            base_ir,
                            head_ir,
                            policy_digest=POLICY,
                            runtime_fingerprint_provider=lambda _effect_id: runtime,
                            evidence_cache=cache,
                            signature_key=KEY,
                            signing_key=KEY,
                            evaluator=lambda ir, protected_effect_ids=None: _evaluate(
                                ir,
                                incremental_counter,
                                protected_effect_ids,
                            ),
                        )

                    if repeat % 2 == 0:
                        full, full_ns = _timed(full_run)
                        incremental, incremental_ns = _timed(incremental_run)
                        order = "full_then_incremental"
                    else:
                        incremental, incremental_ns = _timed(incremental_run)
                        full, full_ns = _timed(full_run)
                        order = "incremental_then_full"

                    full_statuses = _evaluation_statuses(full)
                    incremental_statuses = _evidence_statuses(incremental.evidence)
                    if full_statuses != incremental_statuses:
                        raise AssertionError("full and incremental native-solver statuses differ")
                    if full_counter.calls != size:
                        raise AssertionError("full evaluation did not invoke Z3 once per effect")
                    if incremental_counter.calls != len(incremental.fresh_effects):
                        raise AssertionError("incremental native calls do not match fresh effects")
                    if incremental_counter.calls != len(changed):
                        raise AssertionError("incremental native calls do not match changed cohort")

                    samples.append(
                        {
                            "size": size,
                            "case": case_name,
                            "repeat": repeat,
                            "order": order,
                            "changed_effects": len(changed),
                            "full_native_solver_calls": full_counter.calls,
                            "incremental_native_solver_calls": incremental_counter.calls,
                            "avoided_native_solver_calls": (
                                full_counter.calls - incremental_counter.calls
                            ),
                            "full_ns": full_ns,
                            "incremental_ns": incremental_ns,
                            "full_statuses": full_statuses,
                            "incremental_statuses": incremental_statuses,
                            "fresh_effects": sorted(incremental.fresh_effects),
                            "reused_effects": sorted(incremental.reused_effects),
                        }
                    )

    summaries = []
    for size in sizes:
        for case_name in ("unchanged", "one_scope_changed", "half_scopes_changed"):
            cohort = [row for row in samples if row["size"] == size and row["case"] == case_name]
            summaries.append(
                {
                    "size": size,
                    "case": case_name,
                    "trials": len(cohort),
                    "median_full_ns": int(statistics.median(row["full_ns"] for row in cohort)),
                    "median_incremental_ns": int(
                        statistics.median(row["incremental_ns"] for row in cohort)
                    ),
                    "native_solver_calls_full": cohort[0]["full_native_solver_calls"],
                    "native_solver_calls_incremental": cohort[0]["incremental_native_solver_calls"],
                    "native_solver_calls_avoided": cohort[0]["avoided_native_solver_calls"],
                }
            )

    version_probe = NativeZ3BindingEvaluator()
    report = {
        "schema": "ovk.pe_native_solver_reuse_benchmark.v1",
        "scope": "synthetic development benchmark with actual native Z3 invocations",
        "z3_version": version_probe.tool_version,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "production_reliance_authorized": False,
        "limitations": [
            "The source corpus is generated and does not estimate production change distributions.",
            "The benchmark evaluator bypasses the production structural-equality "
            "fast path to force native Z3 execution.",
            "Hosted-runner timings include interpreter, cache, signing, filesystem, "
            "and scheduling noise.",
            "Avoided calls establish work suppression for this model, not end-to-end "
            "speedup or verifier soundness.",
        ],
        "summaries": summaries,
        "samples": samples,
    }
    (output_dir / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# Native Z3 incremental-reuse benchmark",
        "",
        "| Size | Case | Full calls | Incremental calls | Avoided calls | "
        "Median full ns | Median incremental ns |",
        "|---:|---|---:|---:|---:|---:|---:|",
    ]
    for row in summaries:
        lines.append(
            (
                "| {size} | {case} | {full} | {incremental} | {avoided} | "
                "{full_ns} | {incremental_ns} |"
            ).format(
                size=row["size"],
                case=row["case"],
                full=row["native_solver_calls_full"],
                incremental=row["native_solver_calls_incremental"],
                avoided=row["native_solver_calls_avoided"],
                full_ns=row["median_full_ns"],
                incremental_ns=row["median_incremental_ns"],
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
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sizes", type=int, nargs="+", default=[4, 16])
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    report = run_benchmark(args.output_dir, sizes=tuple(args.sizes), repeats=args.repeats)
    avoided = sum(row["native_solver_calls_avoided"] for row in report["summaries"])
    print(
        f"Native Z3 cohorts: {len(report['summaries'])}; "
        f"avoided calls across cohort definitions: {avoided}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
