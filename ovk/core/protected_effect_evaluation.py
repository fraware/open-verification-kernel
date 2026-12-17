"""Compose Protected Effect Integrity obligations with backend evidence.

This module is the first end-to-end semantic evaluator over Assurance IR. It
preserves three-valued outcomes:

- pass: complete extraction coverage and every required integrity dimension is
  established;
- fail: at least one integrity dimension has a concrete violation;
- unknown: no violation is established, but extraction or proof evidence is
  incomplete.

It does not emit an OVK merge recommendation.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Literal

from pydantic import BaseModel, Field

from ovk.adapters.z3.resource_binding import evaluate_resource_binding_with_z3
from ovk.core.assurance_ir import AssuranceIR, ResourceBinding
from ovk.core.protected_effect_integrity import (
    IntegrityCheck,
    ProtectedEffectIntegrityObligation,
    compile_protected_effect_integrity,
)


EvaluationStatus = Literal["pass", "fail", "unknown"]
BindingEvaluator = Callable[[AssuranceIR, ResourceBinding], dict[str, Any]]


class ResourceBindingEvidence(BaseModel):
    binding_id: str
    status: EvaluationStatus
    reason: str
    counterexample: dict[str, Any] | None = None
    checker_id: str | None = None
    checker_version: str | None = None
    engine: str | None = None
    tool_version: str | None = None


class ProtectedEffectIntegrityEvaluation(BaseModel):
    schema_version: Literal["ovk.protected_effect_integrity.evaluation.v1"] = (
        "ovk.protected_effect_integrity.evaluation.v1"
    )
    obligation_id: str
    protected_effect_id: str
    assurance_ir_digest: str
    extraction_coverage: str
    status: EvaluationStatus
    reason: str
    checks: list[IntegrityCheck]
    resource_binding_evidence: list[ResourceBindingEvidence] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)


def _binding_map(ir: AssuranceIR) -> dict[str, ResourceBinding]:
    return {binding.binding_id: binding for binding in ir.resource_bindings}


def _resolve_resource_check(
    *,
    ir: AssuranceIR,
    obligation: ProtectedEffectIntegrityObligation,
    check: IntegrityCheck,
    evaluator: BindingEvaluator,
) -> tuple[IntegrityCheck, list[ResourceBindingEvidence]]:
    if check.dimension != "resource_binding" or check.status != "unknown":
        return check, []

    bindings = _binding_map(ir)
    evidence_by_binding: dict[str, ResourceBindingEvidence] = {}

    def evaluate_binding(binding_id: str) -> ResourceBindingEvidence:
        cached = evidence_by_binding.get(binding_id)
        if cached is not None:
            return cached

        binding = bindings.get(binding_id)
        if binding is None:
            result = ResourceBindingEvidence(
                binding_id=binding_id,
                status="unknown",
                reason="resource-binding obligation is absent from Assurance IR",
            )
            evidence_by_binding[binding_id] = result
            return result

        raw = evaluator(ir, binding)
        status = str(raw.get("status", "unknown"))
        if status not in {"pass", "fail", "unknown"}:
            status = "unknown"
        checker = (
            raw.get("checker")
            if isinstance(raw.get("checker"), dict)
            else {}
        )
        result = ResourceBindingEvidence(
            binding_id=binding_id,
            status=status,
            reason=str(
                raw.get(
                    "reason",
                    "resource-binding evaluator returned no reason",
                )
            ),
            counterexample=raw.get("counterexample"),
            checker_id=checker.get("checker_id"),
            checker_version=checker.get("checker_version"),
            engine=checker.get("engine"),
            tool_version=checker.get("tool_version"),
        )
        evidence_by_binding[binding_id] = result
        return result

    # New path-aware obligations require every represented effect path to have
    # an established resource relation. Within one path, multiple candidate
    # guards/bindings are alternatives.
    if obligation.path_ids and (
        obligation.path_resource_binding_ids
        or obligation.path_exact_resource_guard_ids
    ):
        path_statuses: dict[str, EvaluationStatus] = {}
        established_evidence_ids: set[str] = set()

        for path_id in obligation.path_ids:
            exact_guard_ids = obligation.path_exact_resource_guard_ids.get(
                path_id,
                [],
            )
            if exact_guard_ids:
                path_statuses[path_id] = "pass"
                established_evidence_ids.update(exact_guard_ids)
                continue

            binding_ids = obligation.path_resource_binding_ids.get(
                path_id,
                [],
            )
            path_evidence = [
                evaluate_binding(binding_id)
                for binding_id in binding_ids
            ]
            if any(item.status == "pass" for item in path_evidence):
                path_statuses[path_id] = "pass"
                established_evidence_ids.update(
                    item.binding_id
                    for item in path_evidence
                    if item.status == "pass"
                )
            elif path_evidence and all(
                item.status == "fail" for item in path_evidence
            ):
                path_statuses[path_id] = "fail"
            else:
                path_statuses[path_id] = "unknown"

        evidence = sorted(
            evidence_by_binding.values(),
            key=lambda item: item.binding_id,
        )

        failed_paths = sorted(
            path_id
            for path_id, status in path_statuses.items()
            if status == "fail"
        )
        if failed_paths:
            return (
                IntegrityCheck(
                    dimension="resource_binding",
                    status="violated",
                    reason=(
                        "resource binding is refuted on at least one "
                        "protected-effect path: "
                        + ", ".join(failed_paths)
                    ),
                    evidence_ids=sorted(
                        item.binding_id
                        for item in evidence
                        if item.status == "fail"
                    ),
                ),
                evidence,
            )

        if path_statuses and all(
            status == "pass" for status in path_statuses.values()
        ):
            return (
                IntegrityCheck(
                    dimension="resource_binding",
                    status="established",
                    reason=(
                        "every protected-effect path has at least one "
                        "established candidate resource binding"
                    ),
                    evidence_ids=sorted(established_evidence_ids),
                ),
                evidence,
            )

        unresolved_paths = sorted(
            path_id
            for path_id, status in path_statuses.items()
            if status == "unknown"
        )
        return (
            IntegrityCheck(
                dimension="resource_binding",
                status="unknown",
                reason=(
                    "resource binding remains unresolved on protected-effect "
                    "paths: "
                    + ", ".join(unresolved_paths)
                ),
                evidence_ids=sorted(
                    set(obligation.resource_binding_ids)
                    | established_evidence_ids
                ),
            ),
            evidence,
        )

    # Backward-compatible fallback for obligations produced without path-local
    # binding groups.
    evidence = [
        evaluate_binding(binding_id)
        for binding_id in obligation.resource_binding_ids
    ]
    if not evidence:
        return check, evidence

    if any(item.status == "pass" for item in evidence):
        return (
            IntegrityCheck(
                dimension="resource_binding",
                status="established",
                reason=(
                    "at least one candidate authorization guard has an "
                    "established resource binding"
                ),
                evidence_ids=sorted(
                    item.binding_id
                    for item in evidence
                    if item.status == "pass"
                ),
            ),
            evidence,
        )

    if all(item.status == "fail" for item in evidence):
        return (
            IntegrityCheck(
                dimension="resource_binding",
                status="violated",
                reason=(
                    "every candidate authorization guard has a refuted "
                    "resource binding"
                ),
                evidence_ids=sorted(
                    item.binding_id for item in evidence
                ),
            ),
            evidence,
        )

    return (
        IntegrityCheck(
            dimension="resource_binding",
            status="unknown",
            reason=(
                "no candidate resource binding is established and at least "
                "one remains unresolved"
            ),
            evidence_ids=sorted(
                item.binding_id for item in evidence
            ),
        ),
        evidence,
    )


def _overall_status(
    *,
    checks: list[IntegrityCheck],
    extraction_coverage: str,
) -> tuple[EvaluationStatus, str]:
    violated = [check.dimension for check in checks if check.status == "violated"]
    if violated:
        return "fail", "integrity violation established in: " + ", ".join(sorted(violated))

    if extraction_coverage != "complete":
        return (
            "unknown",
            f"source extraction coverage is {extraction_coverage}; pass claims require complete coverage",
        )

    unresolved = [check.dimension for check in checks if check.status == "unknown"]
    if unresolved:
        return "unknown", "integrity obligations unresolved in: " + ", ".join(sorted(unresolved))

    return "pass", "all protected-effect integrity dimensions are established under declared assumptions"


def protected_effect_coverage(
    ir: AssuranceIR,
    protected_effect_id: str,
) -> tuple[str, list[str]]:
    """Return conservative local coverage when every relevant path declares it.

    Older or non-FastAPI IR producers may omit path-local coverage. In that
    case the historical global IR coverage remains authoritative.
    """

    paths = [
        path
        for path in ir.paths
        if protected_effect_id in path.protected_effect_ids
    ]
    if not paths or any(path.coverage_status is None for path in paths):
        return ir.coverage.status, list(ir.coverage.assumptions)

    statuses = [str(path.coverage_status) for path in paths]
    assumptions = sorted(
        {
            assumption
            for path in paths
            for assumption in path.coverage_assumptions
        }
    )

    if all(status == "complete" for status in statuses):
        return "complete", assumptions

    # No non-complete local status can authorize PASS. Preserve a useful
    # diagnostic status while maintaining that invariant.
    if "unknown" in statuses:
        return "unknown", assumptions
    if "partial" in statuses:
        return "partial", assumptions
    return "inapplicable", assumptions


def evaluate_protected_effect_integrity(
    ir: AssuranceIR,
    *,
    resource_binding_evaluator: BindingEvaluator = evaluate_resource_binding_with_z3,
    protected_effect_ids: Iterable[str] | None = None,
) -> list[ProtectedEffectIntegrityEvaluation]:
    """Evaluate all or an explicit subset of protected effects.

    The historical default evaluates every represented protected effect.
    Incremental callers may supply stable protected-effect IDs. Unknown requested
    IDs fail closed instead of being silently ignored.
    """

    requested: set[str] | None = None
    if protected_effect_ids is not None:
        requested = {
            effect_id.strip()
            for effect_id in protected_effect_ids
            if effect_id.strip()
        }
        known = {
            effect.protected_effect_id
            for effect in ir.protected_effects
        }
        unknown = requested - known
        if unknown:
            raise ValueError(
                "unknown protected effect ids: " + ", ".join(sorted(unknown))
            )

    obligations = compile_protected_effect_integrity(ir, protected_effect_ids=requested)
    # The built-in checker reads the IR and never mutates it. Reuse its
    # content identity only within this synchronous evaluation; custom
    # callbacks retain the historical per-result recomputation boundary.
    ir_digest = (
        ir.assurance_ir_digest
        if obligations and resource_binding_evaluator is evaluate_resource_binding_with_z3
        else None
    )

    results: list[ProtectedEffectIntegrityEvaluation] = []
    for obligation in obligations:
        checks: list[IntegrityCheck] = []
        resource_evidence: list[ResourceBindingEvidence] = []

        for check in obligation.checks:
            resolved, evidence = _resolve_resource_check(
                ir=ir,
                obligation=obligation,
                check=check,
                evaluator=resource_binding_evaluator,
            )
            checks.append(resolved)
            resource_evidence.extend(evidence)

        extraction_coverage, coverage_assumptions = (
            protected_effect_coverage(
                ir,
                obligation.protected_effect_id,
            )
        )
        status, reason = _overall_status(
            checks=checks,
            extraction_coverage=extraction_coverage,
        )
        results.append(
            ProtectedEffectIntegrityEvaluation(
                obligation_id=obligation.obligation_id,
                protected_effect_id=obligation.protected_effect_id,
                assurance_ir_digest=ir_digest if ir_digest is not None else ir.assurance_ir_digest,
                extraction_coverage=extraction_coverage,
                status=status,
                reason=reason,
                checks=checks,
                resource_binding_evidence=resource_evidence,
                assumptions=[
                    *obligation.assumptions,
                    *coverage_assumptions,
                ],
            )
        )

    return results
