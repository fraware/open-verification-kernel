from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from ovk.core.assurance_ir import (
    AssuranceCoverage,
    AssuranceExtractorIdentity,
    AssuranceIR,
    AuthorizationGuard,
    EffectRef,
    PrincipalRef,
    ProtectedEffect,
    ResourceBinding,
    ResourceRef,
    SemanticOrigin,
    SemanticPath,
)
from ovk.core.bundle import make_bundle
from ovk.core.evidence_invariants import check_evidence_bundle_invariants
from ovk.core.evidence_integrity import (
    verify_evidence_digest,
)
from ovk.core.models import VerificationSubject
from ovk.core.protected_effect_evaluation import evaluate_protected_effect_integrity
from ovk.core.protected_effect_evidence import (
    BindingCheckerFingerprint,
    PROTECTED_EFFECT_CHECKER_ID,
    PROTECTED_EFFECT_CHECKER_VERSION,
    ProtectedEffectEvidenceCache,
    ProtectedEffectExecutionFingerprint,
    ProtectedEffectReusePolicy,
    build_execution_fingerprint,
    evaluate_protected_effect_evidence_reuse,
    protected_effect_evaluation_to_evidence,
)
from ovk.core.resource_identity import ResourceIdentityTerm
from ovk.core.result_cache import HardenedResultCache


TEST_SIGNING_KEY = b"protected-effect-reuse-test-key"


def _origin(path: str) -> SemanticOrigin:
    return SemanticOrigin(
        path=path,
        extractor_id="test.protected_effect",
        extractor_version="0.1.0",
    )


def _simple_ir(*, head_sha: str = "head-a") -> AssuranceIR:
    return AssuranceIR(
        subject=VerificationSubject(
            repo="example/app",
            base_sha="base",
            head_sha=head_sha,
        ),
        extractor=AssuranceExtractorIdentity(
            extractor_id="test.extractor",
            extractor_version="0.1.0",
        ),
        coverage=AssuranceCoverage(
            status="complete",
            confidence=1.0,
            assumptions=["test extractor faithfully represents the fixture"],
        ),
        principals=[
            PrincipalRef(
                principal_id="p:user",
                symbol="user",
                origin=_origin("routes.py"),
            )
        ],
        resources=[
            ResourceRef(
                resource_id="r:invoice",
                symbol="invoice_id",
                identity_term=ResourceIdentityTerm.symbol("invoice_id"),
                origin=_origin("routes.py"),
            )
        ],
        effects=[
            EffectRef(
                effect_id="e:refund",
                name="billing.invoice.refund",
                origin=_origin("routes.py"),
            )
        ],
        guards=[
            AuthorizationGuard(
                guard_id="g:refund",
                principal_id="p:user",
                effect_id="e:refund",
                resource_id="r:invoice",
                origin=_origin("routes.py"),
            )
        ],
        protected_effects=[
            ProtectedEffect(
                protected_effect_id="pe:refund",
                principal_id="p:user",
                effect_id="e:refund",
                resource_id="r:invoice",
                origin=_origin("routes.py"),
            )
        ],
        paths=[
            SemanticPath(
                path_id="path:refund",
                entrypoint="POST /refund",
                guard_ids=["g:refund"],
                protected_effect_ids=["pe:refund"],
                origin=_origin("routes.py"),
            )
        ],
    )


def _literal_binding_ir(*, head_sha: str = "head-a") -> AssuranceIR:
    ir = _simple_ir(head_sha=head_sha)
    ir.resources = [
        ResourceRef(
            resource_id="r:authorized",
            symbol="authorized_project",
            identity_term=ResourceIdentityTerm.literal("project-a"),
            origin=_origin("routes.py"),
        ),
        ResourceRef(
            resource_id="r:document",
            symbol="document",
            attribute_terms={
                "project_id": ResourceIdentityTerm.literal("project-a"),
            },
            origin=_origin("routes.py"),
        ),
    ]
    ir.guards[0].resource_id = "r:authorized"
    ir.protected_effects[0].resource_id = "r:document"
    ir.resource_bindings = [
        ResourceBinding(
            binding_id="binding:project-document",
            authorized_resource_id="r:authorized",
            acted_resource_id="r:document",
            relation="equal",
            authorized_projection="identity",
            acted_projection="attribute",
            acted_attribute="project_id",
            origin=_origin("routes.py"),
        )
    ]
    ir.paths[0].binding_ids = ["binding:project-document"]
    return ir


def _fingerprint(evaluation, *, suffix: str = "1") -> ProtectedEffectExecutionFingerprint:
    return build_execution_fingerprint(
        evaluation,
        environment_digest=f"env-{suffix}",
        tool_digest=f"tool-{suffix}",
        worker_image_digest=f"sha256:worker-{suffix}",
        native_execution=True,
    )


def _evidence(ir: AssuranceIR, *, policy_digest: str = "policy-a"):
    evaluation = evaluate_protected_effect_integrity(ir)[0]
    fingerprint = _fingerprint(evaluation)
    evidence = protected_effect_evaluation_to_evidence(
        ir,
        evaluation,
        policy_digest=policy_digest,
        execution_fingerprint=fingerprint,
        signing_key=TEST_SIGNING_KEY,
    )
    return evaluation, fingerprint, evidence


def test_protected_effect_evidence_is_sealed_and_non_controlling() -> None:
    ir = _simple_ir()
    evaluation = evaluate_protected_effect_integrity(ir)[0]
    fingerprint = _fingerprint(evaluation)
    evidence = protected_effect_evaluation_to_evidence(
        ir,
        evaluation,
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
    )

    assert evaluation.status == "pass"
    assert evidence.evidence_digest
    assert verify_evidence_digest(evidence)
    assert evidence.checker_id == PROTECTED_EFFECT_CHECKER_ID
    assert evidence.checker_version == PROTECTED_EFFECT_CHECKER_VERSION
    assert evidence.policy_digest == "policy-a"
    assert evidence.backend_claims[0].required is False
    assert evidence.decision["decision_state"] == "needs_review"
    assert evidence.decision["merge_recommendation"] == "require_human_review"
    assert evidence.decision["controlling_finding_ids"] == []
    assert any(
        item.get("kind") == "protected_effect_execution_fingerprint"
        and item.get("fingerprint_digest") == fingerprint.fingerprint_digest
        for item in evidence.generated_artifacts
    )

    bundle = make_bundle([evidence])
    issues = check_evidence_bundle_invariants(bundle)
    errors = [issue for issue in issues if issue.severity == "error"]
    assert errors == []


def test_literal_binding_evidence_records_observed_checker_provenance() -> None:
    ir = _literal_binding_ir()
    evaluation = evaluate_protected_effect_integrity(ir)[0]

    assert evaluation.status == "pass"
    assert len(evaluation.resource_binding_evidence) == 1
    binding = evaluation.resource_binding_evidence[0]
    assert binding.engine == "structural"
    assert binding.checker_id == "ovk.resource_binding.v1"
    assert binding.checker_version == "0.4.0"

    fingerprint = _fingerprint(evaluation)
    assert fingerprint.binding_checkers == [
        BindingCheckerFingerprint(
            checker_id="ovk.resource_binding.v1",
            checker_version="0.4.0",
            engine="structural",
        )
    ]


def test_declared_binding_checker_fingerprint_must_match_evaluation() -> None:
    ir = _literal_binding_ir()
    evaluation = evaluate_protected_effect_integrity(ir)[0]
    fingerprint = _fingerprint(evaluation).model_copy(
        update={"binding_checkers": []}
    )

    with pytest.raises(ValueError, match="binding_checkers do not match"):
        protected_effect_evaluation_to_evidence(
            ir,
            evaluation,
            policy_digest="policy-a",
            execution_fingerprint=fingerprint,
        )


def test_same_semantics_across_head_sha_is_reusable() -> None:
    base = _simple_ir(head_sha="head-a")
    _, fingerprint, evidence = _evidence(base)
    head = _simple_ir(head_sha="head-b")

    decision = evaluate_protected_effect_evidence_reuse(
        evidence,
        head_ir=head,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )

    assert decision.eligible is True
    assert decision.reason_codes == []


@pytest.mark.parametrize(
    ("mutation", "expected_reason"),
    [
        ("policy", "policy_digest_mismatch"),
        ("fingerprint", "runtime_fingerprint_mismatch"),
        ("semantic", "semantic_slice_mismatch"),
    ],
)
def test_reuse_rejects_identity_mismatches(mutation: str, expected_reason: str) -> None:
    base = _simple_ir()
    _, fingerprint, evidence = _evidence(base)
    head = _simple_ir(head_sha="head-b")
    policy_digest = "policy-a"
    current_runtime_fingerprint = fingerprint.runtime_fingerprint

    if mutation == "policy":
        policy_digest = "policy-b"
    elif mutation == "fingerprint":
        current_runtime_fingerprint = fingerprint.runtime_fingerprint.model_copy(
            update={"tool_digest": "different-tool"}
        )
    elif mutation == "semantic":
        head.resources[0].identity_term = ResourceIdentityTerm.symbol("body.invoice_id")

    decision = evaluate_protected_effect_evidence_reuse(
        evidence,
        head_ir=head,
        protected_effect_id="pe:refund",
        policy_digest=policy_digest,
        current_runtime_fingerprint=current_runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )

    assert decision.eligible is False
    assert expected_reason in decision.reason_codes


def test_reuse_rejects_tampered_revoked_expired_and_signature_required_evidence() -> None:
    ir = _simple_ir()
    _, fingerprint, evidence = _evidence(ir)
    completed = datetime.fromisoformat(evidence.completed_at.replace("Z", "+00:00"))

    tampered = evidence.model_copy(deep=True)
    tampered.backend_claims[0].limits.append("tampered")

    tampered_decision = evaluate_protected_effect_evidence_reuse(
        tampered,
        head_ir=ir,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )
    assert tampered_decision.eligible is False
    assert "invalid_evidence_digest" in tampered_decision.reason_codes

    revoked = evaluate_protected_effect_evidence_reuse(
        evidence,
        head_ir=ir,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
        reuse_policy=ProtectedEffectReusePolicy(
            revoked_evidence_digests=[evidence.evidence_digest],
        ),
    )
    assert revoked.eligible is False
    assert "evidence_revoked" in revoked.reason_codes

    expired = evaluate_protected_effect_evidence_reuse(
        evidence,
        head_ir=ir,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
        reuse_policy=ProtectedEffectReusePolicy(max_age_seconds=60),
        now=completed + timedelta(seconds=61),
    )
    assert expired.eligible is False
    assert "evidence_expired" in expired.reason_codes

    unsigned = protected_effect_evaluation_to_evidence(
        ir,
        evaluate_protected_effect_integrity(ir)[0],
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
    )
    signature_required = evaluate_protected_effect_evidence_reuse(
        unsigned,
        head_ir=ir,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        reuse_policy=ProtectedEffectReusePolicy(require_signature=True),
    )
    assert signature_required.eligible is False
    assert "signature_required" in signature_required.reason_codes


def test_hardened_cache_reissues_new_head_evidence_without_rerunning_checker(
    tmp_path: Path,
) -> None:
    base = _simple_ir(head_sha="head-a")
    _, fingerprint, evidence = _evidence(base)
    cache = ProtectedEffectEvidenceCache(
        HardenedResultCache(tmp_path, ttl_seconds=86400)
    )

    key = cache.put(
        ir=base,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
        evidence=evidence,
        signature_key=TEST_SIGNING_KEY,
    )
    assert key

    head = _simple_ir(head_sha="head-b")
    reused = cache.reuse_for_head(
        head_ir=head,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )

    assert reused is not None
    assert reused.subject["head_sha"] == "head-b"
    assert reused.evidence_digest != evidence.evidence_digest
    assert verify_evidence_digest(reused)
    assert reused.signature is not None
    assert reused.backend_claims[0].status.value == "pass"
    assert reused.backend_claims[0].required is False
    reuse_artifact = next(
        item
        for item in reused.generated_artifacts
        if item.get("kind") == "protected_effect_evidence_reuse"
    )
    assert reuse_artifact["prior_evidence_digest"] == evidence.evidence_digest
    assert reuse_artifact["reuse_decision"]["eligible"] is True


def test_hardened_cache_misses_on_semantic_policy_or_fingerprint_change(
    tmp_path: Path,
) -> None:
    base = _simple_ir()
    _, fingerprint, evidence = _evidence(base)
    cache = ProtectedEffectEvidenceCache(HardenedResultCache(tmp_path))
    cache.put(
        ir=base,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
        evidence=evidence,
        signature_key=TEST_SIGNING_KEY,
    )

    semantic_change = _simple_ir(head_sha="head-b")
    semantic_change.resources[0].identity_term = ResourceIdentityTerm.symbol(
        "body.invoice_id"
    )
    assert cache.reuse_for_head(
        head_ir=semantic_change,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    ) is None

    unchanged = _simple_ir(head_sha="head-b")
    assert cache.reuse_for_head(
        head_ir=unchanged,
        protected_effect_id="pe:refund",
        policy_digest="policy-b",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    ) is None
    assert cache.reuse_for_head(
        head_ir=unchanged,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint.model_copy(
            update={"environment_digest": "env-other"}
        ),
        signature_key=TEST_SIGNING_KEY,
    ) is None


def test_unfingerprinted_evidence_is_sealed_but_never_reusable() -> None:
    ir = _simple_ir()
    evaluation = evaluate_protected_effect_integrity(ir)[0]
    evidence = protected_effect_evaluation_to_evidence(
        ir,
        evaluation,
        policy_digest="policy-a",
        execution_fingerprint=None,
    )
    fingerprint = _fingerprint(evaluation)

    assert verify_evidence_digest(evidence)
    decision = evaluate_protected_effect_evidence_reuse(
        evidence,
        head_ir=ir,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        reuse_policy=ProtectedEffectReusePolicy(require_signature=False),
    )
    assert decision.eligible is False
    assert "missing_or_invalid_execution_fingerprint" in decision.reason_codes



def test_signed_evidence_reuse_requires_correct_signature_key() -> None:
    ir = _simple_ir()
    evaluation = evaluate_protected_effect_integrity(ir)[0]
    fingerprint = _fingerprint(evaluation)
    signing_key = TEST_SIGNING_KEY
    evidence = protected_effect_evaluation_to_evidence(
        ir,
        evaluation,
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
        signing_key=signing_key,
    )
    assert evidence.signature is not None

    accepted = evaluate_protected_effect_evidence_reuse(
        evidence,
        head_ir=_simple_ir(head_sha="head-b"),
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        reuse_policy=ProtectedEffectReusePolicy(require_signature=True),
        signature_key=signing_key,
    )
    assert accepted.eligible is True

    rejected = evaluate_protected_effect_evidence_reuse(
        evidence,
        head_ir=_simple_ir(head_sha="head-b"),
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        reuse_policy=ProtectedEffectReusePolicy(require_signature=True),
        signature_key=b"wrong-key",
    )
    assert rejected.eligible is False
    assert "invalid_signature" in rejected.reason_codes


def test_semantic_cache_rejects_tampered_evidence_payload(tmp_path: Path) -> None:
    import json

    base = _simple_ir()
    _, fingerprint, evidence = _evidence(base)
    cache = ProtectedEffectEvidenceCache(HardenedResultCache(tmp_path))
    cache.put(
        ir=base,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
        evidence=evidence,
        signature_key=TEST_SIGNING_KEY,
    )

    path = next((tmp_path / "semantic-evidence").glob("*.json"))
    record = json.loads(path.read_text(encoding="utf-8"))
    record["payload"]["backend_claims"][0]["status"] = "fail"
    path.write_text(json.dumps(record), encoding="utf-8")

    reused = cache.reuse_for_head(
        head_ir=_simple_ir(head_sha="head-b"),
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )
    assert reused is None


def _local_complete_global_partial_ir(*, head_sha: str = "head-a") -> AssuranceIR:
    ir = _simple_ir(head_sha=head_sha)
    ir.coverage.status = "partial"
    ir.coverage.unsupported_constructs = [
        "unrelated.py:other_handler:control_flow_outside_v1_subset"
    ]
    ir.coverage.assumptions = ["global extractor has unrelated unsupported code"]
    ir.paths[0].coverage_status = "complete"
    ir.paths[0].unsupported_constructs = []
    ir.paths[0].coverage_assumptions = [
        "protected-effect prefix is fully represented"
    ]
    return ir


def test_fresh_evidence_uses_effect_local_coverage_scope() -> None:
    ir = _local_complete_global_partial_ir()
    evaluation, _, evidence = _evidence(ir)

    assert evaluation.status == "pass"
    assert evaluation.extraction_coverage == "complete"
    assert evidence.coverage is not None
    assert evidence.coverage["status"] == "complete"
    assert evidence.coverage["scope"] == "protected_effect"
    assert evidence.coverage["source"] == "path_local"
    assert evidence.coverage["protected_effect_id"] == "pe:refund"
    assert evidence.coverage["unsupported_constructs"] == []
    assert evidence.coverage["assumptions"] == [
        "protected-effect prefix is fully represented"
    ]


def test_reissued_evidence_recomputes_effect_local_coverage(
    tmp_path: Path,
) -> None:
    base = _local_complete_global_partial_ir(head_sha="head-a")
    _, fingerprint, evidence = _evidence(base)
    cache = ProtectedEffectEvidenceCache(
        HardenedResultCache(tmp_path, ttl_seconds=86400)
    )
    cache.put(
        ir=base,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
        evidence=evidence,
        signature_key=TEST_SIGNING_KEY,
    )

    head = _local_complete_global_partial_ir(head_sha="head-b")
    reused = cache.reuse_for_head(
        head_ir=head,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
        signing_key=TEST_SIGNING_KEY,
    )

    assert reused is not None
    assert reused.coverage is not None
    assert reused.coverage["status"] == "complete"
    assert reused.coverage["scope"] == "protected_effect"
    assert reused.coverage["source"] == "path_local"
    assert verify_evidence_digest(reused)


def test_evidence_coverage_falls_back_to_global_for_legacy_paths() -> None:
    ir = _simple_ir()
    ir.coverage.status = "partial"
    ir.coverage.unsupported_constructs = ["legacy-global-gap"]

    evaluation, _, evidence = _evidence(ir)

    assert evaluation.status == "unknown"
    assert evaluation.extraction_coverage == "partial"
    assert evidence.coverage is not None
    assert evidence.coverage["status"] == "partial"
    assert evidence.coverage["source"] == "assurance_ir_global"
    assert evidence.coverage["unsupported_constructs"] == [
        "legacy-global-gap"
    ]



def test_changed_cfg_dominance_invalidates_prior_pass(tmp_path: Path) -> None:
    """Same guard/path IDs, but fresh checker sees changed CFG proof."""
    from ovk.core.assurance_ir import GuardDominanceEvidence

    base = _simple_ir()
    base.guard_dominance_evidence = [GuardDominanceEvidence(
        evidence_id="dominance:refund", guard_id="g:refund",
        protected_effect_id="pe:refund", entrypoint="POST /refund",
        guard_cfg_node_id="guard", effect_cfg_node_id="sink",
        control_flow_summary_digest="cfg-a", dominates=True,
        coverage_status="complete", origin=_origin("routes.py"),
    )]
    head = base.model_copy(deep=True)
    head.subject.base_sha = base.subject.head_sha
    head.subject.head_sha = "head-b"
    head.guard_dominance_evidence[0].dominates = False
    head.guard_dominance_evidence[0].control_flow_summary_digest = "cfg-b"
    _assert_changed_support_refutes_reuse(base, head, tmp_path)


def test_unlisted_pair_binding_invalidates_prior_pass(tmp_path: Path) -> None:
    """The actual evaluator discovers a binding absent from the path's ID list."""
    base = _literal_binding_ir()
    base.paths[0].binding_ids = []
    head = base.model_copy(deep=True)
    head.subject.base_sha = base.subject.head_sha
    head.subject.head_sha = "head-b"
    head.resource_bindings[0].acted_attribute = "missing_attribute"
    _assert_changed_support_refutes_reuse(base, head, tmp_path, expected="unknown")


def _assert_changed_support_refutes_reuse(base, head, tmp_path, *, expected="fail"):
    from ovk.core.incremental_assurance import plan_incremental_assurance
    from ovk.core.incremental_protected_effect_execution import execute_incremental_protected_effect_assurance

    evaluation, fingerprint, evidence = _evidence(base)
    assert evaluation.status == "pass"
    assert evaluate_protected_effect_integrity(head)[0].status == expected
    cache = ProtectedEffectEvidenceCache(HardenedResultCache(tmp_path / "cache"))
    cache.put(ir=base, protected_effect_id="pe:refund", policy_digest="policy-a",
              execution_fingerprint=fingerprint, evidence=evidence, signature_key=TEST_SIGNING_KEY)
    execution = execute_incremental_protected_effect_assurance(
        base, head, policy_digest="policy-a",
        runtime_fingerprint_provider=lambda _: fingerprint.runtime_fingerprint,
        evidence_cache=cache, signature_key=TEST_SIGNING_KEY, signing_key=TEST_SIGNING_KEY,
    )
    # This assertion is deliberately before planner assertions: the baseline
    # demonstrates the observed stale outcome, not just digest inequality.
    assert execution.evidence[0].backend_claims[0].status.value == expected, (
        "stale reuse outcome", execution.reused_effects, expected,
    )
    assert execution.fresh_effects == ["pe:refund"]
    assert execution.reused_effects == []
    assert plan_incremental_assurance(base, head).reverify_effects == ["pe:refund"]
    decision = evaluate_protected_effect_evidence_reuse(
        evidence, head_ir=head, protected_effect_id="pe:refund",
        policy_digest="policy-a", current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )
    assert not decision.eligible
    assert "semantic_slice_mismatch" in decision.reason_codes



def test_removed_collective_cut_invalidates_prior_pass(tmp_path: Path) -> None:
    from ovk.core.assurance_ir import AuthorizationCutSetEvidence, GuardDominanceEvidence

    base = _simple_ir()
    base.guard_dominance_evidence = [GuardDominanceEvidence(
        evidence_id="dominance:refund", guard_id="g:refund",
        protected_effect_id="pe:refund", entrypoint="POST /refund",
        guard_cfg_node_id="guard", effect_cfg_node_id="sink",
        control_flow_summary_digest="cfg-a", dominates=False,
        coverage_status="complete", origin=_origin("routes.py"),
    )]
    base.authorization_cut_set_evidence = [AuthorizationCutSetEvidence(
        evidence_id="cut:refund", protected_effect_id="pe:refund",
        entrypoint="POST /refund", guard_ids=["g:refund"],
        guard_cfg_node_ids={"g:refund": "guard"}, node_control_points=["guard"],
        entry_cfg_node_id="entry", effect_cfg_node_id="sink",
        control_flow_summary_digest="cfg-a", covers_all_paths=True,
        coverage_status="complete", reason="controlled cut fixture",
        origin=_origin("routes.py"),
    )]
    head = base.model_copy(deep=True)
    head.subject.base_sha = base.subject.head_sha
    head.subject.head_sha = "head-b"
    head.authorization_cut_set_evidence = []
    _assert_changed_support_refutes_reuse(base, head, tmp_path)


def test_removed_interpretation_compatibility_invalidates_prior_pass(tmp_path: Path) -> None:
    from ovk.core.assurance_ir import InterpretationCompatibilityEvidence

    base = _literal_binding_ir()
    authorized = ResourceIdentityTerm.interpreted_symbol(
        "authorized_id", input_origin="request.path.id",
        decoder="authorization.parser", output_type="ResourceId",
    )
    acted = ResourceIdentityTerm.interpreted_symbol(
        "acted_id", input_origin="request.path.id",
        decoder="execution.parser", output_type="ResourceId",
    )
    base.resources[0].identity_term = authorized
    base.resources[1].attribute_terms["project_id"] = acted
    base.interpretation_compatibility_evidence = [InterpretationCompatibilityEvidence(
        evidence_id="compat:refund", authorized_interpretation=authorized.interpretation,
        acted_interpretation=acted.interpretation, evidence_kind="interpretation_contract_v1",
        origin=_origin("routes.py"),
    )]
    head = base.model_copy(deep=True)
    head.subject.base_sha = base.subject.head_sha
    head.subject.head_sha = "head-b"
    head.interpretation_compatibility_evidence = []
    from ovk.core.incremental_assurance import plan_incremental_assurance

    evaluation, fingerprint, evidence = _evidence(base)
    assert evaluation.status == "pass"
    assert evaluate_protected_effect_integrity(head)[0].status == "unknown"
    # This engine is already ineligible under the existing runtime policy.
    # Do not broaden reuse simply to construct an attractive counterexample.
    cache = ProtectedEffectEvidenceCache(HardenedResultCache(tmp_path / "cache"))
    with pytest.raises(ValueError, match="binding_checker_runtime_mismatch"):
        cache.put(ir=base, protected_effect_id="pe:refund", policy_digest="policy-a",
                  execution_fingerprint=fingerprint, evidence=evidence, signature_key=TEST_SIGNING_KEY)
    decision = evaluate_protected_effect_evidence_reuse(
        evidence, head_ir=head, protected_effect_id="pe:refund",
        policy_digest="policy-a", current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )
    assert not decision.eligible
    assert "binding_checker_runtime_mismatch" in decision.reason_codes
    assert "semantic_slice_mismatch" in decision.reason_codes, (
        "missing semantic invalidation despite prior runtime refusal", decision.reason_codes,
    )
    assert plan_incremental_assurance(base, head).reverify_effects == ["pe:refund"]


def _transitive_contract_pair():
    """A directly unchanged Service contract that depends on Repository and Store."""
    from ovk.core.assurance_ir import ContractUse, FunctionContract

    base = _simple_ir()
    base.function_contracts = [
        FunctionContract(
            contract_id="service-v1", qualified_name="Service.refund",
            derivation="composed", depends_on=["Repository.load"],
            origin=_origin("service.py"),
        ),
        FunctionContract(
            contract_id="repository-v1", qualified_name="Repository.load",
            derivation="composed", depends_on=["Store.load"],
            origin=_origin("repository.py"),
        ),
        FunctionContract(
            contract_id="store-v1", qualified_name="Store.load",
            origin=_origin("store.py"),
        ),
        FunctionContract(
            contract_id="unrelated-v1", qualified_name="Unrelated.audit",
            origin=_origin("audit.py"),
        ),
    ]
    base.contract_uses = [
        ContractUse(
            use_id="use:service-refund", contract_id="service-v1",
            qualified_name="Service.refund", resource_id="r:invoice",
            origin=_origin("routes.py"),
        )
    ]
    base.paths[0].contract_use_ids = ["use:service-refund"]
    head = base.model_copy(deep=True)
    head.subject.base_sha = base.subject.head_sha
    head.subject.head_sha = "head-b"
    return base, head


@pytest.mark.parametrize(
    ("target", "expect_change"),
    [
        ("direct_parent", True),
        ("transitive_grandparent", True),
        ("removed_dependency", True),
        ("unrelated", False),
    ],
)
def test_transitive_contracts_invalidate_standalone_cache_reuse(
    tmp_path: Path, target: str, expect_change: bool,
) -> None:
    """Direct cache admission must not bypass dependency closure via a local slice."""
    from ovk.core.incremental_assurance import (
        plan_incremental_assurance, protected_effect_semantic_digest,
    )

    base, head = _transitive_contract_pair()
    if target == "direct_parent":
        head.function_contracts[1].contract_id = "repository-v2"
    elif target == "transitive_grandparent":
        head.function_contracts[2].contract_id = "store-v2"
    elif target == "removed_dependency":
        head.function_contracts.pop(2)
    elif target == "unrelated":
        head.function_contracts[3].contract_id = "unrelated-v2"

    base_digest = protected_effect_semantic_digest(base, "pe:refund")
    head_digest = protected_effect_semantic_digest(head, "pe:refund")
    assert (base_digest != head_digest) is expect_change
    plan = plan_incremental_assurance(base, head)
    assert ("pe:refund" in plan.reverify_effects) is expect_change

    evaluation, fingerprint, evidence = _evidence(base)
    assert evaluation.status == "pass"
    cache = ProtectedEffectEvidenceCache(HardenedResultCache(tmp_path))
    cache.put(
        ir=base, protected_effect_id="pe:refund", policy_digest="policy-a",
        execution_fingerprint=fingerprint, evidence=evidence,
        signature_key=TEST_SIGNING_KEY,
    )
    decision = evaluate_protected_effect_evidence_reuse(
        evidence, head_ir=head, protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )
    reused = cache.reuse_for_head(
        head_ir=head, protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
    )
    if expect_change:
        assert not decision.eligible
        assert "semantic_slice_mismatch" in decision.reason_codes
        assert reused is None
    else:
        assert decision.eligible
        assert reused is not None
        assert reused.backend_claims[0].status.value == "pass"


def test_contract_dependency_cycle_is_bounded_and_content_sensitive() -> None:
    """Cycles and repeated stable names cannot hide a transitive declaration change."""
    from ovk.core.assurance_ir import FunctionContract
    from ovk.core.incremental_assurance import protected_effect_semantic_digest

    base, head = _transitive_contract_pair()
    base.function_contracts[2].depends_on = ["Service.refund"]
    head = base.model_copy(deep=True)
    head.function_contracts.append(FunctionContract(
        contract_id="duplicate-repository-v1", qualified_name="Repository.load",
        depends_on=["Store.load"], origin=_origin("repository_alias.py"),
    ))
    base_digest = protected_effect_semantic_digest(base, "pe:refund")
    assert protected_effect_semantic_digest(base, "pe:refund") == base_digest
    assert protected_effect_semantic_digest(head, "pe:refund") != base_digest
