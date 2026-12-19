"""Location-insensitive semantic support regression and adversarial controls.

This projection applies only after fresh source extraction. The full Assurance IR,
source provenance and signed evidence remain position-bearing; no trusted source
bytes or CFG graph commitments are removed from the reuse comparison.
"""

from __future__ import annotations

from pathlib import Path

from ovk.core.incremental_assurance import (
    _location_insensitive_support,
    plan_incremental_assurance,
    protected_effect_semantic_digest,
    protected_effect_semantic_slice,
)
from ovk.core.models import SourceRange
from ovk.core.protected_effect_evidence import ProtectedEffectEvidenceCache
from ovk.core.result_cache import HardenedResultCache
from scripts.run_pe_source_revision_corpus import DEFAULT_MANIFEST, run_corpus
from tests.test_protected_effect_evidence_reuse import (
    TEST_SIGNING_KEY,
    _evidence,
    _simple_ir,
)


def _with_coordinates():
    ir = _simple_ir()
    for item in (
        *ir.principals,
        *ir.resources,
        *ir.effects,
        *ir.guards,
        *ir.protected_effects,
        *ir.paths,
    ):
        assert item.origin is not None
        item.origin.source_range = SourceRange(
            path=item.origin.path,
            start_line=10,
            end_line=12,
            start_column=4,
            end_column=20,
        )
    return ir


def test_relocation_preserves_semantics_but_not_full_source_provenance(tmp_path: Path):
    base = _with_coordinates()
    head = base.model_copy(deep=True)
    head.subject.base_sha = base.subject.head_sha
    head.subject.head_sha = "head-b"
    for item in (
        *head.principals,
        *head.resources,
        *head.effects,
        *head.guards,
        *head.protected_effects,
        *head.paths,
    ):
        assert item.origin is not None
        span = item.origin.source_range
        assert span is not None
        span.start_line = 45
        span.end_line = 47
        span.start_column = 8
        span.end_column = 24

    assert base.assurance_ir_digest != head.assurance_ir_digest
    assert protected_effect_semantic_digest(base, "pe:refund") == (
        protected_effect_semantic_digest(head, "pe:refund")
    )
    assert protected_effect_semantic_slice(head, "pe:refund")["semantic_slice_schema"] == (
        "ovk.protected_effect_semantic_slice.v4"
    )
    plan = plan_incremental_assurance(base, head)
    assert plan.reverify_effects == []
    assert plan.semantic_reuse_candidates == ["pe:refund"]

    eval_result, fingerprint, evidence = _evidence(base)
    assert eval_result.status == "pass"
    cache = ProtectedEffectEvidenceCache(HardenedResultCache(tmp_path / "cache"))
    cache.put(
        ir=base,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        execution_fingerprint=fingerprint,
        evidence=evidence,
        signature_key=TEST_SIGNING_KEY,
    )
    reused = cache.reuse_for_head(
        head_ir=head,
        protected_effect_id="pe:refund",
        policy_digest="policy-a",
        current_runtime_fingerprint=fingerprint.runtime_fingerprint,
        signature_key=TEST_SIGNING_KEY,
        signing_key=TEST_SIGNING_KEY,
    )
    assert reused is not None
    assert reused.subject["head_sha"] == "head-b"
    assert reused.backend_claims[0].status.value == "pass"


def test_material_and_structural_support_are_never_erased():
    base = _with_coordinates()
    head = base.model_copy(deep=True)
    head.resources[0].origin.material_digest = "changed-material"
    assert protected_effect_semantic_digest(base, "pe:refund") != (
        protected_effect_semantic_digest(head, "pe:refund")
    )
    assert plan_incremental_assurance(base, head).reverify_effects == ["pe:refund"]

    changed_guard = base.model_copy(deep=True)
    changed_guard.guards[0].resource_id = "another-resource"
    assert plan_incremental_assurance(base, changed_guard).reverify_effects == [
        "pe:refund"
    ]


def test_unrecognized_origin_schema_keeps_coordinates():
    source_range = {
        "path": "api/users.py",
        "start_line": 1,
        "end_line": 3,
        "start_column": 0,
        "end_column": 20,
    }
    origin = {
        "path": "api/users.py",
        "extractor_id": "test",
        "extractor_version": "1",
        "material_digest": None,
        "source_range": source_range,
        "future_security_provenance": "unknown-contract",
    }
    object_with_unknown_origin = {"origins": [{"origin": origin}]}
    assert _location_insensitive_support(object_with_unknown_origin) == (
        object_with_unknown_origin
    )


def test_location_projection_removes_source_oracle_conservative_excess(tmp_path: Path):
    report = run_corpus(DEFAULT_MANIFEST, tmp_path / "location-projection")
    cases = {item["case_id"]: item for item in report["cases"]}
    assert len(cases) == 3
    for case in cases.values():
        assert case["unsafe_reuse_keys"] == []
        assert case["conservative_excess_reverification_keys"] == []
        assert not case["extractor_coverage"]["unmodeled_head_source_keys"]
    type_only = cases["fastapi_type_only_route_refactor"]
    assert len(type_only["planner_source_keys"]["reuse_keys"]) == 2
    assert len(type_only["source_oracle"]["reuse_keys"]) == 2
    assert all(
        changed == []
        for changed in type_only["source_oracle_reuse_support_changed_paths"].values()
    )
