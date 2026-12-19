"""Incremental semantic assurance planning.

This module determines which protected effects require semantic re-verification
between two Assurance IR revisions.

A protected effect is a semantic reuse candidate only when:
1. it exists in both revisions;
2. its complete semantic slice digest is unchanged; and
3. it is not affected by a changed interprocedural contract dependency.

This does not authorize reuse of backend evidence. Tool versions, environment
fingerprints, policy digests, and evidence expiry remain separate execution-plane
reuse conditions.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from ovk.core.assurance_ir import AssuranceIR
from ovk.core.bundle import content_digest
from ovk.core.contract_impact import ContractDeltaImpact, compute_contract_delta_impact


class IncrementalAssurancePlan(BaseModel):
    """Semantic re-verification partition for one base/head transition."""

    base_assurance_ir_digest: str
    head_assurance_ir_digest: str
    contract_impact: ContractDeltaImpact

    reverify_effects: list[str] = Field(default_factory=list)
    semantic_reuse_candidates: list[str] = Field(default_factory=list)
    new_effects: list[str] = Field(default_factory=list)
    removed_effects: list[str] = Field(default_factory=list)
    changed_semantic_effects: list[str] = Field(default_factory=list)
    contract_affected_effects: list[str] = Field(default_factory=list)
    reverify_reasons: dict[str, list[str]] = Field(default_factory=dict)


def _index(items: list, identity_field: str) -> dict[str, object]:
    return {
        str(getattr(item, identity_field)): item
        for item in items
    }



_SOURCE_ORIGIN_FIELDS = frozenset({
    "path", "extractor_id", "extractor_version", "source_range", "material_digest",
})
_SOURCE_RANGE_FIELDS = frozenset({
    "path", "start_line", "end_line", "start_column", "end_column",
})
_SOURCE_POSITION_FIELDS = (
    "start_line", "end_line", "start_column", "end_column",
)


def _location_insensitive_support(value: object) -> object:
    """Erase only coordinates carried by known, typed source-provenance fields.

    Every semantic relation, identity, coverage claim, CFG digest, evidence
    digest, material digest and file path stays intact. A future origin schema
    or source-range shape is *not* normalized until independently reviewed:
    this version recognizes only the exact SemanticOrigin/SourceRange shapes.
    The original Assurance IR and signed evidence retain full provenance.
    """

    if isinstance(value, list):
        return [_location_insensitive_support(item) for item in value]
    if not isinstance(value, dict):
        return value

    projected = {}
    for key, member in value.items():
        if (
            key in {"origin", "read_origin"}
            and isinstance(member, dict)
            and member.keys() == _SOURCE_ORIGIN_FIELDS
            and isinstance(member.get("source_range"), dict)
            and member["source_range"].keys() == _SOURCE_RANGE_FIELDS
        ):
            span = member["source_range"]
            projected[key] = {
                **member,
                "source_range": {
                    **span,
                    **{field: None for field in _SOURCE_POSITION_FIELDS},
                },
            }
        else:
            projected[key] = _location_insensitive_support(member)
    return projected


def protected_effect_semantic_slice(ir: AssuranceIR, protected_effect_id: str) -> dict:
    """Return the canonical semantic slice supporting one protected effect.

    Subject revision SHAs are intentionally excluded: revision identity changing
    alone must not invalidate an otherwise identical semantic slice.

    Extractor/coverage/assumption context is included because the current
    Protected Effect evaluator requires complete extraction coverage for PASS.
    """

    protected_by_id = _index(ir.protected_effects, "protected_effect_id")
    protected = protected_by_id.get(protected_effect_id)
    if protected is None:
        raise ValueError(f"unknown protected effect: {protected_effect_id}")

    relevant_paths = sorted(
        [
            path
            for path in ir.paths
            if protected_effect_id in path.protected_effect_ids
        ],
        key=lambda item: item.path_id,
    )

    guard_ids = {
        guard_id
        for path in relevant_paths
        for guard_id in path.guard_ids
    }
    binding_ids = {
        binding_id
        for path in relevant_paths
        for binding_id in path.binding_ids
    }
    contract_use_ids = {
        use_id
        for path in relevant_paths
        for use_id in path.contract_use_ids
    }
    condition_ids = set(protected.condition_ids)
    for path in relevant_paths:
        condition_ids.update(path.condition_ids)

    guards_by_id = _index(ir.guards, "guard_id")
    bindings_by_id = _index(ir.resource_bindings, "binding_id")
    uses_by_id = _index(ir.contract_uses, "use_id")

    guards = [
        guards_by_id[guard_id]
        for guard_id in sorted(guard_ids)
        if guard_id in guards_by_id
    ]
    # The checker discovers candidate bindings by resource pair, not only
    # by SemanticPath.binding_ids. Commit to every such candidate, including
    # currently inapplicable candidates that a changed condition may activate.
    guard_resources = {guard.resource_id for guard in guards}
    binding_ids.update(
        binding.binding_id for binding in ir.resource_bindings
        if binding.authorized_resource_id in guard_resources
        and binding.acted_resource_id == protected.resource_id
    )
    bindings = [
        bindings_by_id[binding_id]
        for binding_id in sorted(binding_ids)
        if binding_id in bindings_by_id
    ]
    uses = [
        uses_by_id[use_id]
        for use_id in sorted(contract_use_ids)
        if use_id in uses_by_id
    ]

    for guard in guards:
        condition_ids.update(guard.condition_ids)
    for binding in bindings:
        condition_ids.update(binding.condition_ids)

    resource_ids = {protected.resource_id}
    effect_ids = {protected.effect_id}
    principal_ids = {protected.principal_id}

    for guard in guards:
        resource_ids.add(guard.resource_id)
        effect_ids.add(guard.effect_id)
        principal_ids.add(guard.principal_id)

    for binding in bindings:
        resource_ids.add(binding.authorized_resource_id)
        resource_ids.add(binding.acted_resource_id)

    for use in uses:
        resource_ids.add(use.resource_id)

    resources_by_id = _index(ir.resources, "resource_id")
    effects_by_id = _index(ir.effects, "effect_id")
    principals_by_id = _index(ir.principals, "principal_id")
    conditions_by_id = _index(ir.conditions, "condition_id")

    # A direct use can depend on arbitrarily many lower-level contracts.
    # Selecting only contract_use.contract_id misses changes to a dependency
    # that the transitive invalidation planner correctly identifies. Cache
    # admission is independently callable, so its content address must bind
    # the full named transitive support, not rely on an external plan.
    contract_ids = {use.contract_id for use in uses}
    contracts_by_name: dict[str, list] = {}
    for contract in ir.function_contracts:
        contracts_by_name.setdefault(contract.qualified_name, []).append(contract)
    roots = {use.qualified_name for use in uses}
    roots.update(
        contract.qualified_name for contract in ir.function_contracts
        if contract.contract_id in contract_ids
    )
    contract_dependency_names: set[str] = set()
    frontier = list(sorted(roots))
    while frontier:
        name = frontier.pop()
        if name in contract_dependency_names:
            continue
        contract_dependency_names.add(name)
        for contract in contracts_by_name.get(name, []):
            frontier.extend(
                dependency for dependency in contract.depends_on
                if dependency not in contract_dependency_names
            )
    contracts = sorted(
        [
            contract for contract in ir.function_contracts
            if contract.qualified_name in contract_dependency_names
            or contract.contract_id in contract_ids
        ],
        key=lambda item: (item.qualified_name, item.contract_id),
    )
    unresolved_contract_names = sorted(
        contract_dependency_names - set(contracts_by_name)
    )

    # Domain separate v4 from all historical source-coordinate-sensitive
    # digests. Prior evidence is never grandfathered into this projection.
    # Preserve list order for additional records; duplicate IDs and order
    # changes are conservatively invalidating rather than silently normalized.
    payload = {
        "semantic_slice_schema": "ovk.protected_effect_semantic_slice.v4",
        "guard_dominance_evidence": [
            item.model_dump(mode="json") for item in ir.guard_dominance_evidence
            if item.protected_effect_id == protected_effect_id
        ],
        "authorization_cut_set_evidence": [
            item.model_dump(mode="json") for item in ir.authorization_cut_set_evidence
            if item.protected_effect_id == protected_effect_id
        ],
        "authorization_control_point_evidence": [
            item.model_dump(mode="json") for item in ir.authorization_control_point_evidence
            if item.protected_effect_id == protected_effect_id
        ],
        # Cut evaluation inspects bypass claims globally (including unscoped
        # edge claims); compatibility lookup searches the full interpretation
        # relation. Use conservative global support until narrower closure
        # is independently established.
        "bypass_authority_evidence": [
            item.model_dump(mode="json") for item in ir.bypass_authority_evidence
        ],
        "interpretation_compatibility_evidence": [
            item.model_dump(mode="json") for item in ir.interpretation_compatibility_evidence
        ],
        "matching_claims": [
            item.model_dump(mode="json") for item in ir.claims
            if protected_effect_id in item.subject_ids
            and item.claim_kind == "protected_effect_integrity"
        ],
        "extractor": ir.extractor.model_dump(mode="json"),
        "coverage": ir.coverage.model_dump(mode="json"),
        "assumptions": dict(sorted(ir.assumptions.items())),
        "protected_effect": protected.model_dump(mode="json"),
        "paths": [item.model_dump(mode="json") for item in relevant_paths],
        "guards": [
            guards_by_id[item].model_dump(mode="json")
            for item in sorted(guard_ids)
            if item in guards_by_id
        ],
        "pair_candidate_bindings": [
            item.model_dump(mode="json") for item in ir.resource_bindings
            if item.authorized_resource_id in guard_resources
            and item.acted_resource_id == protected.resource_id
        ],
        "bindings": [
            bindings_by_id[item].model_dump(mode="json")
            for item in sorted(binding_ids)
            if item in bindings_by_id
        ],
        "contract_uses": [
            uses_by_id[item].model_dump(mode="json")
            for item in sorted(contract_use_ids)
            if item in uses_by_id
        ],
        "contracts": [item.model_dump(mode="json") for item in contracts],
        "contract_dependency_names": sorted(contract_dependency_names),
        "unresolved_contract_dependency_names": unresolved_contract_names,
        "resources": [
            resources_by_id[item].model_dump(mode="json")
            for item in sorted(resource_ids)
            if item in resources_by_id
        ],
        "effects": [
            effects_by_id[item].model_dump(mode="json")
            for item in sorted(effect_ids)
            if item in effects_by_id
        ],
        "principals": [
            principals_by_id[item].model_dump(mode="json")
            for item in sorted(principal_ids)
            if item in principals_by_id
        ],
        "conditions": [
            conditions_by_id[item].model_dump(mode="json")
            for item in sorted(condition_ids)
            if item in conditions_by_id
        ],
    }
    return _location_insensitive_support(payload)  # type: ignore[return-value]


def protected_effect_semantic_digest(ir: AssuranceIR, protected_effect_id: str) -> str:
    """Content digest of one protected effect's semantic support slice."""

    return content_digest(protected_effect_semantic_slice(ir, protected_effect_id))


def plan_incremental_assurance(
    base: AssuranceIR,
    head: AssuranceIR,
) -> IncrementalAssurancePlan:
    """Partition head protected effects into reverify and semantic-reuse candidates."""

    contract_impact = compute_contract_delta_impact(base, head)

    base_ids = {
        effect.protected_effect_id
        for effect in base.protected_effects
    }
    head_ids = {
        effect.protected_effect_id
        for effect in head.protected_effects
    }

    new_effects = head_ids - base_ids
    removed_effects = base_ids - head_ids
    common = base_ids & head_ids

    changed_semantic: set[str] = set()
    for effect_id in common:
        if (
            protected_effect_semantic_digest(base, effect_id)
            != protected_effect_semantic_digest(head, effect_id)
        ):
            changed_semantic.add(effect_id)

    contract_affected = (
        set(contract_impact.affected_protected_effects) & head_ids
    )

    reverify = new_effects | changed_semantic | contract_affected
    reuse_candidates = common - reverify

    reasons: dict[str, list[str]] = {}
    for effect_id in sorted(reverify):
        effect_reasons: list[str] = []
        if effect_id in new_effects:
            effect_reasons.append("new_protected_effect")
        if effect_id in changed_semantic:
            effect_reasons.append("semantic_slice_changed")
        if effect_id in contract_affected:
            effect_reasons.append("contract_dependency_changed")
        reasons[effect_id] = effect_reasons

    return IncrementalAssurancePlan(
        base_assurance_ir_digest=base.assurance_ir_digest,
        head_assurance_ir_digest=head.assurance_ir_digest,
        contract_impact=contract_impact,
        reverify_effects=sorted(reverify),
        semantic_reuse_candidates=sorted(reuse_candidates),
        new_effects=sorted(new_effects),
        removed_effects=sorted(removed_effects),
        changed_semantic_effects=sorted(changed_semantic),
        contract_affected_effects=sorted(contract_affected),
        reverify_reasons=reasons,
    )



def validate_incremental_assurance_plan(
    base: AssuranceIR,
    head: AssuranceIR,
    plan: IncrementalAssurancePlan,
) -> None:
    """Reject caller-supplied partitions inconsistent with the exact IR pair.

    Revision digests bind the subjects but do not authenticate the planner's
    changed-effect sets or transitive contract-closure analysis. Recompute the
    entire canonical plan before permitting a supplied plan to skip execution.
    The Assurance IR inputs themselves remain within the caller's trust domain.
    """
    if plan.base_assurance_ir_digest != base.assurance_ir_digest:
        raise ValueError(
            "incremental assurance plan base digest does not match supplied base Assurance IR"
        )
    if plan.head_assurance_ir_digest != head.assurance_ir_digest:
        raise ValueError(
            "incremental assurance plan head digest does not match supplied head Assurance IR"
        )
    expected = plan_incremental_assurance(base, head)
    if plan.model_dump(mode="json") != expected.model_dump(mode="json"):
        raise ValueError(
            "incremental assurance plan partition does not match canonical "
            "semantic and transitive contract impact for supplied IR pair"
        )


def evaluate_incremental_reverification(
    head: AssuranceIR,
    plan: IncrementalAssurancePlan,
    *,
    base: AssuranceIR,
):
    """Evaluate only effects selected by a plan bound to this exact head IR.

    This executes fresh semantic verification for reverify_effects. It does not
    load or bless cached evidence for semantic_reuse_candidates.
    """

    # The base is required here: a head digest alone cannot establish that the
    # caller's plan reflects changed dependencies in the predecessor.
    validate_incremental_assurance_plan(base, head, plan)

    # Local import avoids coupling contract-impact construction to solver modules.
    from ovk.core.protected_effect_evaluation import evaluate_protected_effect_integrity

    return evaluate_protected_effect_integrity(
        head,
        protected_effect_ids=plan.reverify_effects,
    )
