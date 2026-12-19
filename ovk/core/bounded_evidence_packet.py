"""Opt-in bounded source-IR and original Protected Effect evidence packet.

The packet carries the *actual* IR, base-governed claims and signed checker
records from fresh, cache-disabled execution. Its independent verifier performs
strict local evidence validation and fresh source-model replay on the reviewer's
exact Git checkout. This is not a proof of arbitrary Python semantics, a public
key certificate, or historical evidence transport authorization.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping
from unittest.mock import patch

from ovk import __version__ as OVK_VERSION
from ovk.core.assurance_ir import AssuranceIR
from ovk.core.automatic_pr_assurance import build_automatic_pull_request_assurance
from ovk.core.bundle import content_digest
from ovk.core.context import build_repository_context
from ovk.core.evidence_integrity import verify_evidence_digest, verify_evidence_signature
from ovk.core.guarantee_assurance_ledger import validate_guarantee_assurance_snapshot_structure
from ovk.core.guarantee_assurance_state import (
    GuaranteeAssuranceSnapshot,
    build_guarantee_assurance_snapshot,
)
from ovk.core.guarantee_graph import GuaranteeSpec
from ovk.core.git_source_effect_census import compare_git_effect_census
from ovk.core.guarantee_manifest import GuaranteeManifest
from ovk.core.models import VerificationEvidence
from ovk.core.portable_assurance import PortableAssuranceError
from ovk.core.protected_effect_evaluation import evaluate_protected_effect_integrity
from ovk.core.source_replay import (
    REPLAY_EPHEMERAL_TEST_KEY,
    _checked_git_subject,
)

PACKET_SCHEMA = "ovk.bounded_source_evidence_packet.v1-development"


class EvidencePacketError(ValueError):
    """The evidence packet failed a bounded integrity or replay obligation."""


def _check_key(key: bytes) -> None:
    if len(key) < 32:
        raise EvidencePacketError("HMAC signing/review key must contain at least 32 bytes")


def _git_paths(repo: str, base: str, head: str, root: Path) -> list[str]:
    """Bind all subsequent model work to exact independently specified Git objects."""
    try:
        return _checked_git_subject(
            root=root,
            report={
                "subject": {"repo": repo, "base_sha": base, "head_sha": head},
                "source_binding_level": "caller_or_event_supplied",
            },
            expected_repo=repo,
            expected_base=base,
            expected_head=head,
        )
    except PortableAssuranceError as error:
        raise EvidencePacketError(str(error)) from error


def _fresh_capture(
    *,
    repo: str,
    base: str,
    head: str,
    paths: list[str],
    signing_key: bytes,
) -> tuple[Any, dict[str, Any]]:
    """Run the actual current extractor/checker and retain exact input/output objects."""
    captured: list[dict[str, Any]] = []
    # Git source content is fetched by the existing extractor, not read from
    # mutable workspace files; production worker identity is not assumed.
    with patch.dict(os.environ, {"GIT_NO_REPLACE_OBJECTS": "1"}):
        os.environ.pop("OVK_WORKER_IMAGE_DIGEST", None)
        context = build_repository_context(
            changed_files=paths,
            repo=repo,
            base_sha=base,
            head_sha=head,
        )
        result = build_automatic_pull_request_assurance(
            repo=repo,
            base_sha=base,
            head_sha=head,
            changed_files=paths,
            verification_policy=context.policy,
            use_cache=False,
            signing_key=signing_key,
            fresh_evidence_capture=captured.append,
        )
    if result.status != "complete" or result.review is None or not result.review.assurance_diff.available:
        raise EvidencePacketError("fresh source-derived evidence is unavailable or incomplete")
    if len(captured) != 1:
        raise EvidencePacketError("fresh evidence capture was missing or duplicated")
    if result.head_reused_effects or result.base_reused_effects:
        raise EvidencePacketError("historical reused evidence is not admitted into fresh packet")
    if not result.head_fresh_effects:
        raise EvidencePacketError("no actual Protected Effect was freshly checked")
    return result, captured[0]


def create_bounded_evidence_packet(
    *,
    repository: str,
    base_sha: str,
    head_sha: str,
    signer_key: bytes,
    root: Path | None = None,
) -> dict[str, Any]:
    """Export a new, source-bound, fresh-only evidence packet, explicitly opt-in."""
    _check_key(signer_key)
    root = (root or Path.cwd()).resolve()
    if Path.cwd().resolve() != root:
        raise EvidencePacketError("run export from the checked-out repository root")
    paths = _git_paths(repository, base_sha, head_sha, root)
    result, capture = _fresh_capture(
        repo=repository, base=base_sha, head=head_sha, paths=paths, signing_key=signer_key,
    )
    packet: dict[str, Any] = {
        "schema_version": PACKET_SCHEMA,
        "ovk_version_label": OVK_VERSION,
        "subject": {"repo": repository, "base_sha": base_sha, "head_sha": head_sha},
        "source_changed_files": paths,
        "kind": "fresh_model_evidence_with_shared_secret_provenance",
        "capture": capture,
        "typed_review_digest": result.review.review_digest,
        "historical_certificate_transport_qualified": False,
        "source_to_model_soundness_independently_proved": False,
        "signer_authority_independently_authenticated": False,
        "publicly_verifiable_signature": False,
        "production_reliance_authorized": False,
    }
    packet["packet_digest"] = content_digest(packet)
    if len(str(packet).encode("utf-8")) > 8_000_000:
        raise EvidencePacketError("bounded evidence packet exceeds the size limit")
    return packet


def _verify_one_revision(
    *,
    ir: AssuranceIR,
    specs: list[GuaranteeSpec],
    records: list[VerificationEvidence],
    given_snapshot: GuaranteeAssuranceSnapshot,
    expected_repo: str,
    expected_head: str,
    policy_digest: str,
    trusted_key: bytes,
) -> dict[str, str]:
    """Recheck original sealed evidence and its model-level checker obligations."""
    if ir.subject.repo != expected_repo or ir.subject.head_sha != expected_head:
        raise EvidencePacketError("packet IR has the wrong source revision")
    if not ir.protected_effects or len(records) != len(ir.protected_effects):
        raise EvidencePacketError("packet does not cover every declared protected effect")
    actual_effects = {item.protected_effect_id for item in ir.protected_effects}
    if len(actual_effects) != len(ir.protected_effects):
        raise EvidencePacketError("duplicate Protected Effect identity in IR")
    observed_effects: set[str] = set()

    fresh = {
        item.protected_effect_id: item
        for item in evaluate_protected_effect_integrity(ir)
    }
    if set(fresh) != actual_effects:
        raise EvidencePacketError("native/structural model checker result set mismatch")
    for record in records:
        effect_id = record.intent.get("protected_effect_id")
        if not isinstance(effect_id, str) or effect_id in observed_effects:
            raise EvidencePacketError("original effect evidence missing or duplicated")
        observed_effects.add(effect_id)
        if effect_id not in actual_effects:
            raise EvidencePacketError("evidence record for unmodeled effect")
        if record.signature is None:
            raise EvidencePacketError("original effect evidence missing HMAC signature")
        if not verify_evidence_digest(record) or not verify_evidence_signature(record, key=trusted_key):
            raise EvidencePacketError("original effect evidence digest or HMAC authentication failed")
        if record.change_origin.get("source") != "assurance_ir":
            raise EvidencePacketError("historical/reissued evidence cannot enter a fresh proof packet")
        if record.subject.get("repo") != expected_repo or record.subject.get("head_sha") != expected_head:
            raise EvidencePacketError("effect evidence subject mismatch")
        if record.policy_digest != policy_digest:
            raise EvidencePacketError("effect evidence policy digest mismatch")
        artifacts = [
            item.get("evaluation")
            for item in record.generated_artifacts
            if item.get("kind") == "protected_effect_integrity_evaluation"
        ]
        if len(artifacts) != 1:
            raise EvidencePacketError("original checker evaluation absent or ambiguous")
        # A second execution of the actual evaluator is the model-level oracle.
        # It is conditional on the same checker/extractor implementation.
        if artifacts[0] != fresh[effect_id].model_dump(mode="json"):
            raise EvidencePacketError("fresh native/structural checker disagrees with signed original evaluation")

    if observed_effects != actual_effects:
        raise EvidencePacketError("signed original evidence omitted an effect")
    if validate_guarantee_assurance_snapshot_structure(given_snapshot):
        raise EvidencePacketError("original assurance snapshot failed structural validation")
    recomputed = build_guarantee_assurance_snapshot(
        ir, specs, records, policy_digest=policy_digest, signature_key=trusted_key,
    )
    if recomputed.model_dump(mode="json") != given_snapshot.model_dump(mode="json"):
        raise EvidencePacketError("recomputed guarantee states do not match original snapshot")
    return {state.guarantee_id: state.status for state in recomputed.states}


def verify_bounded_evidence_packet(
    packet: Mapping[str, Any],
    *,
    expected_repo: str,
    expected_base: str,
    expected_head: str,
    trusted_hmac_key: bytes,
    root: Path | None = None,
) -> dict[str, Any]:
    """Recheck signed original evidence and fresh source semantics from pinned Git."""
    _check_key(trusted_hmac_key)
    if packet.get("schema_version") != PACKET_SCHEMA:
        raise EvidencePacketError("unknown bounded evidence packet schema")
    if packet.get("ovk_version_label") != OVK_VERSION:
        raise EvidencePacketError("producer/verifier OVK version label mismatch")
    body = dict(packet)
    supplied_digest = body.pop("packet_digest", None)
    if not isinstance(supplied_digest, str) or content_digest(body) != supplied_digest:
        raise EvidencePacketError("packet content digest mismatch")
    for flag in (
        "historical_certificate_transport_qualified",
        "source_to_model_soundness_independently_proved",
        "signer_authority_independently_authenticated",
        "publicly_verifiable_signature",
        "production_reliance_authorized",
    ):
        if packet.get(flag) is not False:
            raise EvidencePacketError(f"unqualified proof authority claim: {flag}")
    if packet.get("kind") != "fresh_model_evidence_with_shared_secret_provenance":
        raise EvidencePacketError("unsupported evidence authority class")
    if packet.get("subject") != {
        "repo": expected_repo, "base_sha": expected_base, "head_sha": expected_head,
    }:
        raise EvidencePacketError("packet source identity differs from reviewer expectation")

    root = (root or Path.cwd()).resolve()
    if Path.cwd().resolve() != root:
        raise EvidencePacketError("run packet verification from the repository root")
    paths = _git_paths(expected_repo, expected_base, expected_head, root)
    if packet.get("source_changed_files") != paths:
        raise EvidencePacketError("packet changed-file set differs from actual Git diff")
    captured = packet.get("capture")
    if not isinstance(captured, dict):
        raise EvidencePacketError("original evidence capture is absent")

    try:
        base_ir = AssuranceIR.model_validate(captured["base_ir"])
        head_ir = AssuranceIR.model_validate(captured["head_ir"])
        specs = [GuaranteeSpec.model_validate(item) for item in captured["governing_guarantees"]]
        base_records = [VerificationEvidence.model_validate(item) for item in captured["base_evidence"]]
        head_records = [VerificationEvidence.model_validate(item) for item in captured["head_evidence"]]
        base_snapshot = GuaranteeAssuranceSnapshot.model_validate(captured["base_snapshot"])
        head_snapshot = GuaranteeAssuranceSnapshot.model_validate(captured["head_snapshot"])
        policy_digest = captured["policy_digest"]
    except (ValueError, KeyError, TypeError) as error:
        raise EvidencePacketError("typed captured proof objects are invalid") from error
    if not isinstance(policy_digest, str) or not policy_digest:
        raise EvidencePacketError("missing verification policy identity")
    if head_ir.subject.base_sha != expected_base:
        raise EvidencePacketError("head Assurance IR base revision differs from expected Git source")
    if base_ir.subject.head_sha != expected_base:
        raise EvidencePacketError("base Assurance IR has the wrong source revision")

    manifest = GuaranteeManifest(guarantees=specs)
    if manifest.manifest_digest != captured.get("guarantee_manifest_digest"):
        raise EvidencePacketError("governing guarantee definitions differ from recorded digest")
    base_statuses = _verify_one_revision(
        ir=base_ir, specs=specs, records=base_records,
        given_snapshot=base_snapshot, expected_repo=expected_repo,
        expected_head=expected_base, policy_digest=policy_digest,
        trusted_key=trusted_hmac_key,
    )
    head_statuses = _verify_one_revision(
        ir=head_ir, specs=specs, records=head_records,
        given_snapshot=head_snapshot, expected_repo=expected_repo,
        expected_head=expected_head, policy_digest=policy_digest,
        trusted_key=trusted_hmac_key,
    )
    # Re-extract from exact source Git objects under approved base declarations.
    # This is a separate local invocation, not an independently proven compiler.
    _replay_result, fresh_capture = _fresh_capture(
        repo=expected_repo, base=expected_base, head=expected_head,
        paths=paths, signing_key=REPLAY_EPHEMERAL_TEST_KEY,
    )
    for field in (
        "base_ir",
        "head_ir",
        "governing_guarantees",
        "policy_digest",
        "guarantee_manifest_digest",
        "protected_effect_profile_digest",
    ):
        if captured.get(field) != fresh_capture.get(field):
            raise EvidencePacketError(f"fresh exact-Git source extraction disagrees on {field}")
    # This is a separate, deliberately conservative source occurrence check.
    # It covers the entire bounded Git Python tree, not just the extractor's
    # configured paths. Unresolved aliases/dynamic calls are not admitted as
    # evidence of source correspondence; no source-program theorem is claimed.
    try:
        base_census = compare_git_effect_census(
            root=root,
            source_sha=expected_base,
            base_sha=expected_base,
            ir=base_ir,
            expected_profile_digest=captured["protected_effect_profile_digest"],
        )
        head_census = compare_git_effect_census(
            root=root,
            source_sha=expected_head,
            base_sha=expected_base,
            ir=head_ir,
            expected_profile_digest=captured["protected_effect_profile_digest"],
        )
    except (ValueError, KeyError) as error:
        raise EvidencePacketError(
            "source occurrence census cannot establish its input universe"
        ) from error
    if base_census.status != "matched" or head_census.status != "matched":
        raise EvidencePacketError(
            "independent bounded syntactic source census did not match: "
            f"base={base_census.to_dict()}, head={head_census.to_dict()}"
        )
    if packet.get("typed_review_digest") != (
        # The digest binds original signed evidence/snapshots and cannot be
        # compared with fresh replay under a different, public test key.
        # Derive the original digest by rebuilding the same governed review.
        _original_review_digest(
            repo=expected_repo, base=expected_base, head=expected_head,
            paths=paths, base_snapshot=base_snapshot, head_snapshot=head_snapshot,
        )
    ):
        raise EvidencePacketError("original typed guarantee review digest mismatch")

    return {
        "schema_version": "ovk.bounded_evidence_packet_verification.v1-development",
        "subject": {"repo": expected_repo, "base_sha": expected_base, "head_sha": expected_head},
        "original_effect_evidence_hmac_valid_under_supplied_shared_secret": True,
        "rechecked_original_effect_count": len(base_records) + len(head_records),
        "recomputed_model_guarantee_statuses": dict(sorted(head_statuses.items())),
        "base_model_guarantee_statuses": dict(sorted(base_statuses.items())),
        "fresh_exact_git_extraction_matches_original_ir": True,
        "independent_declared_sink_syntax_census": {
            "base": base_census.to_dict(),
            "head": head_census.to_dict(),
        },
        "all_runtime_effects_discovered_independently": False,
        "fresh_checker_result": "bounded_source_ir_only",
        "source_to_model_soundness_independently_proved": False,
        "original_signer_authority_independently_authenticated": False,
        "public_signature_verification_available": False,
        "historical_certificate_transport_qualified": False,
        "exact_checker_code_identity_independently_authenticated": False,
        "production_reliance_authorized": False,
    }


def _original_review_digest(
    *,
    repo: str, base: str, head: str, paths: list[str],
    base_snapshot: GuaranteeAssuranceSnapshot,
    head_snapshot: GuaranteeAssuranceSnapshot,
) -> str:
    """Recompose the original review digest using base-authorized declarations."""
    from ovk.core.guarantee_manifest import load_governed_guarantee_context
    from ovk.core.pr_assurance_review import build_pull_request_assurance_review

    with patch.dict(os.environ, {"GIT_NO_REPLACE_OBJECTS": "1"}):
        governance = load_governed_guarantee_context(changed_files=paths, base_sha=base)
        review = build_pull_request_assurance_review(
            repo=repo, base_sha=base, head_sha=head,
            changed_files=paths, governance=governance,
            base_snapshot=base_snapshot, head_snapshot=head_snapshot,
        )
    return review.review_digest
