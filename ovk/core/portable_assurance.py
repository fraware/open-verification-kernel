"""Portable, non-authoritative projection of source-derived guarantee assurance.

The ordinary PR checker computes a typed guarantee review separately from its
generic lane evidence bundle. This module makes that review usable by a human
or downstream consumer while keeping the provenance, model/source, and
historical-proof limitations explicit.

The serialized report is *not* an independent verifier, issuer credential, or
release certificate. Its content digest protects accidental corruption only
relative to an authenticated expected digest. It does not authenticate itself.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from ovk import __version__ as OVK_VERSION
from ovk.core.bundle import content_digest
from ovk.core.pr_assurance_review import PullRequestAssuranceReview

SCHEMA_VERSION = "ovk.portable_assurance_review.v1-development"


class PortableAssuranceError(ValueError):
    """The proposed reviewer artifact is inconsistent with its local inputs."""


def _digest(payload: Mapping[str, Any]) -> str:
    """Canonical JSON digest for a portable report, excluding its own digest."""
    return hashlib.sha256(
        json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


def _review_digest(review: PullRequestAssuranceReview) -> str:
    """Recompute the existing typed PR-review digest from its canonical fields."""
    return content_digest(
        {
            "schema_version": review.schema_version,
            "repo": review.repo,
            "base_sha": review.base_sha,
            "head_sha": review.head_sha,
            "code_diff": review.code_diff.model_dump(mode="json"),
            "guarantee_diff": review.guarantee_diff.model_dump(mode="json"),
            "assurance_diff": review.assurance_diff.model_dump(mode="json"),
        }
    )


def build_portable_assurance_review(
    *,
    plan: Mapping[str, Any],
    evidence: Mapping[str, Any],
    evidence_bytes: bytes,
    source_receipt: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Project the actual in-memory guarantee review into bounded reviewer data.

    The caller must pass the exact bytes persisted as ovk-evidence.json. A
    source receipt is admitted only after the CLI has independently checked
    its Git/event/diff binding. Neither fact proves semantic source fidelity.
    """
    subject = evidence.get("subject")
    if not isinstance(subject, Mapping):
        raise PortableAssuranceError("lane evidence has no source subject")
    repository, head_sha = subject.get("repo"), subject.get("head_sha")
    base_sha = subject.get("base_sha")
    if not isinstance(repository, str) or not repository:
        raise PortableAssuranceError("lane evidence repository is unavailable")
    if not isinstance(head_sha, str) or not head_sha:
        raise PortableAssuranceError("lane evidence revision is unavailable")
    if base_sha is not None and not isinstance(base_sha, str):
        raise PortableAssuranceError("lane evidence base revision is malformed")

    binding = "caller_or_event_supplied"
    if source_receipt is not None:
        if (
            source_receipt.get("schema_version")
            != "ovk.pr_source_input_binding.v1-development"
            or source_receipt.get("input_structurally_bound_to_checkout") is not True
            or source_receipt.get("evaluated_checkout_commit_sha") != head_sha
            or source_receipt.get("evidence_subject_sha") != head_sha
            or source_receipt.get("event_base_sha") != base_sha
            or source_receipt.get("production_reliance_authorized") is not False
            or source_receipt.get("independent_event_authentication") is not False
            or source_receipt.get("bound_into_signed_evidence_envelope") is not False
        ):
            raise PortableAssuranceError("source receipt disagrees with local PR subject")
        binding = "structurally_checked_merge_preview"

    automatic = plan.get("pr_assurance_review") or {}
    if not isinstance(automatic, Mapping):
        raise PortableAssuranceError("automatic review is not a JSON object")

    status = automatic.get("status", "missing")
    if status not in {"complete", "not_applicable", "unavailable", "error", "missing"}:
        raise PortableAssuranceError("unknown automatic review status")

    review_payload = automatic.get("review")
    review: PullRequestAssuranceReview | None = None
    if review_payload is not None:
        review = PullRequestAssuranceReview.model_validate(review_payload)
        if (
            review.repo != repository
            or review.head_sha != head_sha
            or (base_sha is not None and review.base_sha != base_sha)
        ):
            raise PortableAssuranceError("typed guarantee review mismatches lane subject")
        digest = _review_digest(review)
        if review.review_digest != digest or review.review_id != f"pr-assurance-{digest[:20]}":
            raise PortableAssuranceError("typed guarantee review digest is inconsistent")
    if status == "complete" and review is None:
        raise PortableAssuranceError("complete assurance lacks a typed review")

    available = bool(
        status == "complete"
        and review is not None
        and review.assurance_diff.available
    )
    if review is not None and review.assurance_diff.available and status != "complete":
        raise PortableAssuranceError("unavailable evaluation carries established review")

    guarantees: list[dict[str, Any]] = []
    if available:
        assert review is not None
        seen: set[str] = set()
        for delta in sorted(review.assurance_diff.deltas, key=lambda item: item.guarantee_id):
            if delta.guarantee_id in seen:
                raise PortableAssuranceError("duplicate guarantee identity")
            seen.add(delta.guarantee_id)
            guarantees.append(
                {
                    "guarantee_id": delta.guarantee_id,
                    "head_model_status": delta.head_status,
                    "base_model_status": delta.base_status,
                    "head_evidence_origin": delta.head_evidence_origin,
                    "head_definition_digest": delta.head_definition_digest,
                    "head_semantic_slice_digest": delta.head_semantic_slice_digest,
                    "head_evidence_digest": delta.head_evidence_digest,
                    "reason_codes": sorted(set(delta.reason_codes)),
                }
            )
        if not guarantees:
            raise PortableAssuranceError("available assurance has no governed guarantee deltas")

    coverage = automatic.get("head_effective_coverage_statuses") or {}
    if not isinstance(coverage, Mapping):
        raise PortableAssuranceError("assurance coverage is malformed")
    if any(not isinstance(key, str) or not isinstance(value, str) for key, value in coverage.items()):
        raise PortableAssuranceError("assurance coverage entries are malformed")

    reasons = automatic.get("reason_codes") or []
    if not isinstance(reasons, list) or any(not isinstance(item, str) for item in reasons):
        raise PortableAssuranceError("assurance reason codes are malformed")

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "ovk_version": OVK_VERSION,
        "kind": "read_only_advisory_model_diagnostic",
        "automatic_assurance_status": status,
        "typed_review_available": available,
        "subject": {
            "repo": repository,
            "base_sha": base_sha,
            "head_sha": head_sha,
        },
        "source_binding_level": binding,
        "lane_evidence_file_sha256": hashlib.sha256(evidence_bytes).hexdigest(),
        "review_digest": review.review_digest if review else None,
        "base_snapshot_digest": (
            review.assurance_diff.base_snapshot_digest if available and review else None
        ),
        "head_snapshot_digest": (
            review.assurance_diff.head_snapshot_digest if available and review else None
        ),
        "trusted_base_manifest_digest": automatic.get("guarantee_manifest_digest"),
        "protected_effect_profile_digest": automatic.get("source_profile_digest"),
        "policy_digest": automatic.get("policy_digest"),
        "coverage": dict(sorted(coverage.items())),
        "head_repository_coverage": automatic.get("head_coverage_status"),
        "governance_review_required": bool(
            (review.guarantee_diff.governance_review_required if review else False)
            or automatic.get("profile_governance_review_required")
        ),
        "guarantees": guarantees,
        "reason_codes": sorted(set(reasons)),
        "original_effect_evidence_embedded": False,
        "independent_source_semantics_verified": False,
        "authenticated_verifier_or_signer_provenance": False,
        "production_reliance_authorized": False,
        "historical_certificate_transport_qualified": False,
        "reviewer_action": (
            "inspect_model_claims_source_correspondence_and_underlying_evidence"
            if available
            else "review_unavailable_or_unsupported_assurance"
        ),
    }
    report["artifact_digest"] = _digest(report)
    return report


def validate_portable_assurance_review(
    report: Mapping[str, Any],
    *,
    evidence: Mapping[str, Any],
    evidence_bytes: bytes,
) -> None:
    """Validate local integrity and source identity, not proof soundness/authority."""
    if report.get("schema_version") != SCHEMA_VERSION:
        raise PortableAssuranceError("unknown portable assurance format")
    if report.get("ovk_version") != OVK_VERSION:
        raise PortableAssuranceError("portable assurance tool version mismatch")
    if report.get("kind") != "read_only_advisory_model_diagnostic":
        raise PortableAssuranceError("unsupported assurance authority class")
    for flag in (
        "original_effect_evidence_embedded",
        "independent_source_semantics_verified",
        "authenticated_verifier_or_signer_provenance",
        "production_reliance_authorized",
        "historical_certificate_transport_qualified",
    ):
        if report.get(flag) is not False:
            raise PortableAssuranceError(f"unqualified authority flag: {flag}")
    digest = report.get("artifact_digest")
    fields = dict(report)
    fields.pop("artifact_digest", None)
    if not isinstance(digest, str) or _digest(fields) != digest:
        raise PortableAssuranceError("portable assurance artifact digest mismatch")
    if report.get("lane_evidence_file_sha256") != hashlib.sha256(evidence_bytes).hexdigest():
        raise PortableAssuranceError("lane evidence bytes do not match review")
    subject = report.get("subject")
    reference = evidence.get("subject")
    if not isinstance(subject, Mapping) or not isinstance(reference, Mapping):
        raise PortableAssuranceError("source subject is missing")
    if any(subject.get(key) != reference.get(key) for key in ("repo", "base_sha", "head_sha")):
        raise PortableAssuranceError("portable assurance subject mismatches lane evidence")
    guarantees = report.get("guarantees")
    if not isinstance(guarantees, list) or any(not isinstance(g, Mapping) for g in guarantees):
        raise PortableAssuranceError("guarantee diagnostic list is malformed")
    if report.get("typed_review_available") is True and not guarantees:
        raise PortableAssuranceError("available guarantee diagnostic has no claims")
    if report.get("typed_review_available") is not True and guarantees:
        raise PortableAssuranceError("unavailable guarantee diagnostic contains claims")
