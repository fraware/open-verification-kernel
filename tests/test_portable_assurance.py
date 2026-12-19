"""Adversarial and integration checks for portable, non-authoritative guarantee state.

These tests concern source subject/diagnostic integrity, not a proof of arbitrary
Python program security. Internal fixtures never count as external calibration.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ovk.cli import app
from ovk.core.bundle import content_digest
from ovk.core.pr_assurance_review import PullRequestAssuranceReview
from ovk.core.portable_assurance import (
    PortableAssuranceError,
    build_portable_assurance_review,
    validate_portable_assurance_review,
)


BASE = "a" * 40
HEAD = "b" * 40
REPO = "example/repo"


def _evidence() -> tuple[dict, bytes]:
    payload = {
        "subject": {"repo": REPO, "base_sha": BASE, "head_sha": HEAD},
        "decision": {"merge_recommendation": "require_human_review"},
    }
    return payload, json.dumps(payload, sort_keys=True).encode("utf-8")


def _receipt() -> dict:
    return {
        "schema_version": "ovk.pr_source_input_binding.v1-development",
        "event_name": "pull_request",
        "event_base_sha": BASE,
        "evaluated_checkout_commit_sha": HEAD,
        "evidence_subject_sha": HEAD,
        "input_structurally_bound_to_checkout": True,
        "independent_event_authentication": False,
        "bound_into_signed_evidence_envelope": False,
        "production_reliance_authorized": False,
    }


def _review(*, head_status: str = "established") -> dict:
    """Construct a syntactically valid typed review for structural attack tests."""
    payload = {
        "schema_version": "ovk.pr_assurance_review.v1",
        "repo": REPO,
        "base_sha": BASE,
        "head_sha": HEAD,
        "code_diff": {"changed_files": ["routes.py"], "changed_file_count": 1},
        "guarantee_diff": {
            "active_source": "trusted_base",
            "assurance_target_available": True,
            "proposal_valid": True,
            "governance_review_required": False,
            "manifest_path_touched": False,
        },
        "assurance_diff": {
            "available": True,
            "deltas": [
                {
                    "guarantee_id": "G-ACCOUNT",
                    "kind": "current_established_fresh" if head_status == "established" else "violation_observed",
                    "base_status": "established",
                    "head_status": head_status,
                    "head_evidence_origin": "fresh",
                    "head_definition_digest": "definition-synthetic",
                    "reason_codes": [],
                }
            ],
        },
    }
    # Review digests use Pydantic's fully normalized schema (including
    # documented default fields), not the shorter hand-built input fixture.
    normalized = PullRequestAssuranceReview.model_validate(
        {**payload, "review_digest": "", "review_id": ""}
    )
    fields = normalized.model_dump(mode="json")
    fields.pop("review_id")
    fields.pop("review_digest")
    digest = content_digest(fields)
    return {
        **fields,
        "review_digest": digest,
        "review_id": f"pr-assurance-{digest[:20]}",
    }


def _build(plan: dict, *, source: bool = True) -> tuple[dict, dict, bytes]:
    evidence, raw = _evidence()
    report = build_portable_assurance_review(
        plan=plan,
        evidence=evidence,
        evidence_bytes=raw,
        source_receipt=_receipt() if source else None,
    )
    validate_portable_assurance_review(report, evidence=evidence, evidence_bytes=raw)
    return report, evidence, raw


def test_portable_report_exposes_scoped_current_state_not_merge_authority() -> None:
    report, evidence, raw = _build({
        "pr_assurance_review": {
            "status": "complete",
            "review": _review(),
            "policy_digest": "internal-test-policy",
            "head_effective_coverage_statuses": {"E-A": "complete"},
        },
    })
    assert report["typed_review_available"] is True
    assert report["guarantees"][0]["head_model_status"] == "established"
    assert report["subject"]["head_sha"] == HEAD
    assert report["source_binding_level"] == "structurally_checked_merge_preview"
    assert report["lane_evidence_file_sha256"] == hashlib.sha256(raw).hexdigest()
    assert report["original_effect_evidence_embedded"] is False
    assert report["authenticated_verifier_or_signer_provenance"] is False
    assert report["production_reliance_authorized"] is False
    assert report["historical_certificate_transport_qualified"] is False
    validate_portable_assurance_review(report, evidence=evidence, evidence_bytes=raw)


@pytest.mark.parametrize("head_status", ["violated", "unknown", "invalid_evidence"])
def test_negative_model_states_are_not_promoted(head_status: str) -> None:
    report, _, _ = _build({
        "pr_assurance_review": {"status": "complete", "review": _review(head_status=head_status)},
    })
    assert report["guarantees"][0]["head_model_status"] == head_status
    assert report["production_reliance_authorized"] is False


def test_unavailable_assurance_is_explicit_and_never_uses_stale_claims() -> None:
    report, _, _ = _build({
        "pr_assurance_review": {
            "status": "unavailable",
            "reason_codes": ["evidence_signing_key_unavailable"],
        },
    }, source=False)
    assert report["typed_review_available"] is False
    assert report["guarantees"] == []
    assert report["reason_codes"] == ["evidence_signing_key_unavailable"]
    assert report["source_binding_level"] == "caller_or_event_supplied"


def test_reviewer_artifact_refuses_subject_and_review_digest_forgery() -> None:
    evidence, raw = _evidence()
    plan = {"pr_assurance_review": {"status": "complete", "review": _review()}}
    altered = copy.deepcopy(plan)
    altered["pr_assurance_review"]["review"]["head_sha"] = "c" * 40
    with pytest.raises(PortableAssuranceError, match="mismatches"):
        build_portable_assurance_review(plan=altered, evidence=evidence, evidence_bytes=raw)
    altered = copy.deepcopy(plan)
    altered["pr_assurance_review"]["review"]["assurance_diff"]["deltas"][0]["head_status"] = "violated"
    with pytest.raises(PortableAssuranceError, match="digest"):
        build_portable_assurance_review(plan=altered, evidence=evidence, evidence_bytes=raw)


def test_tampering_with_portable_claim_or_source_is_rejected() -> None:
    report, evidence, raw = _build({
        "pr_assurance_review": {"status": "complete", "review": _review()},
    })
    for edit in [
        ("production_reliance_authorized", True),
        ("subject", {"repo": "attacker/repo", "base_sha": BASE, "head_sha": HEAD}),
        ("lane_evidence_file_sha256", "0" * 64),
    ]:
        tampered = copy.deepcopy(report)
        tampered[edit[0]] = edit[1]
        with pytest.raises(PortableAssuranceError):
            validate_portable_assurance_review(tampered, evidence=evidence, evidence_bytes=raw)
    with pytest.raises(PortableAssuranceError, match="bytes"):
        validate_portable_assurance_review(report, evidence=evidence, evidence_bytes=raw + b"attacker")


def test_unbound_or_authoritative_receipt_is_not_admitted() -> None:
    evidence, raw = _evidence()
    for change in (
        {"event_base_sha": "c" * 40},
        {"evaluated_checkout_commit_sha": "c" * 40},
        {"input_structurally_bound_to_checkout": False},
        {"production_reliance_authorized": True},
        {"independent_event_authentication": True},
    ):
        receipt = {**_receipt(), **change}
        with pytest.raises(PortableAssuranceError, match="receipt"):
            build_portable_assurance_review(
                plan={"pr_assurance_review": {"status": "not_applicable"}},
                evidence=evidence,
                evidence_bytes=raw,
                source_receipt=receipt,
            )


def test_cli_advisory_writes_separate_unavailable_assurance_artifact(tmp_path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "check",
            "--diff", "examples/ci_secrets/workflow_secrets_on_pr.diff",
            "--repo", REPO,
            "--head-sha", HEAD,
            "--output-dir", str(tmp_path),
            "--advisory",
            "--no-cache",
        ],
    )
    assert result.exit_code == 0, result.output
    path = tmp_path / "ovk-assurance-review.json"
    assert path.is_file()
    report = json.loads(path.read_text(encoding="utf-8"))
    raw = (tmp_path / "ovk-evidence.json").read_bytes()
    evidence = json.loads(raw)
    validate_portable_assurance_review(report, evidence=evidence, evidence_bytes=raw)
    assert not report["production_reliance_authorized"]
    assert not report["typed_review_available"]

    # A reviewer may recompute local report/evidence integrity independently.
    valid = CliRunner().invoke(
        app, ["verify-assurance-review", str(path), "--evidence", str(tmp_path / "ovk-evidence.json")]
    )
    assert valid.exit_code == 0, valid.output
    assert "production reliance NOT authorized" in valid.output

    altered = copy.deepcopy(report)
    altered["production_reliance_authorized"] = True
    path.write_text(json.dumps(altered), encoding="utf-8")
    rejected = CliRunner().invoke(
        app, ["verify-assurance-review", str(path), "--evidence", str(tmp_path / "ovk-evidence.json")]
    )
    assert rejected.exit_code == 2, rejected.output
    assert "local integrity failure" in rejected.output
    entries = json.loads(
        (tmp_path / "ovk-artifact-manifest.json").read_text(encoding="utf-8")
    )["artifacts"]
    # This diagnostic has not been signed into the existing lane manifest.
    assert all(Path(entry["path"]).name != path.name for entry in entries)
    markdown_bytes = (tmp_path / "ovk-pr-comment.md").read_bytes()
    assert any(
        entry["kind"] == "markdown"
        and entry["sha256"] == hashlib.sha256(markdown_bytes).hexdigest()
        and entry["size_bytes"] == len(markdown_bytes)
        for entry in entries
    )


def test_action_clears_and_uploads_exact_portable_artifact() -> None:
    import yaml
    from scripts.legacy_action_outputs import FIXED_OUTPUTS

    action = yaml.safe_load(open("action.yml", encoding="utf-8"))
    steps = action["runs"]["steps"]
    summary = next(s for s in steps if s.get("name") == "Share scoped advisory observation in job summary")
    upload = next(s for s in steps if s.get("name") == "Upload OVK artifacts")
    assert "--assurance-report ovk-assurance-review.json" in summary["run"]
    assert "ovk-assurance-review.json" in upload["with"]["path"]
    assert "ovk-assurance-review.json" in FIXED_OUTPUTS
    assert "actions/upload-artifact" in upload["uses"]
