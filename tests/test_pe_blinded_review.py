"""Blinded reviewer-packet and scoring controls, using synthetic review data only."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts import prepare_pe_blinded_review as blind
from scripts import run_pe_cross_repo_revisions as corpus
from scripts import score_pe_external_adjudication as scoring


def _generate(tmp_path: Path):
    packet_dir = tmp_path / "packet"
    packet = blind.prepare_packet(corpus.MANIFEST_PATH, packet_dir)
    corpus_dir = tmp_path / "corpus"
    corpus.run_corpus(corpus.MANIFEST_PATH, corpus_dir)
    return packet, packet_dir, corpus_dir


def _review(template: dict, reviewer_id: str) -> dict:
    item = json.loads(json.dumps(template))
    item["reviewer_id"] = reviewer_id
    item["reviewer_independence_self_attested"] = True
    for row in item["reviews"]:
        row["local_handler_continuity"] = "unknown"
        row["full_certificate_applicability"] = "unknown"
        row["source_coverage"] = "unknown"
        row["rationale"] = (
            "Unreviewed imported services prevent independent certificate applicability."
        )
    return item


def _score(
    packet_dir: Path, corpus_dir: Path, tmp_path: Path, first: dict, second: dict,
):
    paths = (tmp_path / "reviewer-one.json", tmp_path / "reviewer-two.json")
    for path, obj in zip(paths, (first, second)):
        path.write_text(json.dumps(obj), encoding="utf-8")
    return scoring.score(
        packet_path=packet_dir / "reviewer_packet.json",
        mapping_path=packet_dir / "INTERNAL_mapping_DO_NOT_SEND.json",
        corpus_report_path=corpus_dir / "report.json",
        reviewer_paths=paths,
        output_path=tmp_path / "score.json",
    )


def test_packet_has_no_model_or_oracle_answers(tmp_path: Path) -> None:
    packet, packet_dir, _ = _generate(tmp_path)
    assert packet["independently_adjudicated"] is False
    assert packet["production_reliance_authorized"] is False
    assert len(packet["tasks"]) >= 5
    assert len({task["task_id"] for task in packet["tasks"]}) == len(packet["tasks"])
    assert {task["repository"] for task in packet["tasks"]} == {
        "langflow-ai/langflow", "PrefectHQ/prefect"
    }
    text = (packet_dir / "reviewer_packet.json").read_text(encoding="utf-8")
    assert '"planner_source_keys"' not in text
    assert '"source_oracle"' not in text
    assert '"same_checker_statuses"' not in text
    assert '"unsafe_reuse_keys"' not in text
    mapping = json.loads(
        (packet_dir / "INTERNAL_mapping_DO_NOT_SEND.json").read_text(encoding="utf-8")
    )
    assert mapping["packet_sha256"] == hashlib.sha256(
        (packet_dir / "reviewer_packet.json").read_bytes()
    ).hexdigest()
    assert len(mapping["private_source_key_mapping"]) == len(packet["tasks"])
    template = json.loads(
        (packet_dir / "reviewer_submission_TEMPLATE.json").read_text(encoding="utf-8")
    )
    assert template["reviewer_independence_self_attested"] is False
    assert all(
        item["full_certificate_applicability"] == "" for item in template["reviews"]
    )


def test_two_self_attested_unknown_reviews_do_not_certify_reuse(tmp_path: Path) -> None:
    _, packet_dir, corpus_dir = _generate(tmp_path)
    template = json.loads(
        (packet_dir / "reviewer_submission_TEMPLATE.json").read_text(encoding="utf-8")
    )
    a = _review(template, "external-reviewer-A")
    b = _review(template, "external-reviewer-B")
    result = _score(packet_dir, corpus_dir, tmp_path, a, b)
    assert result["independently_adjudicated"] is False
    assert result["reviewer_independence_externally_authenticated"] is False
    assert result["production_reliance_authorized"] is False
    assert result["unresolved_disagreements"] == 0
    assert result["reviewer_consensus_reverify_but_planner_reused"] == 0
    assert result["reviewer_consensus_reusable_but_planner_reverified"] == 0
    assert all(
        row["consensus_applicability"] == "unknown" for row in result["task_results"]
    )


def test_distinct_independent_reviewer_ids_and_complete_tasks_required(
    tmp_path: Path,
) -> None:
    _, packet_dir, corpus_dir = _generate(tmp_path)
    template = json.loads(
        (packet_dir / "reviewer_submission_TEMPLATE.json").read_text(encoding="utf-8")
    )
    a = _review(template, "same-reviewer")
    b = _review(template, "same-reviewer")
    with pytest.raises(ValueError, match="distinct"):
        _score(packet_dir, corpus_dir, tmp_path, a, b)
    b["reviewer_id"] = "other-reviewer"
    b["reviews"].pop()
    with pytest.raises(ValueError, match="coverage mismatch"):
        _score(packet_dir, corpus_dir, tmp_path, a, b)


def test_disagreement_is_preserved_and_not_scored_as_truth(tmp_path: Path) -> None:
    _, packet_dir, corpus_dir = _generate(tmp_path)
    template = json.loads(
        (packet_dir / "reviewer_submission_TEMPLATE.json").read_text(encoding="utf-8")
    )
    a = _review(template, "reviewer-A")
    b = _review(template, "reviewer-B")
    b["reviews"][0]["local_handler_continuity"] = "changed"
    result = _score(packet_dir, corpus_dir, tmp_path, a, b)
    assert result["unresolved_disagreements"] == 1
    assert sum(
        item["label_status"] == "reviewer_disagreement"
        for item in result["task_results"]
    ) == 1
    assert result["independently_adjudicated"] is False


def test_reviewer_packet_digest_and_unsupported_reuse_refused(tmp_path: Path) -> None:
    _, packet_dir, corpus_dir = _generate(tmp_path)
    template = json.loads(
        (packet_dir / "reviewer_submission_TEMPLATE.json").read_text(encoding="utf-8")
    )
    a = _review(template, "reviewer-A")
    b = _review(template, "reviewer-B")
    b["packet_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="exact source packet"):
        _score(packet_dir, corpus_dir, tmp_path, a, b)
    b["packet_sha256"] = a["packet_sha256"]
    b["reviews"][0]["full_certificate_applicability"] = "reusable"
    with pytest.raises(ValueError, match="unproved source coverage"):
        _score(packet_dir, corpus_dir, tmp_path, a, b)
