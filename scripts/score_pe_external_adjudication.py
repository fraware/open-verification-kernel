"""Score independently submitted source reviews without inventing adjudication.

This tool validates two complete, explicitly self-attested reviewer submissions
and preserves every disagreement/UNKNOWN. It cannot authenticate reviewer
identity or establish independence; external evidence and adjudicator review are
additional prerequisites for a genuine validation claim.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from scripts.prepare_pe_blinded_review import PACK_SCHEMA, MAPPING_SCHEMA

SUBMISSION_SCHEMA = "ovk.pe_blind_review_submission.v1"
SCORING_SCHEMA = "ovk.pe_external_adjudication_score.v1"
VALID = {
    "local_handler_continuity": {
        "unchanged", "changed", "introduced", "removed", "unknown"
    },
    "full_certificate_applicability": {
        "reusable", "reverify", "not_applicable", "unknown"
    },
    "source_coverage": {"complete", "partial", "unknown"},
}


def _load_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _validate_submission(
    submission: dict[str, Any],
    *, packet_digest: str,
    task_ids: set[str],
) -> dict[str, dict[str, Any]]:
    if submission.get("schema") != SUBMISSION_SCHEMA:
        raise ValueError("unrecognized reviewer submission schema")
    if submission.get("packet_sha256") != packet_digest:
        raise ValueError("reviewer submission not bound to exact source packet")
    if submission.get("reviewer_independence_self_attested") is not True:
        raise ValueError("reviewer has not self-attested independence")
    reviewer = submission.get("reviewer_id")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("reviewer ID must be nonempty")
    items = submission.get("reviews")
    if not isinstance(items, list):
        raise ValueError("review submission must contain a complete items array")
    by_id: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("review row must be an object")
        task_id = item.get("task_id")
        if not isinstance(task_id, str) or task_id in by_id:
            raise ValueError("duplicate or invalid reviewer task ID")
        for field, permitted in VALID.items():
            if item.get(field) not in permitted:
                raise ValueError(f"invalid {field} for task {task_id}")
        rationale = item.get("rationale")
        if not isinstance(rationale, str) or len(rationale.strip()) < 12:
            raise ValueError(f"source-grounded rationale required for task {task_id}")
        if (
            item["full_certificate_applicability"] == "reusable"
            and item["source_coverage"] != "complete"
        ):
            raise ValueError("a reusable certificate cannot have unproved source coverage")
        by_id[task_id] = item
    if set(by_id) != task_ids:
        raise ValueError("reviewer task coverage mismatch")
    return by_id


def score(
    *,
    packet_path: Path,
    mapping_path: Path,
    corpus_report_path: Path,
    reviewer_paths: tuple[Path, Path],
    output_path: Path,
) -> dict[str, Any]:
    """Evaluate two review submissions; refuse to turn uncertainty into PASS."""
    packet_bytes = packet_path.read_bytes()
    packet_digest = hashlib.sha256(packet_bytes).hexdigest()
    packet = json.loads(packet_bytes)
    mapping = _load_object(mapping_path)
    report = _load_object(corpus_report_path)
    if packet.get("schema") != PACK_SCHEMA or mapping.get("schema") != MAPPING_SCHEMA:
        raise ValueError("incompatible reviewer packet/mapping")
    if mapping.get("packet_sha256") != packet_digest:
        raise ValueError("packet/mapping digest mismatch")
    if packet.get("corpus_manifest_sha256") != mapping.get("corpus_manifest_sha256"):
        raise ValueError("packet provenance mismatch")
    if report.get("schema") != "ovk.pe_cross_repo_corpus.report.v1":
        raise ValueError("not a supported paired source-corpus report")
    if not (
        report.get("production_reliance_authorized") is False
        and report.get("independently_adjudicated") is False
    ):
        raise ValueError("report incorrectly claims independent or production authorization")

    tasks = packet["tasks"]
    task_ids = {item["task_id"] for item in tasks}
    source_map = {
        item["task_id"]: item for item in mapping["private_source_key_mapping"]
    }
    if len(task_ids) != len(tasks) or set(source_map) != task_ids:
        raise ValueError("blind mapping/task set mismatch")
    cases = {item["case_id"]: item for item in report["cases"]}
    if len(cases) != len(report["cases"]):
        raise ValueError("duplicate source corpus case")
    for task in tasks:
        original = source_map[task["task_id"]]
        case = cases.get(original["case_id"])
        if (
            case is None
            or case["repository"] != task["repository"]
            or case["base_commit"] != task["base"]["commit_sha"]
            or case["head_commit"] != task["head"]["commit_sha"]
            or case["base_blob_sha"] != task["base"]["git_blob_sha"]
            or case["head_blob_sha"] != task["head"]["git_blob_sha"]
        ):
            raise ValueError("independent-review task is not source-bound to the scored corpus")

    reviewer_objects = tuple(_load_object(path) for path in reviewer_paths)
    identities = [obj.get("reviewer_id") for obj in reviewer_objects]
    if len(identities) != 2 or identities[0] == identities[1]:
        raise ValueError("two distinct reviewer IDs required")
    submissions = [
        _validate_submission(item, packet_digest=packet_digest, task_ids=task_ids)
        for item in reviewer_objects
    ]
    assessed: list[dict[str, Any]] = []
    errors = 0
    unknown_reuse = 0
    excessive = 0
    unresolved = 0
    for task in tasks:
        task_id = task["task_id"]
        row_a, row_b = submissions[0][task_id], submissions[1][task_id]
        agreement = all(row_a[field] == row_b[field] for field in VALID)
        original = source_map[task_id]
        case = cases[original["case_id"]]
        modeled_reuse = original["source_key"] in set(
            case["planner_source_keys"]["reuse_keys"]
        )
        modeled_fresh = original["source_key"] in set(
            case["planner_source_keys"]["reverify_keys"]
        )
        if task["occurs_in_head"] and not (modeled_reuse or modeled_fresh):
            # A missing model occurrence is still a coverage gap, not an
            # implicit safe-reuse outcome. Record it for external judgment.
            pass
        if modeled_reuse and modeled_fresh:
            raise ValueError("planner reports overlapping effect partition")
        status = "reviewer_disagreement" if not agreement else "agreed"
        label = row_a["full_certificate_applicability"] if agreement else None
        coverage = row_a["source_coverage"] if agreement else None
        if not agreement:
            unresolved += 1
        elif task["occurs_in_head"]:
            if modeled_reuse and label == "reverify":
                errors += 1
            if modeled_reuse and (label == "unknown" or coverage != "complete"):
                unknown_reuse += 1
            if modeled_fresh and label == "reusable" and coverage == "complete":
                excessive += 1
        assessed.append(
            {
                "task_id": task_id,
                "case_id": original["case_id"],
                "source_key": original["source_key"],
                "source_present_in_head": task["occurs_in_head"],
                "planner_reused": modeled_reuse,
                "planner_reverified": modeled_fresh,
                "label_status": status,
                "consensus_applicability": label,
                "consensus_coverage": coverage,
                "reviewer_a": row_a,
                "reviewer_b": row_b,
            }
        )

    result = {
        "schema": SCORING_SCHEMA,
        "source_packet_sha256": packet_digest,
        "reviewer_ids_self_reported": identities,
        "reviewer_independence_externally_authenticated": False,
        "independently_adjudicated": False,
        "unresolved_disagreements": unresolved,
        "reviewer_consensus_reverify_but_planner_reused": errors,
        "reviewer_consensus_unknown_or_partial_but_planner_reused": unknown_reuse,
        "reviewer_consensus_reusable_but_planner_reverified": excessive,
        "production_reliance_authorized": False,
        "interpretation": [
            "Reviewers' separate submissions do not by themselves prove identity or independence.",
            "All disagreements remain unresolved pending a separate independent adjudicator.",
            "UNKNOWN is not a reusable label and cannot be counted as verified assurance.",
            "A source-only reviewer can abstain for imported dependencies and incomplete scope.",
            "Scores are descriptive until external identity, expertise and protocol compliance are verified.",
        ],
        "task_results": assessed,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        raise ValueError("refusing to overwrite an existing adjudication score")
    output_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packet", type=Path, required=True)
    parser.add_argument("--mapping", type=Path, required=True)
    parser.add_argument("--corpus-report", type=Path, required=True)
    parser.add_argument("--reviewer-a", type=Path, required=True)
    parser.add_argument("--reviewer-b", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    summary = score(
        packet_path=args.packet, mapping_path=args.mapping,
        corpus_report_path=args.corpus_report,
        reviewer_paths=(args.reviewer_a, args.reviewer_b),
        output_path=args.output,
    )
    print(
        "Independent identity verification: not established;",
        "disagreements:", summary["unresolved_disagreements"],
        "reuse conflicts:", summary["reviewer_consensus_reverify_but_planner_reused"],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
