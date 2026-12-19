"""Prepare source-only, prediction-blinded tasks for independent human review.

The packet omits all OVK planner decisions, solver results and source-oracle
labels. It is NOT itself independent validation: reviewer identity and
institutional independence must be verified outside this script.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from scripts import run_pe_cross_repo_revisions as corpus

PACK_SCHEMA = "ovk.pe_cross_repo_blind_packet.v1"
MAPPING_SCHEMA = "ovk.pe_cross_repo_blind_mapping.v1"


def _dump(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _provenance(snapshot: dict[str, str]) -> dict[str, str]:
    return {
        "repository": snapshot["repository"],
        "upstream_path": snapshot["upstream_path"],
        "commit_sha": snapshot["commit_sha"],
        "git_blob_sha": snapshot["git_blob_sha"],
        "local_source_copy": snapshot["copy_path"],
        "license": snapshot["license"],
    }


def prepare_packet(manifest_path: Path, output_dir: Path) -> dict[str, Any]:
    """Freeze reproducible reviewer tasks before collecting model or human labels."""
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw)
    if manifest.get("schema") != "ovk.pe_cross_repo_corpus.v1":
        raise ValueError("unsupported source corpus manifest")
    if manifest.get("production_reliance_authorized") is not False:
        raise ValueError("non-development manifest rejected")
    manifest_digest = hashlib.sha256(raw).hexdigest()
    cases, snapshots, profiles = (
        manifest["cases"], manifest["snapshots"], manifest["profiles"]
    )
    if len({case["case_id"] for case in cases}) != len(cases):
        raise ValueError("duplicate revision case identifier")
    sources = {
        source_id: corpus._load_snapshot(record)
        for source_id, record in snapshots.items()
    }
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise ValueError("review packet destination must be empty")

    tasks: list[dict[str, Any]] = []
    internal: list[dict[str, str]] = []
    for case in cases:
        base_record = snapshots[case["base_source"]]
        head_record = snapshots[case["head_source"]]
        if (
            base_record["repository"] != head_record["repository"]
            or base_record["upstream_path"] != head_record["upstream_path"]
        ):
            raise ValueError("cross-repository transition refused")
        profile = profiles[case["profile"]]
        source_path = head_record["upstream_path"]
        sinks = frozenset(profile["sink_effects"])
        old = corpus._source_occurrences(
            sources[case["base_source"]], path=source_path, sink_names=sinks
        )
        new = corpus._source_occurrences(
            sources[case["head_source"]], path=source_path, sink_names=sinks
        )
        before = {item.key: item for item in old}
        after = {item.key: item for item in new}
        for key in sorted(before.keys() | after.keys()):
            encoded = json.dumps(
                {
                    "manifest_digest": manifest_digest,
                    "case": case["case_id"],
                    "source_key": key,
                },
                sort_keys=True, separators=(",", ":"),
            )
            task_id = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24]
            # The source key is a source-only tuple; display only the
            # route, handler, sink and ordinal, never model prediction data.
            parts = key.split("|", 5)
            if len(parts) != 6:
                raise ValueError("ambiguous source-only reviewer task key")
            _, route, handler, ordinal, sink, call_syntax = parts
            task = {
                "task_id": task_id,
                "repository": head_record["repository"],
                "source_path": source_path,
                "base": _provenance(base_record),
                "head": _provenance(head_record),
                "route": route,
                "handler": handler,
                "sink_call": sink,
                "sink_ordinal": int(ordinal),
                "call_syntax_sha256": hashlib.sha256(
                    call_syntax.encode("utf-8")
                ).hexdigest(),
                "occurs_in_base": key in before,
                "occurs_in_head": key in after,
                "review_question": (
                    "For this exact governed source occurrence, decide local "
                    "handler continuity and whether the stated verification "
                    "property still applies. Treat uninspected imports, "
                    "authorization services, runtime policies, and compiler "
                    "semantics as UNKNOWN, not as proved unchanged."
                ),
            }
            tasks.append(task)
            internal.append(
                {
                    "task_id": task_id,
                    "case_id": case["case_id"],
                    "source_key": key,
                }
            )

    if len({task["task_id"] for task in tasks}) != len(tasks):
        raise ValueError("review task identity collision")
    tasks.sort(key=lambda item: item["task_id"])
    internal.sort(key=lambda item: item["task_id"])
    packet = {
        "schema": PACK_SCHEMA,
        "corpus_manifest_sha256": manifest_digest,
        "blindness": (
            "Contains only pinned upstream source references and source-derived "
            "occurrences. OVK planner, checker, and source-oracle labels excluded."
        ),
        "independently_adjudicated": False,
        "production_reliance_authorized": False,
        "review_dimensions": {
            "local_handler_continuity": [
                "unchanged", "changed", "introduced", "removed", "unknown"
            ],
            "full_certificate_applicability": [
                "reusable", "reverify", "not_applicable", "unknown"
            ],
            "source_coverage": ["complete", "partial", "unknown"],
        },
        "instructions": [
            "Review the pinned source bytes and the exact operation, not a planner report.",
            "Separate local handler continuity from transitive certificate applicability.",
            "Mark imported or unreviewed dependencies UNKNOWN; do not infer assurance from names.",
            "Attach a source-grounded rationale to every judgment, including UNKNOWN.",
            "Do not access internal mapping, the planner output or related PR evaluation comments before submitting labels.",
        ],
        "tasks": tasks,
    }
    packet_bytes = _dump(packet)
    mapping = {
        "schema": MAPPING_SCHEMA,
        "corpus_manifest_sha256": manifest_digest,
        "packet_sha256": hashlib.sha256(packet_bytes).hexdigest(),
        "private_source_key_mapping": internal,
        "warning": "Not for reviewer distribution; contains internal case mapping.",
    }
    template = {
        "schema": "ovk.pe_blind_review_submission.v1",
        "packet_sha256": mapping["packet_sha256"],
        "reviewer_id": "",
        "reviewer_independence_self_attested": False,
        "reviews": [
            {
                "task_id": task["task_id"],
                "local_handler_continuity": "",
                "full_certificate_applicability": "",
                "source_coverage": "",
                "rationale": "",
            }
            for task in tasks
        ],
    }
    (output_dir / "reviewer_packet.json").write_bytes(packet_bytes)
    (output_dir / "reviewer_submission_TEMPLATE.json").write_bytes(_dump(template))
    (output_dir / "INTERNAL_mapping_DO_NOT_SEND.json").write_bytes(_dump(mapping))
    print(
        "Blinded source tasks:", len(tasks),
        "from revision pairs:", len(cases),
        "external judgments collected: 0",
        flush=True,
    )
    return packet


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=corpus.MANIFEST_PATH)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    prepare_packet(args.manifest, args.output_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
