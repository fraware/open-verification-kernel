#!/usr/bin/env python3
"""Render a read-only GitHub job summary from source-scoped OVK PR observations.

This renderer validates *structural agreement of local observations* only.
It cannot authenticate GitHub events, sign evidence, prove source-to-model
correspondence, or authorize relying on the observed checker decision.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any


SHA40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST64 = re.compile(r"^[0-9a-f]{64}$")
DECISIONS = frozenset({"allow", "block", "needs_review", "unknown", "error", "skipped"})
COMPARISON = "event_base_to_verified_merge_preview"
SCHEMA = "ovk.pr_source_input_binding.v1-development"


class ObservationError(ValueError):
    """An observed input identity cannot justify this informational summary."""


def _json_object(path: Path) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ObservationError(f"expected JSON object: {path.name}")
    return payload, raw


def _assurance_appendix(
    report: dict[str, Any],
    evidence: dict[str, Any],
    receipt: dict[str, Any],
    evidence_bytes: bytes,
) -> str:
    """Summarize locally integrity-checked typed model states, never authority."""
    from collections import Counter

    if report.get("schema_version") != "ovk.portable_assurance_review.v1-development":
        raise ObservationError("unsupported portable assurance review")
    if report.get("kind") != "read_only_advisory_model_diagnostic":
        raise ObservationError("portable assurance has an unexpected authority class")
    for flag in (
        "original_effect_evidence_embedded",
        "independent_source_semantics_verified",
        "authenticated_verifier_or_signer_provenance",
        "production_reliance_authorized",
        "historical_certificate_transport_qualified",
    ):
        if report.get(flag) is not False:
            raise ObservationError("portable assurance falsely asserts authority")
    artifact_digest = report.get("artifact_digest")
    fields = dict(report)
    fields.pop("artifact_digest", None)
    canonical = json.dumps(
        fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    if artifact_digest != hashlib.sha256(canonical).hexdigest():
        raise ObservationError("portable assurance content digest mismatch")
    if report.get("lane_evidence_file_sha256") != hashlib.sha256(evidence_bytes).hexdigest():
        raise ObservationError("portable assurance does not match local lane evidence")
    source = report.get("subject")
    if not isinstance(source, dict) or not isinstance(evidence.get("subject"), dict):
        raise ObservationError("portable assurance source subject is missing")
    if any(source.get(field) != evidence["subject"].get(field) for field in ("repo", "base_sha", "head_sha")):
        raise ObservationError("portable assurance differs from lane-evidence subject")
    if (
        source.get("head_sha") != receipt.get("evaluated_checkout_commit_sha")
        or source.get("base_sha") != receipt.get("event_base_sha")
        or report.get("source_binding_level") != "structurally_checked_merge_preview"
    ):
        raise ObservationError("portable assurance is not tied to local merge preview")
    claims = report.get("guarantees")
    if not isinstance(claims, list) or any(not isinstance(item, dict) for item in claims):
        raise ObservationError("portable assurance claims are malformed")
    available = report.get("typed_review_available")
    if available is not True and available is not False:
        raise ObservationError("portable assurance availability is malformed")
    if available and not claims:
        raise ObservationError("portable assurance available with no governed claims")
    if not available and claims:
        raise ObservationError("portable assurance has unsupported claims")

    if not available:
        return (
            "\n### Durable guarantee diagnostic\n\n"
            "**Source-derived assurance:** unavailable or not applicable. "
            "No governed guarantee is established by this PR observation. "
            "Inspect ovk-assurance-review.json for scope and reasons.\n"
        )

    # A removed or missing head guarantee has no current model state. This is
    # not a successful establishment; describe it as not_present.
    statuses = [item.get("head_model_status") or "not_present" for item in claims]
    permitted = {
        "established", "violated", "unknown", "unbound",
        "invalid_evidence", "dependency_unestablished", "not_present",
    }
    if any(status not in permitted for status in statuses):
        raise ObservationError("unknown durable guarantee model state")
    counts = Counter(statuses)
    description = ", ".join(f"{key}: {counts[key]}" for key in sorted(counts))
    return (
        "\n### Durable guarantee diagnostic\n\n"
        f"**Source-derived model states:** {len(claims)} governed guarantee(s); {description}.\n\n"
        "**Interpretation:** these are conditional, source-profile-specific model "
        "states computed separately from the generic lane decision. Original "
        "Protected Effect evidence is not embedded in this portable report; "
        "neither source-model fidelity nor signing-root provenance is independently "
        "established. A model-level established state is not a native proof of "
        "the whole source application or authorization to merge. Inspect "
        "ovk-assurance-review.json and the governed base specification.\n"
    )


def build_summary(
    evidence: dict[str, Any],
    receipt: dict[str, Any],
    evidence_bytes: bytes,
    diff_bytes: bytes,
    assurance_report: dict[str, Any] | None = None,
) -> str:
    """Build a non-authoritative advisory report, rejecting unbound or stale input."""
    if receipt.get("schema_version") != SCHEMA:
        raise ObservationError("unknown source observation contract")
    if receipt.get("event_name") != "pull_request":
        raise ObservationError("this summary is for GitHub PR merge previews only")
    if receipt.get("input_comparison") != COMPARISON:
        raise ObservationError("unrecognized or caller-selected input comparison")
    if receipt.get("input_structurally_bound_to_checkout") is not True:
        raise ObservationError("input was not structurally bound to the checkout")
    if receipt.get("independent_event_authentication") is not False:
        raise ObservationError("unexpected event-authentication status")
    if receipt.get("bound_into_signed_evidence_envelope") is not False:
        raise ObservationError("unexpected signed-envelope status")
    if receipt.get("production_reliance_authorized") is not False:
        raise ObservationError("unexpected reliance status")

    checkout = receipt.get("evaluated_checkout_commit_sha")
    tree = receipt.get("evaluated_checkout_tree_sha")
    subject = receipt.get("evidence_subject_sha")
    head = receipt.get("event_pr_head_sha")
    base = receipt.get("event_base_sha")
    diff_hash = receipt.get("input_diff_sha256")
    fields = {"checkout": checkout, "tree": tree, "subject": subject, "head": head, "base": base}
    if any(not isinstance(v, str) or SHA40.fullmatch(v) is None for v in fields.values()):
        raise ObservationError("missing or malformed source revision")
    if not isinstance(diff_hash, str) or DIGEST64.fullmatch(diff_hash) is None:
        raise ObservationError("missing or malformed diff digest")
    if hashlib.sha256(diff_bytes).hexdigest() != diff_hash:
        raise ObservationError("observed diff bytes disagree with receipt digest")
    if checkout != subject:
        raise ObservationError("receipt subject does not match evaluated checkout")
    evidence_subject = evidence.get("subject")
    if not isinstance(evidence_subject, dict) or evidence_subject.get("head_sha") != subject:
        raise ObservationError("evidence subject disagrees with the observed checkout")

    decision = evidence.get("decision")
    if not isinstance(decision, dict):
        raise ObservationError("missing evidence decision")
    state = decision.get("decision_state")
    if state is None:
        aliases = {
            "allow": "allow",
            "block": "block",
            "require_human_review": "needs_review",
            "needs_review": "needs_review",
            "unknown": "unknown",
            "error": "error",
            "skipped": "skipped",
        }
        state = aliases.get(decision.get("merge_recommendation"), "unknown")
    if state not in DECISIONS:
        raise ObservationError("unknown evidence decision state")

    evidence_hash = hashlib.sha256(evidence_bytes).hexdigest()
    summary = (
        "## Open Verification Kernel — advisory PR observation\n\n"
        f"**Recorded scoped decision:** `{state}` (advisory; human review controls the PR).\n\n"
        "| Observation | Exact value |\n"
        "| --- | --- |\n"
        f"| Evaluated GitHub merge-preview commit | `{checkout}` |\n"
        f"| Observed Git tree identity | `{tree}` |\n"
        f"| Original contributor PR head | `{head}` |\n"
        f"| Event base revision | `{base}` |\n"
        f"| Observed binary diff SHA-256 | `{diff_hash}` |\n"
        f"| Local evidence file SHA-256 | `{evidence_hash}` |\n\n"
        "**Interpretation:** This is an observation about a configured, bounded checker on "
        "a GitHub merge-preview diff. The source relation was checked structurally in "
        "the runner; neither the event nor the evidence is independently authenticated. "
        "The diff receipt is not signed into the evidence envelope, and the result "
        "does not establish whole-PR correctness, supported-source completeness, "
        "or production relying authority. An `allow` is not permission to merge.\n\n"
        "**Review next:** inspect `ovk-evidence.json`, `ovk-evidence-quality.json`, "
        "and `ovk-source-binding.json` in this job's uploaded OVK artifact. "
        "Carry exact source identities and assumptions into any further review.\n"
    )
    if assurance_report is not None:
        summary += _assurance_appendix(assurance_report, evidence, receipt, evidence_bytes)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=Path("ovk-evidence.json"))
    parser.add_argument("--source-binding", type=Path, default=Path("ovk-source-binding.json"))
    parser.add_argument("--diff", type=Path, default=Path(".ovk-pr.diff"))
    parser.add_argument("--assurance-report", type=Path, help="Local typed guarantee diagnostic artifact")
    parser.add_argument(
        "--output", type=Path,
        default=Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None,
        help="GitHub job summary path or another explicit Markdown file",
    )
    parser.add_argument(
        "--portable-output", type=Path,
        help="Optional standalone, read-only scoped Markdown report for artifact reuse",
    )
    args = parser.parse_args(argv)
    if args.output is None:
        print("no summary output path", file=sys.stderr)
        return 2
    try:
        if args.portable_output is not None:
            # A report is an output, never an input or a replacement for the
            # runner-owned job summary. Reject collisions before any deletion.
            protected = (args.evidence, args.source_binding, args.diff, args.output, *((args.assurance_report,) if args.assurance_report is not None else ()))
            if args.portable_output.resolve() in {p.resolve() for p in protected}:
                raise ObservationError("portable output aliases source material or job summary")
            if args.portable_output.is_symlink() or args.portable_output.is_dir():
                raise ObservationError("portable output must be an ordinary file path")
            # If validation fails, a prior report must not survive to the
            # always-running artifact uploader as if it belonged to this run.
            args.portable_output.unlink(missing_ok=True)
        evidence, evidence_bytes = _json_object(args.evidence)
        receipt, _ = _json_object(args.source_binding)
        diff_bytes = args.diff.read_bytes()
        assurance = _json_object(args.assurance_report)[0] if args.assurance_report is not None else None
        summary = build_summary(evidence, receipt, evidence_bytes, diff_bytes, assurance)
        if args.portable_output is not None:
            args.portable_output.write_text(summary + "\n", encoding="utf-8", newline="\n")
        # The host owns GITHUB_STEP_SUMMARY; append so this Action composes
        # with earlier steps and multiple invocations without clobbering them.
        with args.output.open("a", encoding="utf-8", newline="\n") as output:
            output.write(summary)
            output.write("\n")
    except (ObservationError, OSError, ValueError, TypeError) as exc:
        print(f"OVK refusing unsupported job summary: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
