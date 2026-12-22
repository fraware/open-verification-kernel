"""Manage fresh local Action evidence; never authorize a source-wide gate.

The workspace and installed OVK package must belong to a trusted runner. These
checks prevent accidental reuse of prior outputs; they do not authenticate the
runner, protect against a concurrent malicious process, or bind evidence to PR
source. Only reserved generated filenames are removed.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping

FIXED_OUTPUTS = (
    ".ovk-action-exit-code", ".ovk-emit-exit-code", ".ovk-check-emitted",
    ".ovk-effective-input-path", ".ovk-pr.diff", "ovk-branch-metadata.json",
    "ovk-evidence.json", "ovk-pr-comment.md", "ovk-attestation.json",
    "ovk-artifact-manifest.json", "ovk-evidence-quality.json",
    "ovk-provenance.json", "ovk-attestation-envelope.json",
    "ovk-source-binding.json", "ovk-advisory-pr-summary.md",
    "ovk-assurance-review.json",
)
CUSTOM_OUTPUTS = {
    "OVK_EVIDENCE_OUTPUT": "ovk-evidence.json",
    "OVK_MARKDOWN_OUTPUT": "ovk-pr-comment.md",
    "OVK_ATTESTATION_OUTPUT": "ovk-attestation.json",
    "OVK_MANIFEST_OUTPUT": "ovk-artifact-manifest.json",
    "OVK_QUALITY_OUTPUT": "ovk-evidence-quality.json",
}


def _safe_path(root: Path, value: str) -> Path:
    path = Path(value)
    if (
        not value or path.is_absolute() or path.drive or not path.parts
        or any(part == ".." for part in path.parts)
        or any(char in value for char in "\n\r*?[\\")
    ):
        raise ValueError(f"unsafe Action output path: {value!r}")
    candidate = root
    for part in path.parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError(f"symlink in Action output path: {value!r}")
    if candidate == root or not candidate.is_relative_to(root):
        raise ValueError(f"unsafe Action output path: {value!r}")
    return candidate


def _route(env: Mapping[str, str]) -> str:
    if env.get("OVK_VERIFICATION_MANIFEST"):
        return "verify"
    return "check" if env.get("OVK_USE_CHECK") == "true" else "ci"


def prepare(root: Path, env: Mapping[str, str]) -> None:
    """Refuse caller-selected stale files; clear only reserved generated files."""
    root = root.resolve()
    reserved = {root / name for name in FIXED_OUTPUTS}
    fixed = [_safe_path(root, name) for name in FIXED_OUTPUTS]
    for path in fixed:
        if path.exists() and not path.is_file():
            raise ValueError(f"reserved output is not a file: {path.name}")
    route = _route(env)
    if route == "verify":
        directory = _safe_path(root, env["OVK_BUNDLE_OUTPUT_DIR"])
        if any(p == directory or directory in p.parents or p in directory.parents for p in reserved):
            raise ValueError("manifest output directory overlaps reserved output")
        if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
            raise ValueError("manifest output directory must be absent or empty")
    elif route == "ci":
        selected = set()
        for key, default in CUSTOM_OUTPUTS.items():
            path = _safe_path(root, env.get(key, default))
            if path in selected or (path in reserved and path != root / default):
                raise ValueError("Action output paths must be distinct and correctly assigned")
            if path != root / default and path.exists():
                raise ValueError(f"custom output already exists: {path}")
            selected.add(path)
    for path in fixed:
        path.unlink(missing_ok=True)
    if env.get("OVK_EVENT_NAME") == "pull_request_target":
        raise ValueError("privileged pull_request_target is not admitted")
    if env.get("OVK_MODE", "advisory") != "advisory":
        raise ValueError("strict Action enforcement is refused pending relying-policy qualification")


def collect(root: Path, env: Mapping[str, str]) -> dict[str, str]:
    """Export a scoped diagnostic only after this invocation generated valid evidence."""
    values = {
        "decision_state": "unknown",
        "recommendation": "require_human_review",
        "exit_code": "2",
        "check_emitted": "false",
        "local_decision_state": "unknown",
        "local_recommendation": "require_human_review",
        "local_exit_code": "2",
        "local_result_available": "false",
    }
    route = _route(env)
    if env.get("OVK_PREPARE_OUTCOME") != "success" or env.get(f"OVK_{route.upper()}_OUTCOME") != "success":
        return values
    try:
        root = root.resolve()
        marker = _safe_path(root, ".ovk-action-exit-code")
        # All admitted paths are advisory and must complete successfully.
        if marker.read_text(encoding="utf-8").strip() != "0":
            return values
        if route == "verify":
            path = _safe_path(root, env["OVK_BUNDLE_OUTPUT_DIR"]) / "ovk-evidence.json"
        elif route == "ci":
            path = _safe_path(root, env.get("OVK_EVIDENCE_OUTPUT", "ovk-evidence.json"))
        else:
            path = _safe_path(root, "ovk-evidence.json")
        if path.is_symlink() or not path.is_file():
            return values

        from ovk.core.decision import (
            decision_state_to_merge_recommendation,
            merge_recommendation_to_decision_state,
        )
        from ovk.core.evidence_quality import build_evidence_quality_report
        from ovk.core.models import DecisionState, EvidenceBundle

        bundle = EvidenceBundle.model_validate_json(path.read_text(encoding="utf-8"))
        if not build_evidence_quality_report(bundle).passed:
            return values
        alias = bundle.decision.get("merge_recommendation")
        raw_state = bundle.decision.get("decision_state")
        state = DecisionState(raw_state) if raw_state else merge_recommendation_to_decision_state(alias)
        recommendation = decision_state_to_merge_recommendation(state).value
        if alias in {"allow", "block"} and alias != recommendation:
            return values
        code = "0" if state == DecisionState.ALLOW else "1" if state == DecisionState.BLOCK else "2"
        values.update(
            local_decision_state=state.value,
            local_recommendation=recommendation,
            local_exit_code=code,
            local_result_available="true",
        )
    except (OSError, ValueError, TypeError, KeyError, ImportError) as exc:
        print(f"OVK local evidence rejected: {type(exc).__name__}", file=sys.stderr)
    return values


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"prepare", "collect"}:
        return 2
    try:
        if sys.argv[1] == "prepare":
            prepare(Path.cwd(), os.environ)
        else:
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as handle:
                for key, value in collect(Path.cwd(), os.environ).items():
                    handle.write(f"{key}={value}\n")
    except (OSError, ValueError, KeyError) as exc:
        print(f"OVK Action output preparation failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
