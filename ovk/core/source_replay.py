"""Independent-process fresh replay of bounded, source-derived guarantee statuses.

Reconstruct the exact Git revisions and execute the existing Protected Effect
source extractor and verifier from *fresh* model evidence. This does not
independently establish extractor soundness, event authenticity, signer
authority, or a historical-certificate transport theorem.

A successful replay means the supplied, locally integrity-checked diagnostic
agrees with a fresh evaluation of the same versioned source profile and typed
guarantee under a separately supplied expected Git subject.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any, Mapping
from unittest.mock import patch

from ovk import __version__ as OVK_VERSION
from ovk.core.automatic_pr_assurance import build_automatic_pull_request_assurance
from ovk.core.context import POLICY_REPOSITORY_PATH, build_repository_context
from ovk.core.portable_assurance import PortableAssuranceError

SHA40 = re.compile(r"^[0-9a-f]{40}$")
REPLAY_FORMAT = "ovk.source_assurance_replay.v1-development"

# Public, reproducible, non-authoritative key: this is *not* an issuer root.
# It only permits the existing source-derived evaluator to run in local replay.
REPLAY_EPHEMERAL_TEST_KEY = b"ovk-local-fresh-model-replay-not-a-trusted-issuer-v1"


def _git(root: Path, *args: str) -> bytes:
    """Read Git objects with replace-object indirection explicitly disabled."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "--no-replace-objects", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PortableAssuranceError("Git source inspection unavailable") from exc
    if proc.returncode:
        raise PortableAssuranceError(f"Git source inspection failed: {args[0]}")
    return proc.stdout


def _text(root: Path, *args: str) -> str:
    try:
        return _git(root, *args).decode("utf-8", errors="strict").strip()
    except UnicodeError as exc:
        raise PortableAssuranceError("non-UTF-8 Git identity or source path") from exc


def _sha(value: object, field: str) -> str:
    if not isinstance(value, str) or not SHA40.fullmatch(value):
        raise PortableAssuranceError(f"missing or invalid {field} (Git SHA-1 hex required)")
    return value


def _checked_git_subject(
    *,
    root: Path,
    report: Mapping[str, Any],
    expected_repo: str,
    expected_base: str,
    expected_head: str,
) -> list[str]:
    """Independently identify the checked-out exact Git source and changed paths."""
    if not expected_repo or expected_repo.count("/") != 1:
        raise PortableAssuranceError("expected repository must be owner/name")
    base = _sha(expected_base, "expected base")
    head = _sha(expected_head, "expected head")
    subject = report.get("subject")
    if not isinstance(subject, Mapping):
        raise PortableAssuranceError("source subject missing")
    if (subject.get("repo"), subject.get("base_sha"), subject.get("head_sha")) != (
        expected_repo, base, head
    ):
        raise PortableAssuranceError("claimed subject differs from independently supplied expected source")
    if Path(_text(root, "rev-parse", "--show-toplevel")) != root:
        raise PortableAssuranceError("replay must be run at the repository root")
    if _text(root, "rev-parse", "HEAD") != head:
        raise PortableAssuranceError("checked-out source HEAD is not expected revision")
    for revision in (base, head):
        if _text(root, "rev-parse", "--verify", f"{revision}^{{commit}}") != revision:
            raise PortableAssuranceError("source revision object is not the expected commit")

    # The source profile and governing guarantees are obtained by the main
    # evaluator from Git objects. The verification *policy* uses the workspace
    # for unchanged config paths, so explicitly require that its bytes match
    # committed target material (and reject untracked policy injection).
    config = root / POLICY_REPOSITORY_PATH
    tracked_policy_paths = _text(root, "ls-tree", "--name-only", head, "--", POLICY_REPOSITORY_PATH)
    if not tracked_policy_paths:
        if config.exists() or config.is_symlink():
            raise PortableAssuranceError("uncommitted verification-policy injection")
    else:
        if tracked_policy_paths != POLICY_REPOSITORY_PATH:
            raise PortableAssuranceError("unexpected Git policy path identity")
        committed = _git(root, "show", f"{head}:{POLICY_REPOSITORY_PATH}")
        if config.is_symlink() or not config.is_file() or config.read_bytes() != committed:
            raise PortableAssuranceError("workspace verification policy differs from target Git source")

    changed = _git(root, "diff", "--name-only", "-z", base, head, "--")
    try:
        paths = [item.decode("utf-8", errors="strict") for item in changed.split(b"\0") if item]
    except UnicodeError as exc:
        raise PortableAssuranceError("changed source path is not UTF-8") from exc
    if len(set(paths)) != len(paths):
        raise PortableAssuranceError("duplicate paths in source Git diff")
    if report.get("source_binding_level") == "structurally_checked_merge_preview":
        header = _git(root, "cat-file", "-p", head).split(b"\n\n", 1)[0]
        parents = [
            line[7:].decode("ascii")
            for line in header.split(b"\n")
            if line.startswith(b"parent ")
        ]
        if len(parents) != 2 or parents[0] != base:
            raise PortableAssuranceError("claimed merge preview has no matching base parent")
    return paths


def _head_claims(review: Any) -> dict[str, dict[str, Any]]:
    """Extract the machine claim fields that fresh checking can adjudicate."""
    if not review.assurance_diff.available:
        raise PortableAssuranceError("fresh source assurance review is unavailable")
    result: dict[str, dict[str, Any]] = {}
    for item in review.assurance_diff.deltas:
        if item.guarantee_id in result:
            raise PortableAssuranceError("duplicate guarantee in fresh source evaluation")
        result[item.guarantee_id] = {
            "head_model_status": item.head_status,
            "base_model_status": item.base_status,
            "head_definition_digest": item.head_definition_digest,
            "head_semantic_slice_digest": item.head_semantic_slice_digest,
            "reason_codes": sorted(set(item.reason_codes)),
        }
    if not result:
        raise PortableAssuranceError("fresh source evaluation returned no governed guarantees")
    return result


def replay_portable_assurance(
    report: Mapping[str, Any],
    *,
    expected_repo: str,
    expected_base: str,
    expected_head: str,
    root: Path | None = None,
) -> dict[str, Any]:
    """Compare reported model states with freshly computed exact-Git states.

    Caller must first check the portable report against the exact retained
    generic evidence bytes using validate_portable_assurance_review().
    Expected identities are supplied independently of the untrusted report.
    """
    repo_root = (root or Path.cwd()).resolve()
    if not repo_root.is_dir():
        raise PortableAssuranceError("repository root is unavailable")
    if report.get("ovk_version") != OVK_VERSION:
        raise PortableAssuranceError("report/installed verifier version mismatch")
    if (
        report.get("automatic_assurance_status") != "complete"
        or report.get("typed_review_available") is not True
    ):
        raise PortableAssuranceError("report lacks an available typed guarantee claim to replay")
    paths = _checked_git_subject(
        root=repo_root,
        report=report,
        expected_repo=expected_repo,
        expected_base=expected_base,
        expected_head=expected_head,
    )

    # All source material and semantics must be read from the exact Git subject.
    # No original evidence signature is trusted or reused in this procedure.
    # Production execution identity and native-checker semantics stay explicit
    # assumptions: this is a fresh model replay, not an external proof checker.
    if Path.cwd().resolve() != repo_root:
        raise PortableAssuranceError("run replay from the checked-out repository root")
    with patch.dict(os.environ, {"GIT_NO_REPLACE_OBJECTS": "1"}):
        os.environ.pop("OVK_WORKER_IMAGE_DIGEST", None)
        context = build_repository_context(
            changed_files=paths,
            repo=expected_repo,
            base_sha=expected_base,
            head_sha=expected_head,
        )
        replay = build_automatic_pull_request_assurance(
            repo=expected_repo,
            base_sha=expected_base,
            head_sha=expected_head,
            changed_files=paths,
            verification_policy=context.policy,
            use_cache=False,
            signing_key=REPLAY_EPHEMERAL_TEST_KEY,
        )
    if replay.status != "complete" or replay.review is None:
        raise PortableAssuranceError("fresh source-model evaluation did not complete")
    current = _head_claims(replay.review)
    observed = report.get("guarantees")
    if not isinstance(observed, list):
        raise PortableAssuranceError("portable claims missing")
    declared: dict[str, dict[str, Any]] = {}
    required = (
        "head_model_status",
        "base_model_status",
        "head_definition_digest",
        "head_semantic_slice_digest",
        "reason_codes",
    )
    for item in observed:
        if not isinstance(item, Mapping):
            raise PortableAssuranceError("portable claim entry malformed")
        identifier = item.get("guarantee_id")
        if not isinstance(identifier, str) or not identifier or identifier in declared:
            raise PortableAssuranceError("portable guarantee identity missing or duplicated")
        declared[identifier] = {field: item.get(field) for field in required}
    if current != declared:
        raise PortableAssuranceError("source replay disagrees with reported guarantee states")
    for key, actual in (
        ("policy_digest", replay.policy_digest),
        ("trusted_base_manifest_digest", replay.guarantee_manifest_digest),
        ("protected_effect_profile_digest", replay.source_profile_digest),
        ("coverage", dict(sorted(replay.head_effective_coverage_statuses.items()))),
        ("head_repository_coverage", replay.head_coverage_status),
    ):
        if report.get(key) != actual:
            raise PortableAssuranceError(f"fresh source-model {key} mismatch")

    return {
        "schema_version": REPLAY_FORMAT,
        "fresh_model_replay_agrees": True,
        "source_subject": {"repo": expected_repo, "base_sha": expected_base, "head_sha": expected_head},
        "changed_file_count": len(paths),
        "rechecked_guarantee_count": len(current),
        "rechecked_guarantees": dict(sorted(current.items())),
        "fresh_checker_result": "source_model_only",
        "reported_ovk_version_label_matches": True,
        "exact_producer_extractor_and_checker_code_identity_verified": False,
        "source_to_model_soundness_independently_proved": False,
        "original_effect_evidence_signature_authenticated": False,
        "original_historical_certificate_transport_verified": False,
        "github_event_identity_authenticated": False,
        "production_reliance_authorized": False,
    }
