"""Admit a *local observed* merge-preview subject for the OVK check CLI.

This module independently reads the merge commit's raw parents and reconstructs
the base-to-merge Git diff. Agreement of a receipt and caller-controlled diff
digest is insufficient. Event and runner authentication remain outside scope.

These are local structural checks, not authenticated GitHub provenance or
source-to-IR correctness. Never treat their success as a signed certificate.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any


SHA = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
SCHEMA = "ovk.pr_source_input_binding.v1-development"
COMPARISON = "event_base_to_verified_merge_preview"


class SourceSubjectMismatch(ValueError):
    pass


def _read_object(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SourceSubjectMismatch(f"expected object in {path.name}")
    return data


def _sha(value: Any, name: str) -> str:
    if not isinstance(value, str) or SHA.fullmatch(value) is None:
        raise SourceSubjectMismatch(f"missing or malformed {name}")
    return value


def _git_bytes(*args: str) -> bytes:
    """Read actual Git objects, disabling local replace-object indirection."""
    try:
        result = subprocess.run(
            ["git", "--no-replace-objects", *args],
            check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SourceSubjectMismatch("unable to inspect checked-out Git source") from exc
    if result.returncode != 0:
        raise SourceSubjectMismatch(f"Git {args[0]} failed during source reconstruction")
    return result.stdout


def _git_object(revspec: str) -> str:
    try:
        return _sha(_git_bytes("rev-parse", "--verify", revspec).decode("ascii").strip(),
                    "checked-out Git object")
    except UnicodeError as exc:
        raise SourceSubjectMismatch("invalid Git object identity") from exc


def _actual_parents(commit: str) -> list[str]:
    header = _git_bytes("cat-file", "-p", commit).split(b"\n\n", 1)[0]
    try:
        return [
            _sha(line.split(b" ", 1)[1].decode("ascii"), "actual merge parent")
            for line in header.splitlines() if line.startswith(b"parent ")
        ]
    except UnicodeError as exc:
        raise SourceSubjectMismatch("invalid Git parent identity") from exc


def require_bound_merge_preview_subject(
    *, receipt_path: Path, diff_path: Path, event_path: Path,
    repo: str, head_sha: str, base_sha: str | None,
) -> bytes:
    """Return the exact validated diff snapshot, or reject inconsistent source identities."""
    receipt = _read_object(receipt_path)
    event = _read_object(event_path)
    if receipt.get("schema_version") != SCHEMA or receipt.get("event_name") != "pull_request":
        raise SourceSubjectMismatch("unsupported PR source observation contract")
    if receipt.get("input_comparison") != COMPARISON:
        raise SourceSubjectMismatch("input comparison is not bound to PR merge preview")
    if receipt.get("input_structurally_bound_to_checkout") is not True:
        raise SourceSubjectMismatch("change input was not structurally bound to checkout")
    for key in ("independent_event_authentication", "bound_into_signed_evidence_envelope",
                "production_reliance_authorized"):
        if receipt.get(key) is not False:
            raise SourceSubjectMismatch(f"unexpected reliance field: {key}")

    checkout = _sha(receipt.get("evaluated_checkout_commit_sha"), "checkout commit")
    tree = _sha(receipt.get("evaluated_checkout_tree_sha"), "checkout tree")
    subject = _sha(receipt.get("evidence_subject_sha"), "receipt evidence subject")
    event_base = _sha(receipt.get("event_base_sha"), "event base")
    event_head = _sha(receipt.get("event_pr_head_sha"), "event PR head")
    requested = _sha(head_sha, "explicit requested evidence subject")
    if subject != checkout or requested != checkout:
        raise SourceSubjectMismatch("explicit evidence subject is not checked-out merge preview")
    if _git_object("HEAD") != checkout or _git_object("HEAD^{tree}") != tree:
        raise SourceSubjectMismatch("checked-out Git object differs from source receipt")

    pr = event.get("pull_request")
    ev_repo = event.get("repository")
    if not isinstance(pr, dict) or not isinstance(ev_repo, dict):
        raise SourceSubjectMismatch("GitHub pull_request event identity is missing")
    ev_base, ev_head = pr.get("base"), pr.get("head")
    if not isinstance(ev_base, dict) or not isinstance(ev_head, dict):
        raise SourceSubjectMismatch("GitHub event PR parent objects are missing")
    if _sha(ev_base.get("sha"), "GitHub event base") != event_base:
        raise SourceSubjectMismatch("GitHub event base differs from source receipt")
    if _sha(ev_head.get("sha"), "GitHub event head") != event_head:
        raise SourceSubjectMismatch("GitHub event PR head differs from source receipt")
    if ev_repo.get("full_name") != repo:
        raise SourceSubjectMismatch("GitHub event repository differs from requested repository")
    if base_sha is not None and base_sha != event_base:
        raise SourceSubjectMismatch("caller base differs from checked PR base")
    if _actual_parents(checkout) != [event_base, event_head]:
        raise SourceSubjectMismatch("actual merge parents disagree with event and receipt")

    digest = receipt.get("input_diff_sha256")
    if not isinstance(digest, str) or DIGEST.fullmatch(digest) is None:
        raise SourceSubjectMismatch("missing or malformed exact diff digest")
    observed = diff_path.read_bytes()
    if hashlib.sha256(observed).hexdigest() != digest:
        raise SourceSubjectMismatch("actual input diff bytes differ from source receipt")

    # A caller controlling both the receipt and diff can trivially make their
    # hashes agree. Reconstruct the relation from actual Git objects instead
    # of accepting the sidecar's self-asserted structural binding.
    expected = _git_bytes(
        "diff", "--no-ext-diff", "--no-textconv", "--binary",
        event_base, checkout, "--",
    )
    if expected != observed:
        raise SourceSubjectMismatch("input diff differs from independently reconstructed Git comparison")
    return observed
