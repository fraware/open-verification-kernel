"""Exact-Git acquisition for the independent configured-effect syntactic census.

Uses a complete, explicitly bounded Python source universe from Git objects.
It never infers source completeness from the profile's selected source_paths,
and it refuses to claim a matched census when the repository exceeds limits.
"""

from __future__ import annotations

import json
from pathlib import Path

from ovk.core.assurance_ir import AssuranceIR
from ovk.core.protected_effect_profile import ProtectedEffectProfileConfig
from ovk.core.source_effect_census import SourceEffectCensus, compare_configured_effect_census
from ovk.core.source_replay import _git

_MAX_PY_FILES = 500
_MAX_SOURCE_BYTES = 8_000_000


def compare_git_effect_census(
    *,
    root: Path,
    source_sha: str,
    base_sha: str,
    ir: AssuranceIR,
    expected_profile_digest: str,
) -> SourceEffectCensus:
    """Compare exact Git Python source with IR under the base-governed sink set.

    This routine expects the source identity to have already been independently
    checked via _checked_git_subject; caller must preserve those trust checks.
    """
    raw_profile = _git(root, "show", f"{base_sha}:.verification/protected-effects.fastapi.json")
    try:
        profile = ProtectedEffectProfileConfig.model_validate(json.loads(raw_profile))
    except (ValueError, TypeError) as exc:
        raise ValueError("base-governed protected-effect profile is malformed") from exc
    if profile.profile_digest != expected_profile_digest:
        raise ValueError("base-governed source profile identity differs from packet")

    listing = _git(root, "ls-tree", "-r", "--name-only", "-z", source_sha, "--")
    try:
        py_paths = sorted(
            item.decode("utf-8", errors="strict")
            for item in listing.split(b"\0")
            if item and item.endswith(b".py")
        )
    except UnicodeError as exc:
        raise ValueError("non-UTF-8 Python source path in Git tree") from exc
    if not py_paths or len(py_paths) > _MAX_PY_FILES:
        raise ValueError("Python source universe empty or exceeds bounded census size")
    source: dict[str, str] = {}
    total = 0
    for path in py_paths:
        if path.startswith("/") or ".." in path.split("/"):
            raise ValueError("unsafe Git source path")
        raw = _git(root, "show", f"{source_sha}:{path}")
        total += len(raw)
        if total > _MAX_SOURCE_BYTES:
            raise ValueError("Python source universe exceeds bounded census byte budget")
        try:
            source[path] = raw.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ValueError("non-UTF-8 Python file in supported source universe") from exc
    return compare_configured_effect_census(
        source_files=source,
        ir=ir,
        sink_effects=profile.sink_effects,
    )
