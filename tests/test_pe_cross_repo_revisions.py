"""Cross-repository corpus controls: provenance, coverage, and planner soundness."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts import run_pe_cross_repo_revisions as corpus


def test_cross_repository_revision_corpus(tmp_path: Path) -> None:
    report = corpus.run_corpus(corpus.MANIFEST_PATH, tmp_path / "cross-repo")
    assert report == json.loads(
        (tmp_path / "cross-repo" / "report.json").read_text(encoding="utf-8")
    )
    assert report["production_reliance_authorized"] is False
    assert report["independently_adjudicated"] is False
    assert report["adjudication_status"] == "not_collected"
    assert report["repositories"] == ["PrefectHQ/prefect", "langflow-ai/langflow"]
    cases = {item["case_id"]: item for item in report["cases"]}
    assert len(cases) == 5
    assert set(cases) == {
        "langflow_scoped_api_keys",
        "langflow_admission_hook_change",
        "prefect_bulk_deletion_added",
        "prefect_route_dependency_refactor",
        "prefect_patch_error_fix",
    }
    for case in cases.values():
        assert case["upstream_blobs_reverified"] is True
        assert not case["unsafe_reuse_keys"]
        # The source oracle and the source-bound IR must agree on every
        # enumerated sink occurrence. This is coverage *within this profile*.
        assert not case["coverage"]["unmodeled_base_source_keys"]
        assert not case["coverage"]["unmodeled_head_source_keys"]
        assert (
            len(case["planner_source_keys"]["reuse_keys"])
            + len(case["planner_source_keys"]["reverify_keys"])
            == case["coverage"]["head_modelled"]
        )
    addition = cases["prefect_bulk_deletion_added"]
    assert addition["source_oracle"]["head_count"] == (
        addition["source_oracle"]["base_count"] + 1
    )
    assert len(addition["source_oracle"]["reverify_keys"]) >= 1
    assert len(addition["planner_source_keys"]["reverify_keys"]) >= 1
    assert all(case["source_oracle"]["base_count"] == 1 for key, case in cases.items()
               if key.startswith("langflow_"))


def test_source_blob_tampering_refused(tmp_path: Path, monkeypatch) -> None:
    from hashlib import sha1

    source = b"@app.delete('/resource')\ndef delete():\n    sink()\n"
    directory = tmp_path / "sources"
    directory.mkdir()
    target = directory / "source.py"
    target.write_bytes(source)
    monkeypatch.setattr(corpus, "ROOT", tmp_path)
    monkeypatch.setattr(corpus, "CORPUS_ROOT", directory)
    sha = sha1(f"blob {len(source)}\0".encode() + source).hexdigest()  # noqa: S324
    entry = {
        "copy_path": "sources/source.py",
        "git_blob_sha": sha,
        "commit_sha": "a" * 40,
        "repository": "example/repo",
        "upstream_path": "app.py",
    }
    assert corpus._load_snapshot(entry) == source.decode("utf-8")
    target.write_bytes(source + b"# changed\n")
    with pytest.raises(ValueError, match="Git blob mismatch"):
        corpus._load_snapshot(entry)


def test_same_line_sinks_are_not_silently_deduplicated() -> None:
    source = (
        "from fastapi import APIRouter\nrouter = APIRouter()\n"
        "@router.delete('/test')\ndef delete():\n"
        "    service.delete('a'); service.delete('b')\n"
    )
    with pytest.raises(ValueError, match="same line"):
        corpus._source_occurrences(
            source, path="routes.py", sink_names=frozenset({"service.delete"})
        )


def test_whole_handler_oracle_invalidates_unrelated_handler_mutation() -> None:
    base = (
        "from fastapi import APIRouter\nrouter = APIRouter()\n"
        "@router.delete('/test')\ndef delete():\n"
        "    service.delete('a')\n"
    )
    changed = base.replace("    service.delete", "    marker = True\n    service.delete")
    a = corpus._source_occurrences(
        base, path="routes.py", sink_names=frozenset({"service.delete"})
    )
    b = corpus._source_occurrences(
        changed, path="routes.py", sink_names=frozenset({"service.delete"})
    )
    assert len(a) == len(b) == 1
    assert a[0].key == b[0].key
    reuse, reverify, removed = corpus._partition(a, b)
    assert reuse == set()
    assert reverify == {b[0].key}
    assert removed == set()
