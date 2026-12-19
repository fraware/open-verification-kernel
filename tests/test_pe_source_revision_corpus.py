from __future__ import annotations

import json
from pathlib import Path

from scripts.run_pe_source_revision_corpus import DEFAULT_MANIFEST, run_corpus


def test_frozen_source_revision_corpus(tmp_path: Path) -> None:
    report = run_corpus(DEFAULT_MANIFEST, tmp_path / "source-corpus")
    persisted = json.loads((tmp_path / "source-corpus/report.json").read_text())
    assert report == persisted
    cases = {case["case_id"]: case for case in report["cases"]}
    assert set(cases) == {
        "fastapi_delete_route_security_refactor",
        "fastapi_type_only_route_refactor",
        "fastapi_unrelated_release_notes",
    }
    assert all(case["upstream_git_blobs_verified"] for case in cases.values())
    assert all(not case["unsafe_reuse_keys"] for case in cases.values())
    assert all(
        not case["extractor_coverage"]["unmodeled_base_source_keys"]
        and not case["extractor_coverage"]["unmodeled_head_source_keys"]
        for case in cases.values()
    )
    assert (
        len(
            cases["fastapi_delete_route_security_refactor"]["source_oracle"][
                "reverify_keys"
            ]
        )
        == 2
    )
    assert len(cases["fastapi_type_only_route_refactor"]["source_oracle"]["reuse_keys"]) == 2
    assert len(cases["fastapi_unrelated_release_notes"]["source_oracle"]["reuse_keys"]) == 2
    assert report["production_reliance_authorized"] is False

