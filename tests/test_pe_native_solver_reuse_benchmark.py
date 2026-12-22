from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("z3")

from scripts.benchmark_pe_native_solver_reuse import run_benchmark


def test_native_solver_reuse_work_suppression(tmp_path: Path) -> None:
    report = run_benchmark(tmp_path / "native", sizes=(2,), repeats=1)
    assert report == json.loads((tmp_path / "native/report.json").read_text())
    summaries = {row["case"]: row for row in report["summaries"]}
    assert summaries["unchanged"]["native_solver_calls_full"] == 2
    assert summaries["unchanged"]["native_solver_calls_incremental"] == 0
    assert summaries["one_scope_changed"]["native_solver_calls_incremental"] == 1
    assert summaries["half_scopes_changed"]["native_solver_calls_incremental"] == 1
    assert all(
        sample["full_statuses"] == sample["incremental_statuses"]
        for sample in report["samples"]
    )
    assert report["production_reliance_authorized"] is False

