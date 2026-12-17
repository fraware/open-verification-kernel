"""Small execution control for the paired benchmark, not a latency threshold."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from scripts.benchmark_pe_reuse_cost import run_benchmark

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="Git required")


def test_paired_reuse_cost_controls(tmp_path: Path) -> None:
    report = run_benchmark(tmp_path / "report", sizes=(2,), repeats=1)
    assert report == json.loads((tmp_path / "report/report.json").read_text())
    rows = {row["case"]: row for row in report["samples"]}
    assert len(rows) == 5
    assert rows["unchanged"]["incremental_effect_evaluations"] == 0
    assert rows["one_guard_removed"]["incremental_effect_evaluations"] == 1
    assert rows["all_guards_removed"]["incremental_effect_evaluations"] == 2
    assert rows["one_record_revoked"]["incremental_effect_evaluations"] == 1
    assert all(row["full_statuses"] == row["incremental_statuses"] for row in rows.values())
    assert all(row["full_ns"] > 0 and row["incremental_ns"] > 0 for row in rows.values())
    assert report["production_reliance_authorized"] is False
    assert (tmp_path / "report/fixture-2.git.bundle").is_file()
