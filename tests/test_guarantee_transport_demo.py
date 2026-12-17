"""Real-Git development controls for the existing guarantee admission gate."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from scripts.demo_guarantee_transport import run_demo

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="Git required")


def test_two_revision_guarantee_demo(tmp_path: Path) -> None:
    output = tmp_path / "report"
    report = run_demo(output)
    assert report == json.loads((output / "report.json").read_text(encoding="utf-8"))
    cases = {item["case"]: item for item in report["cases"]}
    assert cases["unrelated_change"]["changed_paths"] == ["README.md"]
    assert cases["changed_declaration"]["changed_paths"] == ["guarantee.json"]
    assert cases["removed_guard"]["changed_paths"] == ["app.py"]
    assert cases["unrelated_change"]["historical_transport"]["eligible"] is True
    assert cases["changed_declaration"]["historical_transport"]["eligible"] is False
    assert cases["changed_declaration"]["current_typed_state"] == "established"
    assert cases["removed_guard"]["current_typed_state"] == "violated"
    assert not cases["revoked_source"]["incremental_execution"]["reused_effects"]
    assert report["production_reliance_authorized"] is False
    assert (output / "report.md").is_file()
    # Independently inspect the preserved fixture history.
    clone = tmp_path / "readback"
    subprocess.run(["git", "clone", str(output / "fixture.git.bundle"), str(clone)],
                   check=True, capture_output=True, timeout=30)
    for row in report["cases"]:
        parent = subprocess.check_output(
            ["git", "-C", str(clone), "rev-parse", f"{row['target_revision']}^"],
            text=True, timeout=30,
        ).strip()
        assert parent == report["source_revision"]
    with pytest.raises(ValueError, match="must be empty"):
        run_demo(output)
