"""Advisory Action publication and freshness contracts (integrated candidate)."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from scripts.legacy_action_outputs import FIXED_OUTPUTS, collect, prepare

ROOT = Path(__file__).resolve().parents[1]


def _steps() -> list[dict]:
    return yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]


def test_stale_output_cleanup_precedes_package_install() -> None:
    steps = _steps()
    names = [step.get("name") for step in steps]
    assert names.index("Invalidate stale generated Action outputs") < names.index("Install OVK package")
    assert "legacy_action_outputs.py" in steps[0]["run"]
    assert "ovk-source-binding.json" in FIXED_OUTPUTS
    assert "ovk-advisory-pr-summary.md" in FIXED_OUTPUTS
    assert ".ovk-check-emitted" in FIXED_OUTPUTS


def test_unbound_manifest_has_no_publication_path() -> None:
    steps = _steps()
    scripts = "\n".join(step.get("run", "") for step in steps)
    assert "emit_github_check.py" not in scripts
    assert "post_pr_comment.py" not in scripts
    warning = next(s for s in steps if s.get("name") == "Disclose unbound manifest inputs")
    assert "inputs.verification-manifest != ''" in warning["if"]
    assert "source-to-PR binding" in warning["run"]


@pytest.mark.parametrize("route", ["verify", "check", "ci"])
@pytest.mark.parametrize("mode", ["strict", "unexpected"])
def test_strict_or_invalid_action_refuses_before_checker_and_clears_stale_outputs(
    tmp_path: Path, route: str, mode: str,
) -> None:
    env = {"OVK_MODE": mode, "OVK_USE_CHECK": str(route == "check").lower()}
    if route == "verify":
        env.update(OVK_VERIFICATION_MANIFEST="input.json", OVK_BUNDLE_OUTPUT_DIR="bundle")
    for name in FIXED_OUTPUTS:
        (tmp_path / name).write_text("STALE", encoding="utf-8")
    with pytest.raises(ValueError, match="strict Action enforcement is refused"):
        prepare(tmp_path, env)
    assert not any((tmp_path / name).exists() for name in FIXED_OUTPUTS)
    result = collect(tmp_path, env)
    assert result["local_result_available"] == "false"
    assert result["recommendation"] == "require_human_review"
    assert result["exit_code"] == "2"
    assert result["check_emitted"] == "false"


def test_privileged_event_refused_before_execution(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="pull_request_target"):
        prepare(tmp_path, {"OVK_EVENT_NAME": "pull_request_target", "OVK_USE_CHECK": "true"})


def test_manifest_rejects_existing_nonempty_output_bundle(tmp_path: Path) -> None:
    folder = tmp_path / "bundle"
    folder.mkdir()
    prior = folder / "old-ovk-evidence.json"
    prior.write_text("STALE", encoding="utf-8")
    with pytest.raises(ValueError, match="absent or empty"):
        prepare(tmp_path, {"OVK_VERIFICATION_MANIFEST": "input.json", "OVK_BUNDLE_OUTPUT_DIR": "bundle"})
    assert prior.read_text(encoding="utf-8") == "STALE"


@pytest.mark.parametrize("route", ["verify", "check", "ci"])
def test_unvalidated_allow_cannot_export_authorization(tmp_path: Path, route: str) -> None:
    env = {"OVK_PREPARE_OUTCOME": "success", f"OVK_{route.upper()}_OUTCOME": "success",
           "OVK_USE_CHECK": str(route == "check").lower()}
    if route == "verify":
        env.update(OVK_VERIFICATION_MANIFEST="input.json", OVK_BUNDLE_OUTPUT_DIR="bundle")
        (tmp_path / "bundle").mkdir()
    directory = tmp_path / "bundle" if route == "verify" else tmp_path
    (directory / "ovk-evidence.json").write_text(
        '{"decision": {"decision_state": "allow", "merge_recommendation": "allow"}}',
        encoding="utf-8",
    )
    (tmp_path / ".ovk-action-exit-code").write_text("0", encoding="utf-8")
    result = collect(tmp_path, env)
    assert result["local_result_available"] == "false"
    assert result["decision_state"] == "unknown"
    assert result["recommendation"] == "require_human_review"
    assert result["exit_code"] == "2"
    assert result["check_emitted"] == "false"
