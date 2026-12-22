"""Regression gates for operational CI evidence truthfulness.

The tests execute the exact scenario-output and adversarial-quality Python
programs embedded in quoted workflow heredocs. GitHub-hosted end-to-end shell
behavior is separately exercised by the real Actions runs at an exact commit.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github" / "workflows"
SCENARIO_WORKFLOWS = ("external-validation.yml", "dogfood-regression.yml")


def _workflow(filename: str) -> dict:
    """Load a checked-in workflow using the project YAML dependency."""
    with (WORKFLOW_DIR / filename).open("r", encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    assert isinstance(document, dict)
    return document


def _step(workflow: dict, job: str, name: str) -> dict:
    """Get exactly one named workflow step, failing on duplicates."""
    steps = workflow["jobs"][job]["steps"]
    matches = [step for step in steps if step.get("name") == name]
    assert len(matches) == 1, (job, name, len(matches))
    return matches[0]


def _quoted_python_program(script: str) -> str:
    """Extract the exact body of the sole literal Python heredoc.

    Native Windows pytest must use its selected interpreter, not whichever
    executable named bash appears first (often the WSL launcher). The hosted
    Linux workflow still exercises the actual shell wrapper. Reject any
    changed wrapper instead of silently ignoring shell commands.
    """
    lines = script.splitlines()
    assert len(lines) >= 3
    assert lines[0] == "python - <<'PY'"
    assert lines[-1] == "PY"
    assert "PY" not in lines[1:-1]
    return "\n".join(lines[1:-1]) + "\n"


@pytest.mark.parametrize("workflow_name", SCENARIO_WORKFLOWS)
@pytest.mark.parametrize(
    ("scenario", "expected_recommendation", "expected_exit"),
    [
        ("check_strict_block", "block", "1"),
        ("check_advisory_allow", "require_human_review", "0"),
        ("mvp_manifest_allow", "allow", "0"),
    ],
)
def test_scenario_output_reaches_actual_runner_file(
    tmp_path: Path, workflow_name: str, scenario: str,
    expected_recommendation: str, expected_exit: str,
) -> None:
    """The quoted heredoc must write through GITHUB_OUTPUT, not a literal path."""
    workflow = _workflow(workflow_name)
    script = _step(workflow, "matrix_consumer", "Load scenario")["run"]
    assert script.count("${{ matrix.scenario }}") == 1
    script = script.replace("${{ matrix.scenario }}", scenario)
    output_file = tmp_path / "github_step_output"
    env = {**os.environ, "GITHUB_OUTPUT": str(output_file)}

    proc = subprocess.run(
        [sys.executable, "-c", _quoted_python_program(script)],
        cwd=ROOT, env=env, text=True, capture_output=True,
        check=False, timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    fields = dict(line.split("=", 1) for line in output_file.read_text().splitlines())
    assert fields["expected_recommendation"] == expected_recommendation
    assert fields["expect_exit_code"] == expected_exit
    assert fields["mode"] in ("strict", "advisory")
    assert fields["expected_recommendation"]  # No empty oracle from output propagation


@pytest.mark.parametrize("workflow_name", SCENARIO_WORKFLOWS)
def test_forged_evidence_regression_actually_runs(workflow_name: str) -> None:
    """Exercise the actual checked-in adversarial quality-gate source."""
    script = _step(
        _workflow(workflow_name),
        "forged_bundle_rejected",
        "Assert adversarial bundle fails quality gate",
    )["run"]
    result = subprocess.run(
        [sys.executable, "-c", _quoted_python_program(script)],
        cwd=ROOT, text=True, capture_output=True,
        check=False, timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "forged bundle correctly rejected" in result.stdout


def test_tier2_failures_cannot_be_reported_as_qualification() -> None:
    workflow = _workflow("native-backends.yml")
    job = workflow["jobs"]["native-backend"]
    assert job.get("continue-on-error", False) is False
    installer = _step(workflow, "native-backend", "Install backend")
    assert installer.get("continue-on-error", False) is False
    cache = _step(workflow, "native-backend", "Cache cargo registry")
    assert cache["uses"] == (
        "actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830"
    )
    report = _step(
        workflow, "native-backends-report",
        "Report actual matrix qualification outcome",
    )
    assert report["env"]["MATRIX_RESULT"] == "${{ needs.native-backend.result }}"
    assert 'if [ "${MATRIX_RESULT}" != "success" ]; then' in report["run"]
    assert "exit 1" in report["run"]
    assert workflow["jobs"]["native-backends-report"]["if"] == "always()"


def test_pilot_dogfood_does_not_conflate_release_pin_or_upload_artifacts_twice() -> None:
    workflow = _workflow("pilot-dogfood.yml")
    job = workflow["jobs"]["external-consumer-simulation"]
    steps = job["steps"]
    actions = [step for step in steps if step.get("uses") == "./"]
    assert len(actions) == 1
    assert actions[0]["with"]["mode"] == "advisory"
    assert actions[0]["with"]["emit-check"] == "false"
    assert "OVK_PACKAGE_VERSION" not in workflow.get("env", {})
    assert "OVK_PACKAGE_VERSION" not in job.get("env", {})
    assert "development-checkout-${GITHUB_SHA}" in _step(
        workflow, "external-consumer-simulation", "Collect pilot metrics"
    )["run"]
    assert "--evidence .verification/pilot-dogfood-bundle/ovk-evidence.json" in _step(
        workflow, "external-consumer-simulation", "Collect pilot metrics"
    )["run"]
    assert len([step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]) == 1


@pytest.mark.parametrize("workflow_name", SCENARIO_WORKFLOWS)
def test_action_outcomes_are_adjudicated_even_when_action_fails(workflow_name: str) -> None:
    """The scenario assertion, not a bypass, decides whether the job is green."""
    workflow = _workflow(workflow_name)
    action = _step(workflow, "matrix_consumer", "Run OVK Action scenario")
    assert action["continue-on-error"] is True
    assertion = _step(workflow, "matrix_consumer", "Assert scenario recommendation and exit behavior")
    script = assertion["run"]
    assert 'steps.ovk.outcome' in script
    assert 'steps.ovk.outputs.recommendation' in script
    assert 'steps.ovk.outputs.exit_code' in script
    assert "assert recommendation == expected" in script
    assert "assert local_recommendation == recommendation" in script
    assert 'assert local_exit_code in {"0", "1", "2"}' in script
    assert 'action_recommendation == "require_human_review"' in script
    assert "assert actual_exit == expect_exit == 0" in script
    assert "assert result.returncode == expect_exit == 1" in script
    assert 'assert local_result_available == "false"' in script
    assert 'assert outcome == "failure"' in script
    assert "steps.ovk.outputs.check_emitted" in script
    assert "assert check_emitted == expect_emission" in script


def test_strict_result_and_check_publication_are_separate_scenarios() -> None:
    """A synthetic strict-block fixture must exercise the decision exit independently."""
    import json

    scenarios = json.loads((ROOT / "benchmarks/external_validation/scenarios.json").read_text())
    by_id = {scenario["id"]: scenario for scenario in scenarios["scenarios"]}
    assert by_id["check_strict_block"]["action_inputs"]["emit-check"] == "false"
    assert by_id["check_strict_emit_check"]["action_inputs"]["emit-check"] == "true"
    assert by_id["check_strict_emit_check"]["expected_check_emitted"] is False
    assert by_id["check_strict_block"]["expect_action_local_result"] is False
    assert by_id["check_strict_emit_check"]["expect_action_local_result"] is False
    assert by_id["check_strict_block"]["expect_exit_code"] == 1
    assert by_id["check_strict_emit_check"]["expect_exit_code"] == 1


def test_legacy_action_never_publishes_unbound_evidence() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = action["runs"]["steps"]
    scripts = "\\n".join(step.get("run", "") for step in steps)
    assert "emit_github_check.py" not in scripts
    assert "post_pr_comment.py" not in scripts
    assert "Refuse unbound GitHub Check publication" in {step.get("name") for step in steps}
    assert "|| install_from_checkout" not in scripts
    assert "legacy_action_outputs.py" in steps[0]["run"]


def test_optional_backend_artifacts_require_concrete_digests() -> None:
    import json
    import re

    lock = json.loads((ROOT / "toolchains/backend-tools.lock.json").read_text(encoding="utf-8"))
    tools = {item["id"]: item for item in lock["tools"]}
    for tool in tools.values():
        assert re.fullmatch(r"[0-9a-f]{64}", tool["sha256"])
    kani = tools["kani"]
    assert re.fullmatch(r"[0-9a-f]{64}", kani["bundle_sha256"])
    assert kani["bundle_url"].endswith("kani-0.67.0-x86_64-unknown-linux-gnu.tar.gz")
    installer = (ROOT / "scripts/ci/install_backend.sh").read_text(encoding="utf-8")
    assert 'cargo kani setup --use-local-bundle' in installer
    assert 'cargo kani setup --yes' not in installer
    assert 'download_and_verify "${bundle_url}"' in installer


def test_legacy_outputs_refuse_stale_bundle_and_custom_evidence(tmp_path: Path) -> None:
    from scripts.legacy_action_outputs import prepare

    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "ovk-evidence.json").write_text("stale")
    with pytest.raises(ValueError, match="absent or empty"):
        prepare(tmp_path, {"OVK_VERIFICATION_MANIFEST": "input.json", "OVK_BUNDLE_OUTPUT_DIR": "bundle"})
    assert (bundle / "ovk-evidence.json").read_text() == "stale"
    custom = tmp_path / "custom.json"
    custom.write_text("stale")
    with pytest.raises(ValueError, match="custom output already exists"):
        prepare(tmp_path, {"OVK_USE_CHECK": "false", "OVK_EVIDENCE_OUTPUT": "custom.json"})
    assert custom.read_text() == "stale"


def test_legacy_output_cleanup_and_failed_invocation_never_authorize(tmp_path: Path) -> None:
    from scripts.legacy_action_outputs import collect, prepare

    evidence = tmp_path / "ovk-evidence.json"
    evidence.write_text('{"decision":{"merge_recommendation":"allow"}}')
    (tmp_path / ".ovk-action-exit-code").write_text("0")
    prepare(tmp_path, {"OVK_USE_CHECK": "true"})
    assert not evidence.exists()
    assert not (tmp_path / ".ovk-action-exit-code").exists()
    evidence.write_text('{"decision":{"merge_recommendation":"allow"}}')
    result = collect(tmp_path, {"OVK_USE_CHECK":"true", "OVK_PREPARE_OUTCOME":"success", "OVK_CHECK_OUTCOME":"failure"})
    assert result["recommendation"] == "require_human_review"
    assert result["local_result_available"] == "false"
    assert result["check_emitted"] == "false"


@pytest.mark.parametrize("value", ["../outside.json", ".", "x/*.json", "x\\nother"])
def test_legacy_action_rejects_unsafe_output_paths(tmp_path: Path, value: str) -> None:
    from scripts.legacy_action_outputs import prepare

    with pytest.raises(ValueError):
        prepare(tmp_path, {"OVK_USE_CHECK":"false", "OVK_EVIDENCE_OUTPUT":value})


def test_legacy_action_install_uses_isolated_virtual_environment() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    install = next(step for step in action["runs"]["steps"] if step.get("name") == "Install OVK package")["run"]
    assert 'python -I -B -m venv "$OVK_VENV"' in install
    assert '"$OVK_PYTHON" -I -B -m pip install .' in install
    assert '"$OVK_PYTHON" -I -B -m pip install "open-verification-kernel==' in install
    assert '>> "$GITHUB_PATH"' in install


@pytest.mark.parametrize("script", [
    "python - <<PY\nprint(1)\nPY\n",
    "python - <<'PY'\nprint(1)\nPY\necho ignored\n",
    "echo ignored\npython - <<'PY'\nprint(1)\nPY\n",
])
def test_heredoc_extraction_rejects_changed_shell_wrapper(script: str) -> None:
    with pytest.raises(AssertionError):
        _quoted_python_program(script)
