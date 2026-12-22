from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from scripts.verify_consumer_workflow_pins import committed_workflows, validate_workflow_pins

SHA = "a" * 40
PIN = "fraware/open-verification-kernel@" + SHA
PATH = ".github/workflows/ci.yml"


def workflow(steps: str) -> bytes:
    return ("name: test\non: pull_request\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n" + steps).encode()


@pytest.mark.parametrize("steps", [
    f"      - uses: {PIN}\n",
    f"      - uses: '{PIN}' # direct\n",
    f"      - {{uses: {PIN}}}\n",
])
def test_actual_step_pin(steps: str) -> None:
    raw = workflow(steps)
    assert validate_workflow_pins({PATH: raw}, SHA) == [
        {"path": PATH, "sha256": hashlib.sha256(raw).hexdigest()}
    ]


@pytest.mark.parametrize("steps", [
    f"      # uses: {PIN}\n      - run: echo ok\n",
    f"      - run: echo {PIN}\n",
    f"      - uses: {PIN}\n      - uses: fraware/open-verification-kernel@main\n",
    f"      - uses: fraware/open-verification-kernel@main # {PIN}\n",
    f"      - uses: {PIN}\n        uses: fraware/open-verification-kernel@main\n",
    f"      - uses: other/open-verification-kernel@{SHA}\n",
    f"      - uses: fraware/open-verification-kernel/subpath@{SHA}\n",
    f"      - uses: {PIN}\n      - uses: ./local\n",
    f"      - uses: {PIN}\n        run: echo invalid\n",
])
def test_false_or_mixed_pins_rejected(steps: str) -> None:
    with pytest.raises(ValueError):
        validate_workflow_pins({PATH: workflow(steps)}, SHA)


def test_wrong_pin_in_another_workflow_rejected() -> None:
    with pytest.raises(ValueError):
        validate_workflow_pins({
            PATH: workflow(f"      - uses: {PIN}\n"),
            ".github/workflows/other.yaml": workflow("      - uses: fraware/open-verification-kernel@v1.2.1\n"),
        }, SHA)


def test_reusable_job_does_not_count_as_action() -> None:
    raw = f"jobs:\n  check:\n    uses: {PIN}\n".encode()
    with pytest.raises(ValueError):
        validate_workflow_pins({PATH: raw}, SHA)


def test_worktree_mutation_does_not_replace_committed_pin(tmp_path: Path) -> None:
    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True).strip()

    git("init")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.invalid")
    git("config", "commit.gpgsign", "false")
    path = tmp_path / PATH
    path.parent.mkdir(parents=True)
    raw = workflow(f"      - uses: {PIN}\n")
    path.write_bytes(raw)
    git("add", ".")
    git("commit", "-m", "fixture")
    head = git("rev-parse", "HEAD")
    path.write_bytes(workflow("      - uses: fraware/open-verification-kernel@main\n"))
    assert committed_workflows(tmp_path, head) == {PATH: raw}
    assert validate_workflow_pins(committed_workflows(tmp_path, head), SHA)


@pytest.mark.parametrize("candidate", ["v1.2.1", "main", "a" * 39, "a" * 41, "A" * 40])
def test_candidate_shape_rejected_at_validator_boundary(candidate: str) -> None:
    with pytest.raises(ValueError, match="lowercase 40-hex"):
        validate_workflow_pins({PATH: workflow(f"      - uses: {PIN}\n")}, candidate)
