"""Execute the actual isolated Action install block against controlled fake commands."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def _action_install_script() -> str:
    steps = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]
    return next(s["run"] for s in steps if s.get("name") == "Install OVK package")


def _exercise(tmp_path: Path, *, requested_version: str | None, fail_requested: bool = False):
    bash = shutil.which("bash")
    if os.name == "nt":
        program_files = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
        bash = next((str(p) for p in (program_files / "Git/bin/bash.exe",
                    program_files / "Git/usr/bin/bash.exe") if p.is_file()), None)
    if bash is None:
        pytest.skip("Git Bash unavailable for composite Action execution")
    stub = tmp_path / "fake-python"
    stub.write_text(
        """#!/usr/bin/env bash
printf 'venv-python ' >> "$OVK_TEST_LOG"
printf '<%s>' "$@" >> "$OVK_TEST_LOG"
echo >> "$OVK_TEST_LOG"
if [ "$OVK_TEST_FAIL_VERSION" = "1" ] && [ "${6:-}" = "open-verification-kernel==$OVK_PACKAGE_VERSION" ]; then
  exit 47
fi
exit 0
""", encoding="utf-8", newline="\n",
    )
    (tmp_path / "mock_commands.sh").write_text(
        """python() {
  printf 'bootstrap-python ' >> "$OVK_TEST_LOG"
  printf '<%s>' "$@" >> "$OVK_TEST_LOG"
  echo >> "$OVK_TEST_LOG"
  if [ "${3:-}" = "-c" ]; then
    echo fake-venv
  elif [ "${3:-}" = "-m" ] && [ "${4:-}" = "venv" ]; then
    mkdir -p fake-venv/bin
    cp fake-python fake-venv/bin/python
    chmod +x fake-venv/bin/python
  else
    return 99
  fi
}
""", encoding="utf-8", newline="\n",
    )
    env = dict(os.environ)
    env.update(BASH_ENV="./mock_commands.sh", OVK_TEST_LOG="commands.log",
               OVK_TEST_FAIL_VERSION="1" if fail_requested else "0",
               GITHUB_PATH="github-path.txt", RUNNER_TEMP=".")
    if requested_version is None:
        env.pop("OVK_PACKAGE_VERSION", None)
    else:
        env["OVK_PACKAGE_VERSION"] = requested_version
    result = subprocess.run([bash, "-c", _action_install_script()], cwd=tmp_path,
                            env=env, text=True, capture_output=True, check=False, timeout=30)
    return result, (tmp_path / "commands.log").read_text(encoding="utf-8")


def test_requested_version_failed_resolution_does_not_install_from_checkout(tmp_path: Path) -> None:
    result, log = _exercise(tmp_path, requested_version="9.9.9", fail_requested=True)
    assert result.returncode == 47, result.stderr
    assert "<install><open-verification-kernel==9.9.9>" in log
    assert "sync_package_data.py" not in log
    assert "<install><.>" not in log
    assert not (tmp_path / "github-path.txt").exists()


def test_requested_version_success_uses_isolated_interpreter_without_fallback(tmp_path: Path) -> None:
    result, log = _exercise(tmp_path, requested_version="1.2.1")
    assert result.returncode == 0, result.stderr
    assert "bootstrap-python <-I><-B><-m><venv><fake-venv>" in log
    assert "venv-python <-I><-B><-m><pip><install><open-verification-kernel==1.2.1>" in log
    assert "sync_package_data.py" not in log
    assert "<install><.>" not in log
    assert "fake-venv/bin" in (tmp_path / "github-path.txt").read_text()


@pytest.mark.parametrize("version", [None, ""])
def test_unpinned_development_install_uses_checkout(tmp_path: Path, version: str | None) -> None:
    result, log = _exercise(tmp_path, requested_version=version)
    assert result.returncode == 0, result.stderr
    assert "venv-python <-I><-B><scripts/sync_package_data.py>" in log
    assert "venv-python <-I><-B><-m><pip><install><.>" in log
    assert "open-verification-kernel==" not in log


@pytest.mark.parametrize("supplied", ["1.2.1;touch should-not-exist", "1.2.1 $(echo injected)"])
def test_version_is_one_quoted_package_argument(tmp_path: Path, supplied: str) -> None:
    result, log = _exercise(tmp_path, requested_version=supplied)
    assert result.returncode == 0, result.stderr
    assert "<install><open-verification-kernel==" + supplied + ">" in log
    assert "sync_package_data.py" not in log
    assert not (tmp_path / "should-not-exist").exists()
