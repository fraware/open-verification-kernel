"""Run one native probe and the full integration module, enforcing required node IDs."""

from __future__ import annotations

import argparse
import os
from collections import Counter

# This inventory is deliberately independent of collection. Deleting a test must fail CI.
CASES = {
    "z3": ("tests/test_z3_native_integration.py", (
        "test_z3_native_path_blocks_admin_bypass_when_z3_installed",
        "test_z3_native_path_allows_protected_admin_route_when_z3_installed",
        "test_protected_effect_evidence_binds_native_z3_checker_provenance",
        "test_z3_native_refutes_praisonai_postload_cross_workspace_shape",
    )),
    "opa": ("tests/test_opa_optional_integration.py", (
        "test_optional_opa_runner_detects_removed_gate_when_opa_installed",
        "test_optional_opa_runner_allows_preserved_gate_when_opa_installed",
    )),
    "cbmc": ("tests/test_cbmc_native_integration.py", (
        "test_cbmc_diff_extracts_auth_cache_input",
        "test_harness_compiler_resolves_all_templates",
        "test_cbmc_harness_pass_fixture_uses_native_path_when_installed",
        "test_cbmc_harness_fail_fixture_uses_native_path_when_installed",
        "test_cbmc_oracle_fallback_without_harness_path",
        "test_kernel_check_on_c_diff_compiles_cbmc_obligations",
    )),
    "cedar": ("tests/test_cedar_native_integration.py", (
        "test_cedar_adapter_pass_fixture_reports_probe_without_native_policy_claim",
        "test_cedar_adapter_fail_fixture_remains_deterministic_when_cli_installed",
    )),
}


class RequiredCases:
    """Require one clean call per mandatory test. Reject all skips and xfails."""

    def __init__(self, backend: str) -> None:
        module, names = CASES[backend]
        self.probe = f"tests/test_native_backends.py::test_native_backend_{backend}"
        self.module = module
        self.required = {self.probe, *(f"{module}::{name}" for name in names)}
        self.passed: Counter[str] = Counter()
        self.invalid: set[str] = set()

    def pytest_runtest_logreport(self, report) -> None:
        if not report.passed or hasattr(report, "wasxfail"):
            self.invalid.add(report.nodeid)
        elif report.when == "call":
            self.passed[report.nodeid] += 1

    def problems(self) -> list[str]:
        return sorted(self.invalid | {node for node in self.required if self.passed[node] != 1})


def main() -> int:
    import pytest

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", choices=sorted(CASES))
    backend = parser.parse_args().backend
    os.environ["OVK_NATIVE_BACKEND"] = backend
    checks = RequiredCases(backend)
    status = pytest.main(["-vv", "-ra", checks.probe, checks.module], plugins=[checks])
    issues = checks.problems()
    if issues:
        print("Missing, duplicated, skipped, xfailed or failed native cases:", *issues, sep="\n")
        return 1
    if status:
        return int(status)
    print(f"{backend}: {len(checks.required)} mandatory cases passed exactly once")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
