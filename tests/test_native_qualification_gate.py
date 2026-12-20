"""Negative controls for CI qualification of native adapters."""

import unittest
from types import SimpleNamespace

from scripts.ci.run_native_cases import CASES, RequiredCases


class NativeQualificationTests(unittest.TestCase):
    def test_require_complete_clean_execution(self):
        for backend in CASES:
            checks = RequiredCases(backend)
            for node in checks.required:
                checks.pytest_runtest_logreport(SimpleNamespace(nodeid=node, when="setup", passed=True))
            self.assertEqual(set(checks.problems()), checks.required)
            for node in checks.required:
                checks.pytest_runtest_logreport(SimpleNamespace(nodeid=node, when="call", passed=True))
            self.assertEqual(checks.problems(), [])
            checks.pytest_runtest_logreport(SimpleNamespace(nodeid=checks.probe, when="call", passed=True))
            self.assertEqual(checks.problems(), [checks.probe])

    def test_skips_failures_and_unexpected_passes_invalidate_even_after_a_pass(self):
        for report in ({"passed": False}, {"passed": True, "wasxfail": "known issue"}):
            checks = RequiredCases("z3")
            for node in checks.required:
                checks.pytest_runtest_logreport(SimpleNamespace(nodeid=node, when="call", passed=True))
            checks.pytest_runtest_logreport(SimpleNamespace(nodeid=checks.probe, when="setup", **report))
            self.assertEqual(checks.problems(), [checks.probe])
