#!/usr/bin/env python3

import os
import subprocess
import unittest
from pathlib import Path

GATE = Path(__file__).resolve().with_name(
    "check-pipeline-gate.sh"
)


class PipelineGateTests(unittest.TestCase):

    def run_gate(self, expected, **overrides):
        env = {
            **os.environ,
            "DETECT_RESULT": "success",
            "CI_RESULT": "success",
            "DOCKER_RESULT": "success",
            "SNYK_RESULT": "success",
            "HAS_DOCKER": "true",
            **overrides,
        }

        result = subprocess.run(
            ["bash", str(GATE)],
            env=env,
            capture_output=True,
            text=True,
        )

        output = result.stdout + result.stderr

        self.assertEqual(
            result.returncode,
            expected,
            output,
        )

        if expected == 0:
            self.assertIn("PIPELINE GATE: PASS", output)
        else:
            self.assertNotIn("PIPELINE GATE: PASS", output)

    def test_all_jobs_success(self):
        self.run_gate(0)

    def test_no_docker_changes(self):
        self.run_gate(
            0,
            HAS_DOCKER="false",
            DOCKER_RESULT="skipped",
        )

    def test_change_detection_failure(self):
        self.run_gate(1, DETECT_RESULT="failure")

    def test_ci_failure(self):
        self.run_gate(1, CI_RESULT="failure")

    def test_ci_cancelled(self):
        self.run_gate(1, CI_RESULT="cancelled")

    def test_snyk_failure(self):
        self.run_gate(1, SNYK_RESULT="failure")

    def test_snyk_skipped(self):
        self.run_gate(1, SNYK_RESULT="skipped")

    def test_snyk_cancelled(self):
        self.run_gate(1, SNYK_RESULT="cancelled")

    def test_docker_failure(self):
        self.run_gate(1, DOCKER_RESULT="failure")

    def test_docker_cancelled(self):
        self.run_gate(1, DOCKER_RESULT="cancelled")

    def test_required_docker_skipped(self):
        self.run_gate(1, DOCKER_RESULT="skipped")

    def test_unexpected_docker_execution(self):
        self.run_gate(1, HAS_DOCKER="false")

    def test_invalid_docker_flag(self):
        self.run_gate(1, HAS_DOCKER="unknown")

    def test_empty_snyk_result(self):
        self.run_gate(1, SNYK_RESULT="")


if __name__ == "__main__":
    unittest.main(verbosity=2)
