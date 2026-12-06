#!/usr/bin/env python3

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path


CHECKER = Path(__file__).resolve().with_name(
    "check-security.py"
)


class SecurityGateTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.directory = Path(self.tmp.name)

        self.report_path = self.directory / "report.json"
        self.policy_path = self.directory / "policy.json"

        today = datetime.now(timezone.utc).date()

        self.vulnerability = {
            "id": "TEST-VULNERABILITY-001",
            "packageName": "example:library",
            "version": "1.0.0",
            "severity": "high"
        }

        self.report = [
            {
                "projectName": "com.yas:payment",
                "packageManager": "maven",
                "severityThreshold": "high",
                "hasUnknownVersions": False,
                "ok": False,
                "vulnerabilities": [
                    copy.deepcopy(self.vulnerability)
                ]
            },
            {
                "projectName": "com.yas:order",
                "packageManager": "maven",
                "severityThreshold": "high",
                "hasUnknownVersions": False,
                "ok": True,
                "vulnerabilities": []
            }
        ]

        self.policy = {
            "schema_version": 1,
            "expected_projects": [
                "com.yas:payment",
                "com.yas:order"
            ],
            "exceptions": [
                {
                    "id": self.vulnerability["id"],
                    "package": "example:library",
                    "version": "1.0.0",
                    "severity": "high",
                    "projects": ["com.yas:payment"],
                    "status": "approved",
                    "environment": "development",
                    "reason": "Synthetic test only",
                    "approved_by": "test-fixture",
                    "expires_on": str(
                        today + timedelta(days=30)
                    )
                }
            ]
        }

    def run_gate(
        self,
        expected,
        mode="progressive",
        scan_exit=1,
        malformed=False,
        environment="development"
    ):
        self.report_path.write_text(
            "{invalid json" if malformed
            else json.dumps(self.report)
        )

        self.policy_path.write_text(
            json.dumps(self.policy)
        )

        result = subprocess.run(
            [
                sys.executable,
                str(CHECKER),
                "--report", str(self.report_path),
                "--policy", str(self.policy_path),
                "--mode", mode,
                "--environment", environment,
                "--scan-exit-code", str(scan_exit)
            ],
            capture_output=True,
            text=True
        )

        self.assertEqual(
            result.returncode,
            expected,
            result.stdout + result.stderr
        )

    def test_approved_baseline(self):
        self.run_gate(0)

    def test_vulnerability_removed(self):
        self.report[0]["vulnerabilities"] = []
        self.report[0]["ok"] = True
        self.run_gate(0, scan_exit=0)

    def test_new_high(self):
        vuln = copy.deepcopy(self.vulnerability)
        vuln["id"] = "TEST-NEW-HIGH"
        self.report[0]["vulnerabilities"].append(vuln)
        self.run_gate(1)

    def test_critical_escalation(self):
        self.report[0]["vulnerabilities"][0][
            "severity"
        ] = "critical"
        self.run_gate(1)

    def test_new_affected_module(self):
        self.report[1]["ok"] = False
        self.report[1]["vulnerabilities"].append(
            copy.deepcopy(self.vulnerability)
        )
        self.run_gate(1)

    def test_version_changed(self):
        self.report[0]["vulnerabilities"][0][
            "version"
        ] = "1.0.1"
        self.run_gate(1)

    def test_expired_exception(self):
        self.policy["exceptions"][0][
            "expires_on"
        ] = "2000-01-01"
        self.run_gate(1)

    def test_unapproved_exception(self):
        self.policy["exceptions"][0][
            "status"
        ] = "pending_review"
        self.run_gate(1)

    def test_production_rejects_progressive(self):
        self.run_gate(2, environment="production")

    def test_production_blocks_approved_high(self):
        self.run_gate(
            1, mode="strict", environment="production"
        )

    def test_clean_production(self):
        self.report[0]["vulnerabilities"] = []
        self.report[0]["ok"] = True
        self.run_gate(
            0, mode="strict", scan_exit=0,
            environment="production"
        )

    def test_exception_environment_mismatch(self):
        self.policy["exceptions"][0]["environment"] = "production"
        self.run_gate(1)

    def test_missing_exception_environment(self):
        del self.policy["exceptions"][0]["environment"]
        self.run_gate(1)

    def test_invalid_approver_type(self):
        self.policy["exceptions"][0]["approved_by"] = 123
        self.run_gate(1)

    def test_invalid_reason_type(self):
        self.policy["exceptions"][0]["reason"] = True
        self.run_gate(1)

    def test_empty_approver(self):
        self.policy["exceptions"][0]["approved_by"] = "  "
        self.run_gate(1)

    def test_false_clean_status(self):
        self.report[0]["ok"] = True
        self.run_gate(2)

    def test_false_vulnerable_status(self):
        self.report[1]["ok"] = False
        self.run_gate(2)

    def test_package_changed(self):
        self.report[0]["vulnerabilities"][0][
            "packageName"
        ] = "example:another-library"
        self.run_gate(1)

    def test_duplicate_exception(self):
        self.policy["exceptions"].append(
            copy.deepcopy(self.policy["exceptions"][0])
        )
        self.run_gate(2)

    def test_missing_project(self):
        self.report.pop()
        self.run_gate(2)

    def test_duplicate_project(self):
        self.report.append(copy.deepcopy(self.report[0]))
        self.run_gate(2)

    def test_malformed_report(self):
        self.run_gate(2, malformed=True)

    def test_scanner_error(self):
        self.run_gate(2, scan_exit=2)

    def test_no_supported_project(self):
        self.run_gate(2, scan_exit=3)

    def test_strict_mode(self):
        self.run_gate(1, mode="strict")

    def test_clean_strict_mode(self):
        self.report[0]["vulnerabilities"] = []
        self.report[0]["ok"] = True
        self.run_gate(0, mode="strict", scan_exit=0)

    def test_inconsistent_exit_code(self):
        self.run_gate(2, scan_exit=0)

    def test_unknown_versions(self):
        self.report[0]["hasUnknownVersions"] = True
        self.run_gate(2)

    def test_missing_vulnerabilities(self):
        del self.report[0]["vulnerabilities"]
        self.run_gate(2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
