#!/usr/bin/env python3

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    return json.loads(Path(path).read_text())


def required_string(obj, field):
    value = obj.get(field)
    require(
        isinstance(value, str) and bool(value.strip()),
        f"Missing or invalid field: {field}"
    )
    return value


def load_policy(path):
    policy = read_json(path)

    require(isinstance(policy, dict), "Invalid policy")
    require(
        policy.get("schema_version") == 1,
        "Unsupported policy schema"
    )

    projects = policy["expected_projects"]
    require(
        isinstance(projects, list) and bool(projects),
        "Invalid expected project list"
    )
    require(
        all(isinstance(p, str) and p.strip()
            for p in projects),
        "Invalid project name"
    )
    require(
        len(projects) == len(set(projects)),
        "Duplicate expected project"
    )

    expected = set(projects)
    exceptions = {}

    require(
        isinstance(policy["exceptions"], list),
        "Invalid exceptions list"
    )

    for item in policy["exceptions"]:
        vid = required_string(item, "id")
        package = required_string(item, "package")
        version = required_string(item, "version")
        severity = required_string(item, "severity")

        require(
            severity == "high",
            "Only High exceptions are supported"
        )

        affected = item["projects"]
        require(
            isinstance(affected, list) and bool(affected),
            "Invalid exception project list"
        )

        for project in affected:
            require(
                project in expected,
                f"Unknown exception project: {project}"
            )

            key = (
                project, vid, package, version, severity
            )

            require(
                key not in exceptions,
                f"Duplicate exception: {key}"
            )

            exceptions[key] = item

    return expected, exceptions


def load_report(path, expected, scan_threshold=None):
    projects = read_json(path)

    require(
        isinstance(projects, list) and bool(projects),
        "Expected non-empty Snyk aggregate report"
    )

    seen = set()
    findings = set()

    for project in projects:
        require(
            isinstance(project, dict),
            "Invalid project result"
        )

        require(
            not project.get("error"),
            "Scanner reported a project error"
        )

        name = required_string(project, "projectName")

        require(
            name not in seen,
            f"Duplicate project: {name}"
        )

        seen.add(name)

        require(
            project.get("packageManager") == "maven",
            f"Unexpected package manager: {name}"
        )

        if "severityThreshold" in project:
            require(
                project["severityThreshold"] == "high",
                f"Unexpected scan threshold: {name}"
            )
        else:
            require(
                scan_threshold == "high",
                f"Missing scan threshold evidence: {name}"
            )

        require(
            project.get("hasUnknownVersions") is False,
            f"Unknown or unverified versions: {name}"
        )

        vulnerabilities = project.get("vulnerabilities")

        require(
            isinstance(vulnerabilities, list),
            f"Invalid vulnerabilities list: {name}"
        )

        require(
            type(project.get("ok")) is bool,
            f"Invalid scan status: {name}"
        )

        require(
            project["ok"] == (len(vulnerabilities) == 0),
            f"Inconsistent project scan status: {name}"
        )

        for vuln in vulnerabilities:
            severity = required_string(vuln, "severity")

            require(
                severity in ("high", "critical"),
                f"Unexpected severity: {severity}"
            )

            findings.add((
                name,
                required_string(vuln, "id"),
                required_string(vuln, "packageName"),
                required_string(vuln, "version"),
                severity
            ))

    require(
        seen == expected,
        f"Project mismatch. "
        f"Missing={sorted(expected - seen)}, "
        f"Unexpected={sorted(seen - expected)}"
    )

    return findings


def check_exception(exception, today, environment):
    if exception is None:
        return "No matching exception"

    if exception.get("status") != "approved":
        return "Exception not approved"

    if environment != "development":
        return "Exceptions are development-only"

    if exception.get("environment") != environment:
        return "Exception environment mismatch"

    value = exception.get("reason")
    if not isinstance(value, str) or not value.strip():
        return "Missing approval reason"

    value = exception.get("approved_by")
    if not isinstance(value, str) or not value.strip():
        return "Missing approver"

    try:
        expires = datetime.strptime(
            exception["expires_on"], "%Y-%m-%d"
        ).date()
    except (KeyError, TypeError, ValueError):
        return "Invalid expiration date"

    if expires <= today:
        return "Exception expired"

    return None


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--report", required=True)
    parser.add_argument(
        "--policy",
        default=".github/config/security-policy.json"
    )
    parser.add_argument(
        "--mode",
        choices=["progressive", "strict"],
        default="strict"
    )
    parser.add_argument(
        "--scan-exit-code",
        required=True,
        type=int
    )

    parser.add_argument(
        "--environment",
        choices=["development", "production"],
        default="production"
    )

    parser.add_argument(
        "--scan-threshold",
        choices=["high"],
        default=None,
        help="Threshold explicitly configured by the scanner workflow"
    )

    args = parser.parse_args()

    require(
        args.environment == "development"
        or args.mode == "strict",
        "Production requires strict mode"
    )

    require(
        args.scan_exit_code in (0, 1),
        f"Scanner failed: exit {args.scan_exit_code}"
    )

    expected, exceptions = load_policy(args.policy)

    findings = load_report(
        args.report,
        expected,
        args.scan_threshold
    )

    require(
        bool(findings) == (args.scan_exit_code == 1),
        "Scanner exit code conflicts with report"
    )

    today = datetime.now(timezone.utc).date()

    violations = []
    approved = 0
    critical = set()
    high = set()

    for finding in sorted(findings):
        project, vid, package, version, severity = finding

        if severity == "critical":
            critical.add(vid)
            reason = "Critical vulnerability"

        else:
            high.add(vid)

            if args.mode == "strict":
                reason = "High vulnerability in strict mode"
            else:
                reason = check_exception(
                    exceptions.get(finding),
                    today,
                    args.environment
                )

        if reason:
            violations.append((finding, reason))
        else:
            approved += 1

    print("=== SECURITY GATE SUMMARY ===")
    print("Environment:", args.environment)
    print("Mode:", args.mode)
    print("Projects scanned:", len(expected))
    print("Unique Critical IDs:", len(critical))
    print("Unique High IDs:", len(high))
    print("Project-level findings:", len(findings))
    print("Approved findings:", approved)
    print("Violations:", len(violations))

    for finding, reason in violations:
        print("BLOCK:", " | ".join(finding), "-", reason)

    if violations:
        print("SECURITY GATE: FAIL")
        return 1

    print("SECURITY GATE: PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError,
            AttributeError) as exc:
        print(f"SECURITY GATE ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
