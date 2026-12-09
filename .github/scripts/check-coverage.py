
#!/usr/bin/env python3

import argparse
import json
import sys
import xml.etree.ElementTree as ET

from pathlib import Path
from fractions import Fraction


ROOT = Path(__file__).resolve().parents[2]

POLICY_FILE = ROOT / ".github/config/coverage-policy.json"


def load_policy():
    return json.loads(POLICY_FILE.read_text())


def read_coverage(report):
    root = ET.parse(report).getroot()
    counter = root.find("counter[@type='LINE']")

    if counter is None:
        raise ValueError("Missing LINE counter")

    covered = int(counter.attrib["covered"])
    missed = int(counter.attrib["missed"])
    total = covered + missed

    if total <= 0:
        raise ValueError("No measurable lines")

    return covered, total


def evaluate(module, report, policy, strict):
    threshold = Fraction(
        str(policy["default_threshold"])
    ) / 100

    if not report.is_file():
        exceptions = policy["temporary_missing_reports"]

        if not strict and module in exceptions:
            print(f"WARNING: {module}: missing coverage report")
            print(f"Reason: {exceptions[module]}")
            print("Status: TEMPORARY EXCEPTION")
            return 0

        print(f"FAIL: {module}: missing coverage report")
        return 1

    try:
        covered, total = read_coverage(report)
    except (ValueError, KeyError, ET.ParseError, OSError) as exc:
        print(f"FAIL: Invalid coverage report: {exc}")
        return 1

    coverage = Fraction(covered, total)

    print(f"Module: {module}")
    print(f"Covered lines: {covered}/{total}")
    print(f"Line coverage: {float(coverage) * 100:.2f}%")
    print(f"Target: >{float(threshold) * 100:.2f}%")

    if coverage > threshold:
        print("PASS: Coverage target satisfied")
        return 0

    baselines = policy["temporary_baselines"]

    if not strict and module in baselines:
        baseline = baselines[module]

        minimum = Fraction(
            baseline["covered"],
            baseline["total"]
        )

        print(
            f"Temporary baseline: "
            f"{float(minimum) * 100:.2f}%"
        )

        if coverage >= minimum:
            print("WARNING: Below target, baseline preserved")
            print("Status: TEMPORARY EXCEPTION")
            return 0

        print("FAIL: Coverage regression below baseline")
        return 1

    print("FAIL: Coverage target not satisfied")
    return 1


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--module", required=True)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--strict", action="store_true")

    args = parser.parse_args()

    report = args.report or (
        ROOT / args.module / "target/site/jacoco/jacoco.xml"
    )

    result = evaluate(
        args.module,
        report,
        load_policy(),
        args.strict
    )

    sys.exit(result)


if __name__ == "__main__":
    main()
