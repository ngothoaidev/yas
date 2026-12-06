#!/usr/bin/env python3

import argparse
import json
from pathlib import Path
from collections import Counter


def require(condition, message):
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True)
    args = parser.parse_args()

    path = Path(args.report)

    require(path.is_file(), "Missing Trivy report")

    data = json.loads(path.read_text())

    require(
        data.get("ArtifactType") == "container_image",
        "Unexpected artifact type"
    )

    results = data.get("Results")

    require(
        isinstance(results, list) and bool(results),
        "Missing scan results"
    )

    classes = {r.get("Class") for r in results}

    require(
        {"os-pkgs", "lang-pkgs"} <= classes,
        "Missing OS or language dependency scan results"
    )

    require(
        any(
            r.get("Class") == "lang-pkgs"
            and r.get("Type") == "jar"
            for r in results
        ),
        "Missing Java JAR scan results"
    )

    require(
        data.get("Metadata", {}).get("OS", {}).get("Family")
        == "alpine",
        "Unexpected or unidentified operating system"
    )

    counts = Counter()
    ids = set()

    for result in results:
        vulnerabilities = result.get("Vulnerabilities") or []

        require(
            isinstance(vulnerabilities, list),
            "Invalid vulnerabilities field"
        )

        for vuln in vulnerabilities:
            severity = vuln["Severity"]

            counts[severity] += 1
            ids.add(vuln["VulnerabilityID"])

            print(
                severity,
                vuln["VulnerabilityID"],
                vuln["PkgName"],
                vuln.get("InstalledVersion")
            )

    print("\n=== CONTAINER SECURITY SUMMARY ===")
    print("OS scan: PASS")
    print("Java scan: PASS")
    print("Critical:", counts["CRITICAL"])
    print("High:", counts["HIGH"])
    print("Unique vulnerability IDs:", len(ids))

    require(
        counts["CRITICAL"] == 0,
        "Critical vulnerabilities detected"
    )

    require(
        counts["HIGH"] == 0,
        "High vulnerabilities detected"
    )

    print("TRIVY SECURITY GATE: PASS")


if __name__ == "__main__":
    main()
