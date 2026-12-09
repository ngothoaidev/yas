#!/usr/bin/env python3

import argparse
import json
from pathlib import Path
from collections import Counter


def load_report(path):
    data = json.loads(Path(path).read_text())
    projects = data if isinstance(data, list) else [data]

    if not projects:
        raise ValueError(f"Empty report: {path}")

    issues = {}
    packages = set()
    project_names = set()
    occurrences = set()
    entries = 0

    for project in projects:
        if project.get("error"):
            raise ValueError(f"Scanner error: {path}")

        if not isinstance(project.get("vulnerabilities"), list):
            raise ValueError(f"Invalid report: {path}")

        name = project.get("projectName", "unknown")
        project_names.add(name)

        for vuln in project["vulnerabilities"]:
            severity = vuln.get("severity", "").lower()

            if severity not in ("high", "critical"):
                continue

            vid = vuln["id"]
            package = vuln.get("packageName", vuln.get("name"))

            entries += 1
            packages.add(package)
            occurrences.add((name, vid, package))

            issues[vid] = {
                "severity": severity,
                "package": package,
                "version": vuln.get("version"),
                "title": vuln.get("title"),
                "fixedIn": vuln.get("fixedIn", []),
            }

    return {
        "issues": issues,
        "projects": project_names,
        "packages": packages,
        "occurrences": occurrences,
        "entries": entries,
        "severity": Counter(
            v["severity"] for v in issues.values()
        ),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args()

    before = load_report(args.before)
    after = load_report(args.after)

    if before["projects"] != after["projects"]:
        print("Missing projects:",
              before["projects"] - after["projects"])
        print("Additional projects:",
              after["projects"] - before["projects"])
        raise SystemExit("Project scope differs")

    old_ids = set(before["issues"])
    new_ids = set(after["issues"])

    resolved = old_ids - new_ids
    introduced = new_ids - old_ids
    remaining = old_ids & new_ids

    reduction = (
        (len(old_ids) - len(new_ids)) / len(old_ids) * 100
        if old_ids else 0
    )

    print("=== SECURITY REMEDIATION SUMMARY ===")
    print(f'{"METRIC":30} {"BEFORE":>10} {"AFTER":>10}')

    metrics = [
        ("Projects scanned",
         len(before["projects"]), len(after["projects"])),
        ("Unique vulnerabilities",
         len(old_ids), len(new_ids)),
        ("Critical",
         before["severity"]["critical"],
         after["severity"]["critical"]),
        ("High",
         before["severity"]["high"],
         after["severity"]["high"]),
        ("Affected packages",
         len(before["packages"]), len(after["packages"])),
        ("Finding entries",
         before["entries"], after["entries"]),
    ]

    for label, old, new in metrics:
        print(f"{label:30} {old:10} {new:10}")

    print()
    print("Resolved IDs:", len(resolved))
    print("New IDs:", len(introduced))
    print("Persistent IDs:", len(remaining))
    print(f"Net reduction: {reduction:.2f}%")

    new_occurrences = (
        after["occurrences"] - before["occurrences"]
    )

    print("New project-level occurrences:",
          len(new_occurrences))

    print("\n=== NEW VULNERABILITIES ===")

    for vid in sorted(introduced):
        issue = after["issues"][vid]
        print(vid, issue["severity"], issue["package"])

    print("\n=== REMAINING CRITICAL VULNERABILITIES ===")

    for vid in sorted(new_ids):
        issue = after["issues"][vid]

        if issue["severity"] == "critical":
            print("-" * 60)
            print("ID:", vid)
            print("Package:", issue["package"])
            print("Version:", issue["version"])
            print("Fixed in:", issue["fixedIn"])


if __name__ == "__main__":
    main()
