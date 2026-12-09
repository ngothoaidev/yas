#!/usr/bin/env python3

import argparse
import importlib.util
import sys
from pathlib import Path


CHECKER = Path(__file__).resolve().with_name(
    "check-security.py"
)

spec = importlib.util.spec_from_file_location(
    "security_checker", CHECKER
)

security_checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(security_checker)


def compare_policies(before_path, after_path):
    before_projects, before_exceptions = (
        security_checker.load_policy(before_path)
    )

    after_projects, after_exceptions = (
        security_checker.load_policy(after_path)
    )

    violations = []

    removed_projects = before_projects - after_projects
    added_projects = after_projects - before_projects

    for project in sorted(removed_projects):
        violations.append(
            f"Removed expected project: {project}"
        )

    for project in sorted(added_projects):
        violations.append(
            f"Project scope changed: {project}"
        )

    before_keys = set(before_exceptions)
    after_keys = set(after_exceptions)

    added = after_keys - before_keys
    removed = before_keys - after_keys
    persistent = before_keys & after_keys

    for key in sorted(added):
        violations.append(
            "New exception scope: " + " | ".join(key)
        )

    for key in sorted(persistent):
        before = before_exceptions[key]
        after = after_exceptions[key]

        # Project scope is compared through expanded keys.
        before_fields = {
            k: v for k, v in before.items()
            if k != "projects"
        }

        after_fields = {
            k: v for k, v in after.items()
            if k != "projects"
        }

        if before_fields != after_fields:
            violations.append(
                "Exception metadata changed: "
                + " | ".join(key)
            )

    print("=== SECURITY POLICY DIFF ===")
    print("Previous projects:", len(before_projects))
    print("Current projects:", len(after_projects))
    print("Previous exception entries:", len(before_keys))
    print("Current exception entries:", len(after_keys))
    print("Removed entries:", len(removed))
    print("Added entries:", len(added))
    print("Violations:", len(violations))

    for violation in violations:
        print("BLOCK:", violation)

    if violations:
        print("POLICY REGRESSION CHECK: FAIL")
        return 1

    print("POLICY REGRESSION CHECK: PASS")
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", required=True)
    parser.add_argument("--after", required=True)

    args = parser.parse_args()

    return compare_policies(args.before, args.after)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError,
            TypeError, AttributeError) as exc:
        print(
            f"POLICY DIFF ERROR: {exc}",
            file=sys.stderr
        )
        sys.exit(2)
