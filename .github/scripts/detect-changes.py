
#!/usr/bin/env python3

import argparse
import json
import subprocess
import os
import xml.etree.ElementTree as ET

from pathlib import Path
from collections import defaultdict, deque


ROOT = Path(__file__).resolve().parents[2]

NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def read_pom(path):
    return ET.parse(path).getroot()


def get_modules():
    """Read reactor modules from the root POM."""
    root = read_pom(ROOT / "pom.xml")

    return sorted(
        node.text.strip()
        for node in root.findall("m:modules/m:module", NS)
        if node.text
    )


def build_dependency_graph(modules):
    """Build reverse dependency graph."""

    coordinates = {}
    graph = defaultdict(set)

    for module in modules:
        pom = read_pom(ROOT / module / "pom.xml")

        artifact = pom.findtext("m:artifactId", namespaces=NS)
        group = pom.findtext("m:groupId", namespaces=NS)

        if not group:
            group = pom.findtext(
                "m:parent/m:groupId", namespaces=NS
            )

        coordinates[(group, artifact)] = module

    for module in modules:
        pom = read_pom(ROOT / module / "pom.xml")

        for dependency in pom.findall(
            ".//m:dependencies/m:dependency", NS
        ):
            group = dependency.findtext(
                "m:groupId", namespaces=NS
            )

            artifact = dependency.findtext(
                "m:artifactId", namespaces=NS
            )

            target = coordinates.get((group, artifact))

            if target and target != module:
                graph[target].add(module)

    return graph


def get_changed_files(base, head):
    """Compare two Git commits."""

    result = subprocess.check_output(
        [
            "git", "diff", "--name-only", "-z",
            "--no-renames", base, head
        ],
        cwd=ROOT
    )

    return [
        os.fsdecode(path)
        for path in result.split(b"\0")
        if path
    ]


def is_global_change(path):
    """Changes requiring a full Java CI run."""

    return (
        path == "pom.xml"
        or path == "mvnw"
        or path == "mvnw.cmd"
        or path.endswith("/pom.xml")
        or path.startswith(".mvn/")
        or path.startswith("checkstyle/")
        or path.startswith(".github/")
    )


def resolve_affected_modules(files, modules, graph):
    """Resolve direct and transitive dependents."""

    if any(is_global_change(path) for path in files):
        return sorted(modules)

    direct = set()

    for path in files:
        if path.lower().endswith(".md"):
            continue

        for module in modules:
            if path.startswith(module + "/"):
                direct.add(module)

    affected = set(direct)
    queue = deque(direct)

    while queue:
        module = queue.popleft()

        for dependent in graph.get(module, set()):
            if dependent not in affected:
                affected.add(dependent)
                queue.append(dependent)

    return sorted(affected)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--base", default="HEAD~1")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--files", nargs="*")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--graph", action="store_true")
    parser.add_argument("--github-output", action="store_true")

    args = parser.parse_args()

    modules = get_modules()
    graph = build_dependency_graph(modules)

    if args.graph:
        print(json.dumps(
            {
                key: sorted(value)
                for key, value in sorted(graph.items())
            },
            indent=2
        ))
        return

    if args.all:
        affected = modules
    else:
        files = (
            args.files
            if args.files is not None
            else get_changed_files(args.base, args.head)
        )

        affected = resolve_affected_modules(
            files, modules, graph
        )

    registry = json.loads(
        (ROOT / ".github/config/docker-modules.json").read_text()
    )

    deployable = set(registry["java_modules"])
    excluded = set(registry["excluded_java_modules"])

    if deployable & excluded:
        raise ValueError("Overlapping Docker module registry")

    if set(modules) != deployable | excluded:
        raise ValueError("Docker registry does not match Maven reactor")

    docker_affected = sorted(set(affected) & deployable)

    docker_matrix = {
        "module": docker_affected
    }

    matrix = {
        "module": affected
    }

    result = {
        "matrix": matrix,
        "has_changes": bool(affected),
        "count": len(affected),
        "docker_matrix": docker_matrix,
        "has_docker_changes": bool(docker_affected),
        "docker_count": len(docker_affected)
    }

    print(json.dumps(result, indent=2))

    if args.github_output:
        output = os.environ["GITHUB_OUTPUT"]

        with open(output, "a", encoding="utf-8") as file:
            file.write(
                f"matrix={json.dumps(matrix)}\n"
            )

            file.write(
                f"has_changes={str(bool(affected)).lower()}\n"
            )

            file.write(
                f"count={len(affected)}\n"
            )

            file.write(
                f"docker_matrix={json.dumps(docker_matrix)}\n"
            )

            file.write(
                f"has_docker_changes={str(bool(docker_affected)).lower()}\n"
            )

            file.write(
                f"docker_count={len(docker_affected)}\n"
            )


if __name__ == "__main__":
    main()
