#!/usr/bin/env python3

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--module", required=True)
    parser.add_argument("--artifact-dir", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    module = args.module

    registry = json.loads(
        Path(".github/config/docker-modules.json").read_text()
    )

    require(
        module in registry["java_modules"],
        f"Module is not Docker-deployable: {module}"
    )

    artifact = Path(args.artifact_dir)
    output = Path(args.output)

    jar = artifact / "app.jar"

    metadata = json.loads(
        (artifact / "metadata.json").read_text()
    )

    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        text=True
    ).strip()

    require(
        metadata["module"] == module,
        "Artifact module mismatch"
    )

    require(
        metadata["commit"] == commit,
        "Artifact commit mismatch"
    )

    require(
        metadata["artifact"] == "app.jar",
        "Unexpected artifact filename"
    )

    require(
        jar.is_file(),
        "Missing app.jar"
    )

    require(
        jar.stat().st_size == metadata["size_bytes"],
        "Artifact size mismatch"
    )

    require(
        sha256(jar) == metadata["sha256"],
        "Artifact checksum mismatch"
    )

    source = Path(module, "Dockerfile")
    dockerfile = source.read_text()

    base_image = "FROM eclipse-temurin:25-jre-alpine"

    require(
        dockerfile.splitlines()[0] == base_image,
        f"Unexpected Docker base image for {module}"
    )

    dockerfile = dockerfile.replace(
        base_image,
        base_image + "\nRUN apk upgrade --no-cache",
        1
    )

    dockerfile, count = re.subn(
        r"(?m)^COPY[ \t]+target/\S+\.jar[ \t]+/?app\.jar[ \t]*$",
        "COPY app.jar /app.jar",
        dockerfile
    )

    require(
        count == 1,
        f"Expected exactly one JAR COPY, found {count}"
    )

    require(
        not output.exists(),
        "Output directory already exists; use a fresh context"
    )

    output.mkdir(parents=True)

    shutil.copyfile(jar, output / "app.jar")

    if "wait-for-it.sh" in dockerfile:
        script = Path(module, "wait-for-it.sh")

        require(script.is_file(), "Missing wait-for-it.sh")

        shutil.copy2(
            script,
            output / "wait-for-it.sh"
        )

    (output / "Dockerfile").write_text(dockerfile)

    require(
        sha256(output / "app.jar") == metadata["sha256"],
        "Context artifact checksum mismatch"
    )

    print("Module:", module)
    print("Commit:", commit)
    print("SHA-256:", metadata["sha256"])
    print("Docker context:", output)

    for file in sorted(output.iterdir()):
        print(f"  {file.name}: {file.stat().st_size} bytes")


if __name__ == "__main__":
    main()
