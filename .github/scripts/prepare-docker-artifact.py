#!/usr/bin/env python3

import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from zipfile import ZipFile, BadZipFile


def is_executable(jar):
    try:
        with ZipFile(jar) as archive:
            names = archive.namelist()

            manifest = archive.read(
                "META-INF/MANIFEST.MF"
            ).decode()

            return (
                any(n.startswith("BOOT-INF/classes/")
                    for n in names)
                and any(n.startswith("BOOT-INF/lib/")
                        for n in names)
                and "Main-Class:" in manifest
                and "Start-Class:" in manifest
            )
    except (BadZipFile, KeyError, UnicodeError):
        return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", required=True)
    parser.add_argument(
        "--output",
        default=".docker-artifacts"
    )
    args = parser.parse_args()

    registry = json.loads(
        Path(".github/config/docker-modules.json").read_text()
    )

    module = args.module

    if module not in registry["java_modules"]:
        raise SystemExit(
            f"Module is not Docker-deployable: {module}"
        )

    candidates = [
        jar
        for jar in Path(module, "target").glob("*.jar")
        if is_executable(jar)
    ]

    if len(candidates) != 1:
        raise SystemExit(
            f"Expected exactly one executable JAR for {module}, "
            f"found {len(candidates)}"
        )

    source = candidates[0]

    output = Path(args.output) / module
    output.mkdir(parents=True, exist_ok=True)

    destination = output / "app.jar"

    shutil.copyfile(source, destination)

    with destination.open("rb") as file:
        checksum = hashlib.file_digest(
            file, "sha256"
        ).hexdigest()

    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        text=True
    ).strip()

    metadata = {
        "module": module,
        "commit": commit,
        "source": source.name,
        "artifact": "app.jar",
        "size_bytes": destination.stat().st_size,
        "sha256": checksum
    }

    (output / "metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n"
    )

    (output / "checksums.sha256").write_text(
        f"{checksum}  app.jar\n"
    )

    print(json.dumps(metadata, indent=2))
    print(f"Prepared Docker artifact: {output}")


if __name__ == "__main__":
    main()
