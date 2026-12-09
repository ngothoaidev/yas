#!/usr/bin/env python3

import argparse
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(
            file, "sha256"
        ).hexdigest()


def inspect_image(name):
    return json.loads(
        subprocess.check_output(
            ["docker", "image", "inspect", name],
            text=True
        )
    )[0]


def load_identity_checker():
    path = Path(__file__).resolve().with_name(
        "image-identity.py"
    )

    spec = importlib.util.spec_from_file_location(
        "image_identity", path
    )

    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)

    return checker


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--module", required=True)
    parser.add_argument("--artifact-dir", required=True)
    parser.add_argument(
        "--mode",
        choices=["release", "local-test"],
        default="release"
    )

    args = parser.parse_args()

    module = args.module
    commit = os.environ["GITHUB_SHA"]
    run_id = os.environ["GITHUB_RUN_ID"]

    artifact = Path(args.artifact_dir)

    registry = json.loads(
        Path(".github/config/docker-modules.json").read_text()
    )

    require(
        module in registry["java_modules"],
        "Unknown Docker module"
    )

    require(
        re.fullmatch(r"[0-9a-f]{40}", commit),
        "Invalid commit SHA"
    )

    require(
        re.fullmatch(r"0|[1-9][0-9]*", run_id),
        "Invalid run ID"
    )

    expected_files = {
        "image.tar",
        "metadata.json",
        "trivy-report.json",
        "checksums.sha256"
    }

    require(
        {p.name for p in artifact.iterdir()}
        == expected_files,
        "Unexpected artifact file layout"
    )

    for name in expected_files:
        path = artifact / name

        require(
            path.is_file()
            and not path.is_symlink()
            and path.stat().st_size > 0,
            f"Missing or invalid artifact file: {name}"
        )

    metadata = json.loads(
        (artifact / "metadata.json").read_text()
    )

    require(
        metadata["schema_version"] == 1,
        "Unsupported artifact schema"
    )

    require(
        metadata["module"] == module,
        "Artifact module mismatch"
    )

    require(
        metadata["commit"] == commit,
        "Artifact commit mismatch"
    )

    require(
        metadata["run_id"] == run_id,
        "Artifact run ID mismatch"
    )

    require(
        type(metadata["test_fixture"]) is bool,
        "Invalid test fixture flag"
    )

    if args.mode == "release":
        require(
            metadata["test_fixture"] is False,
            "Test fixture cannot be released"
        )

        require(
            run_id != "0",
            "Local run cannot be released"
        )

        require(
            os.environ.get("GITHUB_ACTIONS") == "true",
            "Release requires GitHub Actions"
        )

        require(
            os.environ.get("GITHUB_EVENT_NAME") == "push",
            "Release requires a push event"
        )

        require(
            os.environ.get("GITHUB_REF") in (
                "refs/heads/main",
                "refs/heads/develop"
            ),
            "Unauthorized release branch"
        )

        require(
            os.environ.get("GITHUB_REF_PROTECTED") == "true",
            "Release requires a protected branch"
        )

        require(
            os.environ.get("GITHUB_REPOSITORY")
            == "ngothoaidev/yas",
            "Unauthorized release repository"
        )

    else:
        require(
            run_id == "0"
            and metadata["test_fixture"] is True,
            "Local test requires an explicit test fixture"
        )

    image_name = f"yas-{module}:sha-{commit}"

    require(
        metadata["image"] == image_name,
        "Artifact image tag mismatch"
    )

    require(
        metadata["archive"] == "image.tar",
        "Invalid archive filename"
    )

    archive = artifact / "image.tar"
    report = artifact / "trivy-report.json"

    require(
        archive.stat().st_size
        == metadata["archive_size_bytes"],
        "Archive size mismatch"
    )

    actual_checksums = {
        name: sha256(artifact / name)
        for name in (
            "image.tar",
            "metadata.json",
            "trivy-report.json"
        )
    }

    expected_checksums = {}

    for line in (
        artifact / "checksums.sha256"
    ).read_text().splitlines():
        match = re.fullmatch(
            r"([0-9a-f]{64})  "
            r"(image\.tar|metadata\.json|trivy-report\.json)",
            line
        )

        require(match, "Malformed checksum entry")

        checksum, name = match.groups()

        require(
            name not in expected_checksums,
            "Duplicate checksum entry"
        )

        expected_checksums[name] = checksum

    require(
        actual_checksums == expected_checksums,
        "Artifact checksum manifest mismatch"
    )

    require(
        actual_checksums["image.tar"]
        == metadata["archive_sha256"],
        "Archive checksum mismatch"
    )

    require(
        actual_checksums["trivy-report.json"]
        == metadata["report_sha256"],
        "Security report checksum mismatch"
    )

    print("ARTIFACT INTEGRITY: PASS", flush=True)

    subprocess.run(
        [
            sys.executable,
            ".github/scripts/check-trivy-report.py",
            "--report",
            str(report)
        ],
        check=True
    )

    existing = subprocess.run(
        ["docker", "image", "inspect", image_name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    require(
        existing.returncode != 0,
        "Target image already exists locally"
    )

    subprocess.run(
        ["docker", "load", "--input", str(archive)],
        check=True
    )

    loaded = inspect_image(image_name)

    checker = load_identity_checker()

    identity = checker.verify_image_identity(
        archive, image_name, loaded
    )

    for field in (
        "image_id",
        "identity_type",
        "config_digest",
        "manifest_digest",
        "rootfs_diff_ids",
        "platform"
    ):
        require(
            identity[field] == metadata[field],
            f"Loaded image identity mismatch: {field}"
        )

    labels = loaded["Config"].get("Labels") or {}

    require(
        labels.get("org.opencontainers.image.revision")
        == commit,
        "Loaded image revision mismatch"
    )

    require(
        (labels.get("yas.test-fixture") == "true")
        == metadata["test_fixture"],
        "Loaded image fixture flag mismatch"
    )

    if args.mode == "release":
        require(
            labels.get("org.opencontainers.image.source")
            == "https://github.com/ngothoaidev/yas",
            "Loaded image source mismatch"
        )

    print("LOADED IMAGE IDENTITY: PASS")
    print("Module:", module)
    print("Commit:", commit)
    print("Run ID:", run_id)
    print("Mode:", args.mode)
    print("Image:", image_name)
    print("IMAGE ARTIFACT CONSUMER: PASS")


if __name__ == "__main__":
    try:
        main()
    except (
        OSError, ValueError, KeyError, TypeError,
        AttributeError, subprocess.CalledProcessError
    ) as exc:
        print(
            f"IMAGE ARTIFACT ERROR: {exc}",
            file=sys.stderr
        )
        sys.exit(1)
