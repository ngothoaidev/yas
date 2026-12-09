#!/usr/bin/env python3

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import importlib.util
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(
            file, "sha256"
        ).hexdigest()


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--module", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--scan-dir", required=True)
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    module = args.module
    commit = os.environ["GITHUB_SHA"]
    run_id = os.environ["GITHUB_RUN_ID"]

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
        args.image == f"yas-{module}:sha-{commit}",
        "Unexpected image tag"
    )

    scan_dir = Path(args.scan_dir)
    output = Path(args.output)

    archive = scan_dir / "image.tar"
    report = scan_dir / "trivy-report.json"
    original_checksum = scan_dir / "image.sha256"

    for path in (archive, report, original_checksum):
        require(
            path.is_file() and path.stat().st_size > 0,
            f"Missing or empty file: {path}"
        )

    archive_hash = sha256(archive)

    require(
        archive_hash == original_checksum.read_text().strip(),
        "Image archive changed during security scanning"
    )

    subprocess.run(
        [
            "python3",
            ".github/scripts/check-trivy-report.py",
            "--report",
            str(report)
        ],
        check=True
    )

    image = json.loads(
        subprocess.check_output(
            ["docker", "image", "inspect", args.image],
            text=True
        )
    )[0]

    image_id = image["Id"]

    require(
        re.fullmatch(r"sha256:[0-9a-f]{64}", image_id),
        "Invalid image ID"
    )

    identity_path = Path(__file__).resolve().with_name(
        "image-identity.py"
    )

    spec = importlib.util.spec_from_file_location(
        "image_identity", identity_path
    )

    identity_checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(identity_checker)

    identity = identity_checker.verify_image_identity(
        archive, args.image, image
    )

    print("ARCHIVE IMAGE IDENTITY: PASS")
    print("Identity type:", identity["identity_type"])
    print("Config digest:", identity["config_digest"])
    print("Manifest digest:", identity["manifest_digest"])
    print("RootFS layers:", len(identity["rootfs_diff_ids"]))

    labels = image["Config"].get("Labels") or {}

    require(
        labels.get(
            "org.opencontainers.image.revision"
        ) == commit,
        "Image revision mismatch"
    )

    require(
        not output.exists(),
        "Output directory already exists"
    )

    output.mkdir(parents=True)

    # Move the scanned archive instead of copying it.
    shutil.move(
        str(archive),
        str(output / "image.tar")
    )

    shutil.copy2(
        report,
        output / "trivy-report.json"
    )

    metadata = {
        "schema_version": 1,
        "module": module,
        "commit": commit,
        "run_id": run_id,
        "image": args.image,
        "image_id": image_id,
        "identity_type": identity["identity_type"],
        "config_digest": identity["config_digest"],
        "manifest_digest": identity["manifest_digest"],
        "rootfs_diff_ids": identity["rootfs_diff_ids"],
        "platform": identity["platform"],
        "test_fixture": labels.get("yas.test-fixture") == "true",
        "archive": "image.tar",
        "archive_size_bytes": (
            output / "image.tar"
        ).stat().st_size,
        "archive_sha256": archive_hash,
        "report_sha256": sha256(
            output / "trivy-report.json"
        )
    }

    require(
        sha256(output / "image.tar") == archive_hash,
        "Final archive checksum mismatch"
    )

    (output / "metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n"
    )

    with (output / "checksums.sha256").open("w") as file:
        for name in (
            "image.tar",
            "trivy-report.json",
            "metadata.json"
        ):
            file.write(
                f"{sha256(output / name)}  {name}\n"
            )

    print(json.dumps(metadata, indent=2))
    print("IMAGE ARTIFACT PREPARATION: PASS")


if __name__ == "__main__":
    main()
