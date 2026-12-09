#!/usr/bin/env python3

import hashlib
import json
import re
import tarfile


DIGEST_PATTERN = r"sha256:[0-9a-f]{64}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_member(tar, name):
    member = tar.getmember(name)

    require(
        member.isfile(),
        f"Invalid archive member: {name}"
    )

    with tar.extractfile(member) as file:
        return file.read()


def read_descriptor(tar, descriptor):
    expected = descriptor["digest"]

    require(
        re.fullmatch(DIGEST_PATTERN, expected),
        "Invalid OCI descriptor digest"
    )

    name = "blobs/sha256/" + expected.split(":")[1]
    data = read_member(tar, name)

    require(
        digest(data) == expected,
        "OCI descriptor checksum mismatch"
    )

    require(
        len(data) == descriptor["size"],
        "OCI descriptor size mismatch"
    )

    return json.loads(data)


def verify_oci_identity(
    tar, image_id, config_digest, entry, platform
):
    index = json.loads(
        read_member(tar, "index.json")
    )

    roots = [
        item
        for item in index["manifests"]
        if item["digest"] == image_id
    ]

    require(
        len(roots) == 1,
        "Docker image ID not found in OCI index"
    )

    descriptor = roots[0]
    document = read_descriptor(tar, descriptor)

    if "manifests" in document:
        candidates = [
            item
            for item in document["manifests"]
            if item.get("platform", {}).get("os")
            == platform["os"]
            and item.get("platform", {}).get("architecture")
            == platform["architecture"]
        ]

        require(
            len(candidates) == 1,
            "Expected exactly one runtime manifest"
        )

        descriptor = candidates[0]
        document = read_descriptor(tar, descriptor)

    require(
        document["config"]["digest"] == config_digest,
        "OCI manifest config digest mismatch"
    )

    read_descriptor(tar, document["config"])

    expected_layers = [
        "blobs/sha256/" + layer["digest"].split(":")[1]
        for layer in document["layers"]
    ]

    require(
        expected_layers == entry["Layers"],
        "OCI manifest layer mismatch"
    )

    return descriptor["digest"]


def verify_image_identity(archive, image_name, image):
    image_id = image["Id"]

    require(
        re.fullmatch(DIGEST_PATTERN, image_id),
        "Invalid Docker image ID"
    )

    with tarfile.open(archive, "r:*") as tar:
        manifest = json.loads(
            read_member(tar, "manifest.json")
        )

        require(
            isinstance(manifest, list)
            and len(manifest) == 1,
            "Expected exactly one image in archive"
        )

        entry = manifest[0]

        require(
            image_name in (entry.get("RepoTags") or []),
            "Archive image tag mismatch"
        )

        config_bytes = read_member(
            tar, entry["Config"]
        )

        config = json.loads(config_bytes)
        config_digest = digest(config_bytes)

        rootfs = config["rootfs"]["diff_ids"]

        require(
            config["rootfs"]["type"] == "layers",
            "Unexpected root filesystem type"
        )

        require(
            rootfs == image["RootFS"]["Layers"],
            "RootFS layer identity mismatch"
        )

        require(
            len(rootfs) == len(entry["Layers"]),
            "Unexpected archive layer count"
        )

        platform = {
            "os": config["os"],
            "architecture": config["architecture"]
        }

        require(
            platform["os"] == image["Os"]
            and platform["architecture"]
            == image["Architecture"],
            "Image platform mismatch"
        )

        require(
            (config["config"].get("Labels") or {})
            == (image["Config"].get("Labels") or {}),
            "Image labels mismatch"
        )

        manifest_digest = None

        if image_id == config_digest:
            identity_type = "config"

        else:
            require(
                "index.json" in tar.getnames(),
                "Missing OCI index"
            )

            manifest_digest = verify_oci_identity(
                tar,
                image_id,
                config_digest,
                entry,
                platform
            )

            identity_type = "oci-descriptor"

    return {
        "image_id": image_id,
        "identity_type": identity_type,
        "config_digest": config_digest,
        "manifest_digest": manifest_digest,
        "rootfs_diff_ids": rootfs,
        "platform": platform
    }
