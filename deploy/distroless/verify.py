"""Inspect a locally built Telesis OCI archive and its unsigned build evidence."""

import argparse
import datetime
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(archive, target, platform):
    def blob(descriptor):
        digest = descriptor["digest"]
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest), "invalid descriptor digest")
        data = archive.extractfile("blobs/sha256/" + digest[7:]).read()
        require(len(data) == descriptor["size"], "descriptor size mismatch")
        require(hashlib.sha256(data).hexdigest() == digest[7:], "descriptor hash mismatch")
        return data

    root, = json.load(archive.extractfile("index.json"))["manifests"]
    index = json.loads(blob(root))
    images = index["manifests"]
    image, = [d for d in images if d["platform"] == platform]
    attestation, = [d for d in images if d.get("annotations", {}).get(
        "vnd.docker.reference.digest") == image["digest"]]
    require(len(images) == 2, "unexpected manifests")
    manifest = json.loads(blob(image))
    config = json.loads(blob(manifest["config"]))
    require(all(config[k] == v for k, v in platform.items()), "platform mismatch")
    require(config["config"]["User"] == "65532:65532", "unexpected runtime user")
    entrypoint = config["config"].get("Entrypoint", [])
    expected = {"runtime": [], "debian": [], "bun": ["/usr/local/bin/bun"]}
    require((entrypoint or []) == expected.get(target, ["/usr/bin/vulnscan"]),
            "unexpected entrypoint")
    labels = config["config"]["Labels"]
    metadata = {}
    for field in ("title", "description", "vendor", "source", "url", "documentation",
                  "revision", "version", "created"):
        key = "org.opencontainers.image." + field
        value = labels.get(key)
        require(isinstance(value, str) and value.strip(), "missing image label: " + key)
        require(all(obj.get("annotations", {}).get(key) == value for obj in (index, manifest)),
                "inconsistent OCI metadata: " + key)
        metadata[field] = value
    revision = metadata["revision"]
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "invalid source revision")
    require(metadata["version"] in ("git-" + revision, "git-" + revision + "-dirty"), "invalid version")
    source = "https://github.com/usetelesis/images"
    require(metadata["source"] == source and metadata["documentation"] ==
            f"{source}/tree/{revision}/deploy/distroless", "incorrect source links")
    require(metadata["title"] == "Telesis distroless " + target and metadata["vendor"] == "Telesis",
            "incorrect image identity")
    datetime.datetime.strptime(metadata["created"], "%Y-%m-%dT%H:%M:%SZ")
    if target in ("debian", "bun"):
        upstreams = json.loads(Path(__file__).with_name("upstreams.json").read_text())
        lock = upstreams[target]["platforms"][platform["architecture"]]
        require([layer["digest"] for layer in manifest["layers"]] == lock["layers"],
                "inherited filesystem differs from the pinned upstream platform")
        files = set()
        for layer in manifest["layers"]:
            with tarfile.open(fileobj=io.BytesIO(blob(layer))) as contents:
                for member in contents:
                    if member.isdir():
                        continue
                    name = member.name.removeprefix("./")
                    require(not Path(name).name.startswith(".wh."), "unexpected upstream whiteout")
                    files.add(name)
        require(files.isdisjoint({"bin/sh", "usr/bin/sh", "bin/bash", "usr/bin/bash",
                                  "usr/bin/apt", "usr/bin/dpkg"}), "unexpected shell or OS package manager")
        module = None
    else:
        files, module = verify_minimal_layers(blob, manifest, target, platform)

    evidence = json.loads(blob(attestation))
    blob(evidence["config"])
    predicates = {}
    for layer in evidence["layers"]:
        statement = json.loads(blob(layer))
        subject, = statement["subject"]
        require(subject["digest"]["sha256"] == image["digest"][7:], "wrong attestation subject")
        predicates[statement["predicateType"]] = statement["predicate"]
    spdx = predicates["https://spdx.dev/Document"]
    require(any(p["name"] == "ca-certificates" for p in spdx["packages"]), "missing CA inventory")
    if target in ("debian", "bun"):
        packages = {p["name"] for p in spdx["packages"]}
        require("libc6" in packages, "missing glibc inventory")
        if target == "bun":
            require("bun" in packages, "missing Bun inventory")
    require(predicates["https://slsa.dev/provenance/v1"]["buildDefinition"], "missing build definition")
    return {"metadata": metadata, "platform": platform, "image_index": root["digest"], "image_manifest": image["digest"], "image_config": manifest["config"]["digest"],
            "compressed_layers_bytes": sum(d["size"] for d in manifest["layers"]),
            "go_crypto_snapshot": module, "runtime_files": sorted(files), "spdx_packages": len(spdx["packages"]),
            "predicates": sorted(predicates)}


def verify_minimal_layers(blob, manifest, target, platform):
    allowed = {"etc/ssl/certs/ca-certificates.crt", "var/lib/dpkg/status.d/ca-certificates",
               "usr/share/doc/ca-certificates/copyright", "usr/lib/os-release"}
    if target != "runtime":
        allowed.add("usr/bin/vulnscan")
    directories = {path[:i] for path in allowed for i, char in enumerate(path) if char == "/"}
    files = set()
    module = None
    for layer in manifest["layers"]:
        with tarfile.open(fileobj=io.BytesIO(blob(layer))) as contents:
            for member in contents:
                require(member.uid == member.gid == 0, "unexpected owner: " + member.name)
                require(not any("xattr" in key.lower() for key in member.pax_headers),
                        "unexpected extended attribute: " + member.name)
                if member.isdir():
                    require(member.name in directories and member.mode == 0o755,
                            f"unexpected directory or permissions: {member.name} ({member.mode:o})")
                    continue
                require(member.isfile() and member.name not in files,
                        "unexpected layer member: " + member.name)
                mode = 0o555 if member.name == "usr/bin/vulnscan" else 0o444
                require(member.mode == mode, "unexpected file permissions: " + member.name)
                files.add(member.name)
                if member.name == "usr/bin/vulnscan":
                    with tempfile.NamedTemporaryFile() as binary:
                        binary.write(contents.extractfile(member).read())
                        binary.flush()
                        info = json.loads(subprocess.check_output(
                            ["go", "version", "-m", "-json", binary.name]))
                    settings = {s["Key"]: s["Value"] for s in info["Settings"]}
                    require(info["Path"] == "github.com/usetelesis/images/backend/cmd/vulnscan",
                            "unexpected application")
                    require(info["GoVersion"] == "go1.27.4" and settings["CGO_ENABLED"] == "0",
                            "unexpected toolchain or linkage")
                    require(settings["GOOS"] == platform["os"] and settings["GOARCH"] == platform["architecture"],
                            "binary platform mismatch")
                    module = settings.get("GOFIPS140", "off")
                    tagged = "telesis_fips" in settings.get("-tags", "").split(",")
                    candidate = target == "module-candidate"
                    require(tagged == candidate and module == ("v1.0.0-c2097c7c" if candidate else "off"),
                            "wrong binary crypto profile")
    require(files == allowed, f"unexpected runtime contents: {files ^ allowed}")
    return files, module



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("target", choices=["runtime", "standard", "module-candidate", "debian", "bun"])
    parser.add_argument("platform", choices=["linux/arm64", "linux/amd64"])
    args = parser.parse_args()
    with tarfile.open(args.archive) as archive:
        print(json.dumps(verify(archive, args.target, dict(zip(("os", "architecture"), args.platform.split("/")))),
                         indent=2))
