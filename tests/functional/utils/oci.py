"""
Minimal OCI image layout builder and reader for `chalk oci` tests.

Images are built in pure python so tests need neither network access
nor a container engine just to produce an input layout.
"""

import gzip
import hashlib
import io
import json
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

MT_INDEX = "application/vnd.oci.image.index.v1+json"
MT_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MT_CONFIG = "application/vnd.oci.image.config.v1+json"
MT_LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"

CREATED = "2024-01-01T00:00:00Z"


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


def tar_bytes(files: dict[str, bytes], mode: int = 0o644) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@dataclass
class Platform:
    os: str = "linux"
    architecture: str = "amd64"
    variant: Optional[str] = None

    def asdict(self) -> dict[str, str]:
        result = {"os": self.os, "architecture": self.architecture}
        if self.variant:
            result["variant"] = self.variant
        return result

    def __str__(self) -> str:
        parts = [self.os, self.architecture]
        if self.variant:
            parts.append(self.variant)
        return "/".join(parts)


@dataclass
class Image:
    platform: Platform = field(default_factory=Platform)
    # list of layers, each a mapping of path -> content
    layers: list[dict[str, bytes]] = field(
        default_factory=lambda: [{"hello.txt": b"hello\n"}]
    )
    entrypoint: Optional[list[str]] = field(default_factory=lambda: ["/bin/cat"])
    cmd: Optional[list[str]] = field(default_factory=lambda: ["/hello.txt"])
    env: list[str] = field(
        default_factory=lambda: ["PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/bin"]
    )
    labels: dict[str, str] = field(default_factory=dict)
    # raw created_by for each layer; defaults to a generic COPY
    created_by: Optional[list[str]] = None


class Layout:
    """
    Writes and reads an OCI image layout directory.
    """

    def __init__(self, path: Path):
        self.path = path

    def write_blob(self, data: bytes) -> dict[str, Any]:
        digest = sha256(data)
        blob = self.path / "blobs" / "sha256" / digest.split(":", 1)[1]
        blob.parent.mkdir(parents=True, exist_ok=True)
        blob.write_bytes(data)
        return {"digest": digest, "size": len(data)}

    def write_image(self, image: Image) -> dict[str, Any]:
        layers = []
        diff_ids = []
        for files in image.layers:
            raw = tar_bytes(files)
            diff_ids.append(sha256(raw))
            layers.append(
                {
                    "mediaType": MT_LAYER,
                    **self.write_blob(gzip.compress(raw, mtime=0)),
                }
            )
        created_by = image.created_by or [
            f"COPY layer{i} / # test" for i in range(len(layers))
        ]
        config: dict[str, Any] = {
            "created": CREATED,
            **image.platform.asdict(),
            "config": {"Env": image.env},
            "rootfs": {"type": "layers", "diff_ids": diff_ids},
            "history": [{"created": CREATED, "created_by": c} for c in created_by],
        }
        if image.entrypoint is not None:
            config["config"]["Entrypoint"] = image.entrypoint
        if image.cmd is not None:
            config["config"]["Cmd"] = image.cmd
        if image.labels:
            config["config"]["Labels"] = image.labels
        manifest = {
            "schemaVersion": 2,
            "mediaType": MT_MANIFEST,
            "config": {"mediaType": MT_CONFIG, **self.write_blob(canonical(config))},
            "layers": layers,
        }
        return {
            "mediaType": MT_MANIFEST,
            **self.write_blob(canonical(manifest)),
            "platform": image.platform.asdict(),
        }

    def write(self, *images: Image) -> "Layout":
        self.path.mkdir(parents=True, exist_ok=True)
        (self.path / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        manifests = [self.write_image(i) for i in images]
        index = {"schemaVersion": 2, "mediaType": MT_INDEX, "manifests": manifests}
        (self.path / "index.json").write_bytes(canonical(index))
        return self

    # reading

    def blob(self, digest: str) -> bytes:
        data = (self.path / "blobs" / "sha256" / digest.split(":", 1)[1]).read_bytes()
        assert sha256(data) == digest, f"blob {digest} does not match its digest"
        return data

    def json_blob(self, digest: str) -> Any:
        return json.loads(self.blob(digest))

    @property
    def index(self) -> dict[str, Any]:
        return json.loads((self.path / "index.json").read_text())

    @property
    def descriptors(self) -> list[dict[str, Any]]:
        return self.index["manifests"]

    @property
    def descriptor(self) -> dict[str, Any]:
        descriptors = self.descriptors
        assert len(descriptors) == 1
        return descriptors[0]

    def manifest(self, descriptor: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        return self.json_blob((descriptor or self.descriptor)["digest"])

    def config(self, descriptor: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        return self.json_blob(self.manifest(descriptor)["config"]["digest"])

    def layer_files(
        self, layer: dict[str, Any]
    ) -> dict[str, tuple[tarfile.TarInfo, bytes]]:
        raw = gzip.decompress(self.blob(layer["digest"]))
        result = {}
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            for member in tar.getmembers():
                f = tar.extractfile(member)
                result[member.name] = (member, f.read() if f else b"")
        return result

    def chalk_json(self) -> tuple[tarfile.TarInfo, dict[str, Any]]:
        files = self.layer_files(self.manifest()["layers"][-1])
        info, data = files["chalk.json"]
        return info, json.loads(data)
