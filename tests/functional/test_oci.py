"""
Tests for `chalk oci insert` and `chalk oci attest`.

Input layouts are built in python (see utils/oci.py) so insert tests run
without network access or a container engine. Attest tests use the
plain-HTTP test registry through a loopback address (see `loopback_registry`).
"""

import base64
import json
import platform
import shutil
from pathlib import Path
from typing import Optional

import pytest
import requests

from .chalk.runner import Chalk, ChalkProgram
from .conf import CONFIGS, REGISTRY
from .utils.cosign import Cosign
from .utils.dict import ANY
from .utils.log import get_logger
from .utils.oci import Image, Layout, Platform, sha256
from .utils.os import run
from .utils.tcp import loopback_forward

logger = get_logger()


HOST_ARCH = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[
    platform.machine()
]
HOST_PLATFORM = Platform(architecture=HOST_ARCH)


def insert(
    chalk: Chalk,
    layout: Path,
    output: Path,
    *args: str,
    expected_success: bool = True,
    config: Optional[Path] = None,
    env: Optional[dict[str, str]] = None,
) -> ChalkProgram:
    return chalk.run(
        params=["oci", "insert", f"--layout={layout}", f"--output={output}", *args],
        expected_success=expected_success,
        expecting_report=expected_success,
        config=config,
        env=env,
    )


def attest(
    chalk: Chalk,
    image: str,
    *args: str,
    expected_success: bool = True,
    env: Optional[dict[str, str]] = None,
) -> ChalkProgram:
    return chalk.run(
        params=["oci", "attest", f"--image={image}", *args],
        expected_success=expected_success,
        expecting_report=expected_success,
        ignore_errors=not expected_success,
        env=env,
    )


def crane_push(layout: Path, repository: str) -> str:
    """push a single-image layout and return its reference pinned by digest"""
    digest = Layout(layout).descriptor["digest"]
    assert run(["crane", "push", "--insecure", str(layout), f"{repository}:latest"])
    return f"{repository}@{digest}"


@pytest.fixture(scope="module", autouse=True)
def loopback_registry():
    """
    Without docker, chalk uses plain HTTP only for loopback registries (as
    for podman), while the test registry is plain HTTP at the host IP in CI.
    Reach it through 127.0.0.1 instead. Every registry address in this module
    is built from REGISTRY at call time.
    """
    global REGISTRY
    host, port = REGISTRY.rsplit(":", 1)
    if host in ("localhost", "127.0.0.1", "[::1]"):
        yield
        return
    original = REGISTRY
    with loopback_forward(host, int(port)) as local:
        REGISTRY = f"127.0.0.1:{local}"
        try:
            yield
        finally:
            REGISTRY = original


@pytest.fixture
def layout(tmp_data_dir: Path) -> Layout:
    return Layout(tmp_data_dir / "in").write(Image(platform=HOST_PLATFORM))


# --------------------------------------------------------------------------
# insert
# --------------------------------------------------------------------------


def test_insert(chalk: Chalk, layout: Layout, tmp_data_dir: Path):
    output = tmp_data_dir / "out"
    input_descriptor = layout.descriptor
    input_manifest = layout.manifest()
    input_config = layout.config()

    result = insert(
        chalk,
        layout.path,
        output,
        f"--mark-output={tmp_data_dir / 'mark.json'}",
        f"--digest-output={tmp_data_dir / 'digest.txt'}",
        "--tag=example.com/app:1",
    )
    assert result.report.has(_OPERATION="build")

    out = Layout(output)
    descriptor = out.descriptor
    manifest = out.manifest()
    config = out.config()

    # index: a single descriptor carrying the platform
    assert descriptor["platform"] == HOST_PLATFORM.asdict()
    assert descriptor["mediaType"] == input_descriptor["mediaType"]
    assert (tmp_data_dir / "digest.txt").read_text().strip() == descriptor["digest"]

    # exactly one new layer, appended; everything below it untouched
    assert manifest["layers"][:-1] == input_manifest["layers"]
    assert len(manifest["layers"]) == len(input_manifest["layers"]) + 1
    assert config["rootfs"]["diff_ids"][:-1] == input_config["rootfs"]["diff_ids"]
    assert config["history"][:-1] == input_config["history"]
    last = config["history"][-1]
    assert "COPY" in last["created_by"] and "/chalk.json" in last["created_by"]
    assert last["created"] == input_config["created"]

    # diff_id matches the uncompressed layer
    files = out.layer_files(manifest["layers"][-1])
    assert list(files) == ["chalk.json"]
    info, data = files["chalk.json"]
    assert info.mode == 0o444
    assert info.mtime == 0
    assert info.uid == 0 and info.gid == 0

    # entrypoint and cmd are untouched without --wrap-entrypoint
    assert config["config"]["Entrypoint"] == ["/bin/cat"]
    assert config["config"]["Cmd"] == ["/hello.txt"]

    # mark in the layer == --mark-output == reported mark
    mark = json.loads(data)
    assert json.loads((tmp_data_dir / "mark.json").read_text()) == mark
    reported = result.mark
    assert reported.has(
        CHALK_ID=mark["CHALK_ID"],
        METADATA_ID=mark["METADATA_ID"],
        # unchalked hash is the input manifest digest
        HASH=input_descriptor["digest"].split(":", 1)[1],
        DOCKER_PLATFORM=str(HOST_PLATFORM),
        DOCKER_TAGS=["example.com/app:1"],
        _OP_ARTIFACT_TYPE="Docker Image",
        _CURRENT_HASH=manifest["config"]["digest"].split(":", 1)[1],
        _IMAGE_ENTRYPOINT=["/bin/cat"],
        _IMAGE_CMD=["/hello.txt"],
    )
    assert mark["HASH"] == input_descriptor["digest"].split(":", 1)[1]


def test_insert_chalk_id_is_stable(chalk: Chalk, layout: Layout, tmp_data_dir: Path):
    """CHALK_ID derives from the input image, so re-chalking keeps it"""
    insert(chalk, layout.path, tmp_data_dir / "out1")
    insert(chalk, layout.path, tmp_data_dir / "out2")
    _, mark1 = Layout(tmp_data_dir / "out1").chalk_json()
    _, mark2 = Layout(tmp_data_dir / "out2").chalk_json()
    assert mark1["CHALK_ID"] == mark2["CHALK_ID"]


def test_insert_labels_and_env(chalk: Chalk, tmp_data_dir: Path):
    layout = Layout(tmp_data_dir / "in").write(
        Image(
            platform=HOST_PLATFORM,
            env=["PATH=/bin", "FOO=old"],
            labels={"keep": "me"},
        )
    )
    config = tmp_data_dir / "labels.c4m"
    config.write_text(
        'docker.custom_labels: {"hello-world": "hi", "blank": " ", '
        '"quoted": "\\"q\\""}\n'
        'docker.additional_env_vars: {"FOO": "new", "BAR": "baz", '
        '"QUOTED": "\\"bar\\"", "BLANK": ""}\n'
    )
    result = insert(chalk, layout.path, tmp_data_dir / "out", config=config)
    image_config = Layout(tmp_data_dir / "out").config()["config"]

    assert image_config["Labels"]["keep"] == "me"
    assert image_config["Labels"]["run.crashoverride.hello-world"] == "hi"
    env = image_config["Env"]
    assert "PATH=/bin" in env
    assert "FOO=new" in env and "FOO=old" not in env
    assert "BAR=baz" in env
    # same value rules as a docker build: blank values are skipped and
    # explicitly quoted values lose their quotes
    labels = image_config["Labels"]
    assert "run.crashoverride.blank" not in labels
    assert labels["run.crashoverride.quoted"] == "q"
    assert "QUOTED=bar" in env
    assert not any(e.startswith("BLANK=") for e in env)
    assert result.mark.has(DOCKER_CHALK_ADDED_LABELS={"hello-world": "hi"})


def test_insert_git_labels(chalk: Chalk, layout: Layout, tmp_data_dir: Path):
    """git metadata from --context lands in both the mark and the labels"""
    repo = tmp_data_dir / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo)]
    assert run([*git, "init", "-q", "-b", "main"])
    (repo / "README").write_text("hi\n")
    assert run([*git, "add", "README"])
    assert run(
        [
            *git,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ]
    )
    commit = run([*git, "rev-parse", "HEAD"]).text.strip()

    insert(chalk, layout.path, tmp_data_dir / "out", f"--context={repo}")
    out = Layout(tmp_data_dir / "out")
    _, mark = out.chalk_json()
    labels = out.config()["config"]["Labels"]

    assert mark["COMMIT_ID"] == commit
    assert labels["run.crashoverride.commit-id"] == commit
    assert labels["run.crashoverride.branch"] == mark["BRANCH"] == "main"


def test_insert_reproducible(chalk: Chalk, layout: Layout, tmp_data_dir: Path):
    digests = []
    for i in range(2):
        digest = tmp_data_dir / f"digest{i}.txt"
        insert(
            chalk,
            layout.path,
            tmp_data_dir / f"out{i}",
            "--mark-template=reproducable",
            f"--digest-output={digest}",
        )
        digests.append(digest.read_text().strip())
    assert digests[0] == digests[1]
    _, mark = Layout(tmp_data_dir / "out0").chalk_json()
    assert "DATETIME_WHEN_CHALKED" not in mark
    assert "TIMESTAMP_WHEN_CHALKED" not in mark


def test_insert_wrap_entrypoint(chalk: Chalk, layout: Layout, tmp_data_dir: Path):
    result = insert(
        chalk,
        layout.path,
        tmp_data_dir / "out",
        "--wrap-entrypoint",
        f"--chalk-binary={chalk.binary}",
    )
    out = Layout(tmp_data_dir / "out")
    manifest = out.manifest()
    config = out.config()

    assert config["config"]["Entrypoint"] == [
        "/chalk",
        "exec",
        "--exec-command-name",
        "/bin/cat",
        "--",
    ]
    assert config["config"]["Cmd"] == ["/hello.txt"]

    # binary layer, then the mark layer last so extraction still finds it
    assert len(manifest["layers"]) == 3
    binary = out.layer_files(manifest["layers"][1])
    info, data = binary["chalk"]
    assert info.mode == 0o755
    assert sha256(data) == sha256(chalk.binary.read_bytes())
    assert list(out.layer_files(manifest["layers"][2])) == ["chalk.json"]
    assert result.mark.has(_IMAGE_ENTRYPOINT=config["config"]["Entrypoint"])


def test_insert_wrap_wrong_platform(chalk: Chalk, tmp_data_dir: Path):
    other = "arm64" if HOST_ARCH == "amd64" else "amd64"
    layout = Layout(tmp_data_dir / "in").write(
        Image(platform=Platform(architecture=other))
    )
    insert(
        chalk,
        layout.path,
        tmp_data_dir / "out",
        "--wrap-entrypoint",
        f"--chalk-binary={chalk.binary}",
        expected_success=False,
    )
    assert not (tmp_data_dir / "out" / "index.json").exists()


def test_insert_multi_platform(chalk: Chalk, tmp_data_dir: Path):
    amd = Image(platform=Platform(architecture="amd64"))
    arm = Image(platform=Platform(architecture="arm64", variant="v8"))
    layout = Layout(tmp_data_dir / "in").write(amd, arm)
    amd_descriptor, arm_descriptor = layout.descriptors

    # ambiguous without --platform
    insert(chalk, layout.path, tmp_data_dir / "none", expected_success=False)
    assert not (tmp_data_dir / "none" / "index.json").exists()

    result = insert(
        chalk, layout.path, tmp_data_dir / "arm", "--platform=linux/arm64/v8"
    )
    out = Layout(tmp_data_dir / "arm")
    assert out.descriptor["platform"] == arm.platform.asdict()
    assert out.manifest()["layers"][:-1] == layout.manifest(arm_descriptor)["layers"]
    assert result.mark.has(
        HASH=arm_descriptor["digest"].split(":", 1)[1],
        # v8 is the default arm64 variant and is normalized away
        DOCKER_PLATFORM="linux/arm64",
    )


def test_insert_already_chalked(chalk: Chalk, layout: Layout, tmp_data_dir: Path):
    """chalking a chalked image shadows the old mark with a new layer"""
    insert(chalk, layout.path, tmp_data_dir / "once")
    insert(chalk, tmp_data_dir / "once", tmp_data_dir / "twice")
    once = Layout(tmp_data_dir / "once")
    twice = Layout(tmp_data_dir / "twice")
    assert twice.manifest()["layers"][:-1] == once.manifest()["layers"]
    _, mark = twice.chalk_json()
    assert mark["HASH"] == once.descriptor["digest"].split(":", 1)[1]


@pytest.mark.parametrize(
    "problem",
    ["missing_layout", "non_empty_output", "corrupt_blob", "bad_platform"],
)
def test_insert_errors(chalk: Chalk, layout: Layout, tmp_data_dir: Path, problem: str):
    output = tmp_data_dir / "out"
    args = []
    source = layout.path
    if problem == "missing_layout":
        source = tmp_data_dir / "does-not-exist"
    elif problem == "non_empty_output":
        output.mkdir()
        (output / "keep").write_text("do not clobber")
    elif problem == "corrupt_blob":
        # layer blobs are linked through as-is; config and manifest are read
        # and so verified against their digests
        blob = layout.manifest()["config"]["digest"].split(":", 1)[1]
        (layout.path / "blobs" / "sha256" / blob).write_bytes(b"corrupt")
    elif problem == "bad_platform":
        args = ["--platform=windows/s390x"]

    insert(chalk, source, output, *args, expected_success=False)
    if problem == "non_empty_output":
        assert sorted(p.name for p in output.iterdir()) == ["keep"]
    else:
        assert not (output / "index.json").exists()


def test_insert_symlinked_blobs(chalk: Chalk, layout: Layout, tmp_data_dir: Path):
    """rules_oci layouts may symlink blobs; the output must hold real files"""
    blobs = layout.path / "blobs" / "sha256"
    store = tmp_data_dir / "store"
    store.mkdir()
    for blob in list(blobs.iterdir()):
        target = store / blob.name
        shutil.move(blob, target)
        blob.symlink_to(target)

    insert(chalk, layout.path, tmp_data_dir / "out")
    for blob in (tmp_data_dir / "out" / "blobs" / "sha256").iterdir():
        assert not blob.is_symlink()
    shutil.rmtree(store)
    # still readable with the originals gone
    Layout(tmp_data_dir / "out").config()


# --------------------------------------------------------------------------
# attest (and extract of what insert produced)
# --------------------------------------------------------------------------


def push_chalked(
    chalk: Chalk, tmp_data_dir: Path, name: str, image: Optional[Image] = None
) -> tuple[str, dict]:
    layout = Layout(tmp_data_dir / f"in-{name}").write(
        image or Image(platform=HOST_PLATFORM)
    )
    output = tmp_data_dir / f"out-{name}"
    insert(chalk, layout.path, output)
    _, mark = Layout(output).chalk_json()
    return crane_push(output, f"{REGISTRY}/{name}"), mark


def test_extract_from_registry(chalk: Chalk, tmp_data_dir: Path, random_hex: str):
    """a chalked layout pushed by a third-party tool reads back as chalked"""
    reference, mark = push_chalked(chalk, tmp_data_dir, f"oci_extract_{random_hex}")
    extract = chalk.extract(reference)
    assert extract.mark.has(
        CHALK_ID=mark["CHALK_ID"],
        METADATA_ID=mark["METADATA_ID"],
        _VALIDATED_METADATA=True,
        _OP_ARTIFACT_TYPE="Docker Image",
    )


def test_extract_forged_mark(chalk: Chalk, tmp_data_dir: Path, random_hex: str):
    """editing chalk.json without recomputing METADATA_ID is detected"""
    name = f"oci_forged_{random_hex}"
    layout = Layout(tmp_data_dir / "in").write(Image(platform=HOST_PLATFORM))
    insert(chalk, layout.path, tmp_data_dir / "genuine")
    _, mark = Layout(tmp_data_dir / "genuine").chalk_json()
    mark["HASH"] = "0" * 64

    forged = Layout(tmp_data_dir / "forged").write(
        Image(
            platform=HOST_PLATFORM,
            layers=[
                {"hello.txt": b"hello\n"},
                {"chalk.json": json.dumps(mark).encode()},
            ],
            created_by=["COPY hello.txt /", "COPY chalk.json /chalk.json"],
        )
    )
    reference = crane_push(forged.path, f"{REGISTRY}/{name}")
    extract = chalk.extract(reference, ignore_errors=True)
    assert extract.mark.has(
        CHALK_ID=mark["CHALK_ID"],
        _VALIDATED_METADATA=False,
    )
    assert any("METADATA_ID" in e for e in extract.errors)


def test_attest(chalk_copy: Chalk, tmp_data_dir: Path, random_hex: str, cosign: Cosign):
    chalk_copy.setup(cosign=cosign)
    reference, mark = push_chalked(chalk_copy, tmp_data_dir, f"oci_attest_{random_hex}")

    result = attest(chalk_copy, reference)
    assert result.report.has(_OPERATION="push")
    assert result.mark.has(
        CHALK_ID=mark["CHALK_ID"],
        METADATA_ID=mark["METADATA_ID"],
        INJECTOR_PUBLIC_KEY=cosign.public,
        _SIGNATURES=ANY,
    )

    # the attestation verifies with the cosign-generated public key
    assert cosign.verify(reference)

    # and chalk itself validates it when extracting
    extract = chalk_copy.extract(reference)
    assert extract.mark.has(
        _VALIDATED_METADATA=True,
        _VALIDATED_SIGNATURE=True,
    )

    # attesting again finds the existing attestation and still succeeds
    again = attest(chalk_copy, reference)
    assert again.report.has(_OPERATION="push")


def test_attest_multi_platform(
    chalk_copy: Chalk, tmp_data_dir: Path, random_hex: str, cosign: Cosign
):
    chalk_copy.setup(cosign=cosign)
    name = f"oci_attest_multi_{random_hex}"
    refs = []
    marks = []
    for arch in ["amd64", "arm64"]:
        ref, mark = push_chalked(
            chalk_copy,
            tmp_data_dir,
            f"{name}_{arch}",
            Image(platform=Platform(architecture=arch)),
        )
        refs.append(ref)
        marks.append(mark)
    index_tag = f"{REGISTRY}/{name}:multi"
    assert run(
        [
            "crane",
            "index",
            "append",
            "--insecure",
            *[a for r in refs for a in ["-m", r]],
            "-t",
            index_tag,
        ]
    )
    index_digest = run(["crane", "digest", "--insecure", index_tag]).text.strip()
    reference = f"{REGISTRY}/{name}@{index_digest}"

    result = attest(chalk_copy, reference)
    assert {m["CHALK_ID"] for m in result.marks} == {m["CHALK_ID"] for m in marks}

    # --platform narrows to one image
    single = attest(chalk_copy, reference, "--platform=linux/arm64")
    assert [m["CHALK_ID"] for m in single.marks] == [marks[1]["CHALK_ID"]]


def test_attest_unchalked(
    chalk_copy: Chalk, tmp_data_dir: Path, random_hex: str, cosign: Cosign
):
    chalk_copy.setup(cosign=cosign)
    layout = Layout(tmp_data_dir / "in").write(Image(platform=HOST_PLATFORM))
    reference = crane_push(layout.path, f"{REGISTRY}/oci_unchalked_{random_hex}")
    attest(chalk_copy, reference, expected_success=False)


def test_attest_get_key_provider(
    chalk_copy: Chalk, tmp_data_dir: Path, random_hex: str, server_http: str
):
    """
    attest gets the key password from the configured key provider, as docker
    does: with the `get` provider (CrashOverride's setup action with
    `connect`), there is no CHALK_PASSWORD, and a wrong one is ignored
    """
    env = {"CHALK_GET_URL": f"{server_http}/cosign"}
    chalk_copy.load(CONFIGS / "attestation" / "get.c4m", replace=False)
    setup = chalk_copy.setup(env=env)
    reference, mark = push_chalked(chalk_copy, tmp_data_dir, f"oci_get_{random_hex}")
    assert mark["INJECTOR_PUBLIC_KEY"] == setup["$CHALK_PUBLIC_KEY"]

    result = attest(chalk_copy, reference, env={**env, "CHALK_PASSWORD": "wrong"})
    assert result.mark.has(
        CHALK_ID=mark["CHALK_ID"],
        INJECTOR_PUBLIC_KEY=setup["$CHALK_PUBLIC_KEY"],
        _SIGNATURES=ANY,
    )

    extract = chalk_copy.extract(reference, env=env)
    assert extract.mark.has(_VALIDATED_METADATA=True, _VALIDATED_SIGNATURE=True)


def test_attest_without_key(chalk: Chalk, tmp_data_dir: Path, random_hex: str):
    """without a signing key nothing can be attested; that is an error"""
    reference, _ = push_chalked(chalk, tmp_data_dir, f"oci_nokey_{random_hex}")
    attest(chalk, reference, expected_success=False)


@pytest.mark.parametrize(
    "params, message",
    [
        (["oci", "insert"], "--layout is required"),
        (["oci", "insert", "--layout=in"], "--output is required"),
        (["oci", "attest"], "--image is required"),
    ],
)
def test_required_flags(chalk: Chalk, tmp_data_dir: Path, params, message):
    """with no oci flags at all, the oci config section does not exist yet"""
    result = chalk.run(
        params=params,
        expected_success=False,
        expecting_report=False,
    )
    assert any(message in e for e in result.errors), result.errors


def signed_mark(result: ChalkProgram) -> dict:
    """the mark inside the DSSE statement chalk reports it signed"""
    (dsse,) = result.mark["_SIGNATURES"]
    statement = json.loads(base64.b64decode(dsse["payload"]))
    return statement["predicate"]["attributes"][0]["evidence"]


def registry_put_blob(repository: str, data: bytes) -> dict:
    """push a blob to the plain-HTTP test registry"""
    base = f"http://{REGISTRY}"
    response = requests.post(f"{base}/v2/{repository}/blobs/uploads/")
    response.raise_for_status()
    location = response.headers["Location"]
    if location.startswith("/"):
        location = base + location
    digest = sha256(data)
    separator = "&" if "?" in location else "?"
    response = requests.put(
        f"{location}{separator}digest={digest}",
        data=data,
        headers={"Content-Type": "application/octet-stream"},
    )
    response.raise_for_status()
    return {"digest": digest, "size": len(data)}


def registry_put_manifest(repository: str, reference: str, manifest: dict) -> dict:
    data = json.dumps(manifest).encode()
    response = requests.put(
        f"http://{REGISTRY}/v2/{repository}/manifests/{reference}",
        data=data,
        headers={"Content-Type": manifest["mediaType"]},
    )
    response.raise_for_status()
    return {
        "mediaType": manifest["mediaType"],
        "digest": sha256(data),
        "size": len(data),
    }


def plant_attestation(template: str, victim: Layout, repository: str, evidence: dict):
    """
    Push an attestation for the image in `victim` (pushed to `repository`)
    claiming `evidence` as its chalk mark, without a valid signature: what
    anyone who can push to the repository can do. It is made from the real
    attestation of `template` (pushed and attested), with the statement
    retargeted and its mark replaced, so its signature no longer verifies.
    """
    template_repo, template_digest = template.split("@")
    tag_of = lambda digest: digest.replace(":", "-")  # noqa: E731
    index = json.loads(
        run(
            [
                "crane",
                "manifest",
                "--insecure",
                f"{template_repo}:{tag_of(template_digest)}",
            ]
        ).text
    )
    attestation = json.loads(
        run(
            [
                "crane",
                "manifest",
                "--insecure",
                f"{template_repo}@{index['manifests'][-1]['digest']}",
            ]
        ).text
    )
    bundle = json.loads(
        run(
            [
                "crane",
                "blob",
                "--insecure",
                f"{template_repo}@{attestation['layers'][0]['digest']}",
            ]
        ).text
    )

    descriptor = victim.descriptor
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    subject = statement["subject"][0]
    subject["name"] = repository
    subject["digest"]["sha256"] = descriptor["digest"].split(":", 1)[1]
    subject["config.digest"]["sha256"] = victim.manifest()["config"]["digest"].split(
        ":", 1
    )[1]
    statement["predicate"]["attributes"][0]["evidence"] = evidence
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(
        json.dumps(statement).encode()
    ).decode()

    repo = repository.split("/", 1)[1]
    layer = registry_put_blob(repo, json.dumps(bundle).encode())
    config = registry_put_blob(
        repo, base64.b64decode(attestation["config"].get("data", "")) or b"{}"
    )
    attestation["layers"][0].update(layer)
    attestation["config"].update(config)
    attestation["subject"] = {
        "mediaType": descriptor["mediaType"],
        "digest": descriptor["digest"],
        "size": descriptor["size"],
    }
    planted = registry_put_manifest(
        repo, sha256(json.dumps(attestation).encode()), attestation
    )
    planted["artifactType"] = attestation.get("artifactType", "")
    index["manifests"] = [{**index["manifests"][-1], **planted}]
    registry_put_manifest(repo, tag_of(descriptor["digest"]), index)


def test_attest_signs_layer_mark_not_referrer(
    chalk_copy: Chalk, tmp_data_dir: Path, random_hex: str, cosign: Cosign
):
    """
    an unverified referrer claiming another mark for this image must not be
    taken as this image's mark, or as proof that it is already attested
    """
    chalk_copy.setup(cosign=cosign)
    template, other_mark = push_chalked(
        chalk_copy, tmp_data_dir, f"oci_planted_src_{random_hex}"
    )
    attest(chalk_copy, template)

    name = f"oci_planted_{random_hex}"
    victim, victim_mark = push_chalked(
        chalk_copy,
        tmp_data_dir,
        name,
        Image(platform=HOST_PLATFORM, layers=[{"other.txt": b"other\n"}]),
    )
    assert victim_mark["METADATA_ID"] != other_mark["METADATA_ID"]
    plant_attestation(
        template, Layout(tmp_data_dir / f"out-{name}"), f"{REGISTRY}/{name}", other_mark
    )

    result = attest(chalk_copy, victim)
    assert result.mark.has(
        CHALK_ID=victim_mark["CHALK_ID"],
        METADATA_ID=victim_mark["METADATA_ID"],
    )
    assert signed_mark(result)["METADATA_ID"] == victim_mark["METADATA_ID"]


def test_attest_rejects_inconsistent_mark(
    chalk_copy: Chalk, tmp_data_dir: Path, random_hex: str, cosign: Cosign
):
    """a mark edited without recomputing METADATA_ID is not signed"""
    chalk_copy.setup(cosign=cosign)
    layout = Layout(tmp_data_dir / "in").write(Image(platform=HOST_PLATFORM))
    insert(chalk_copy, layout.path, tmp_data_dir / "genuine")
    _, mark = Layout(tmp_data_dir / "genuine").chalk_json()
    mark["HASH"] = "0" * 64
    forged = Layout(tmp_data_dir / "forged").write(
        Image(
            platform=HOST_PLATFORM,
            layers=[
                {"hello.txt": b"hello\n"},
                {"chalk.json": json.dumps(mark).encode()},
            ],
            created_by=["COPY hello.txt /", "COPY chalk.json /chalk.json"],
        )
    )
    reference = crane_push(forged.path, f"{REGISTRY}/oci_inconsistent_{random_hex}")
    result = attest(chalk_copy, reference, expected_success=False)
    assert any("not internally consistent" in e for e in result.errors), result.errors


def test_attest_requires_matching_key(
    chalk: Chalk,
    chalk_copy: Chalk,
    tmp_data_dir: Path,
    random_hex: str,
    cosign: Cosign,
):
    """
    `chalk extract` verifies with the mark's INJECTOR_PUBLIC_KEY, so signing
    with any other key would produce an attestation nobody can verify
    """
    chalk_copy.setup(cosign=cosign)

    # inserted by a chalk without a key: the mark names no key at all
    unkeyed, mark = push_chalked(chalk, tmp_data_dir, f"oci_unkeyed_{random_hex}")
    assert "INJECTOR_PUBLIC_KEY" not in mark
    result = attest(chalk_copy, unkeyed, expected_success=False)
    assert any("no INJECTOR_PUBLIC_KEY" in e for e in result.errors), result.errors

    # inserted by a chalk with another key
    shutil.copy(chalk.binary, tmp_data_dir / "chalk-other")
    other = Chalk(binary=tmp_data_dir / "chalk-other")
    other.setup(cosign=Cosign())
    rekeyed, mark = push_chalked(other, tmp_data_dir, f"oci_rekeyed_{random_hex}")
    assert mark["INJECTOR_PUBLIC_KEY"] != cosign.public
    result = attest(chalk_copy, rekeyed, expected_success=False)
    assert any("different public key" in e for e in result.errors), result.errors


def test_attest_index_without_descriptor_platforms(
    chalk_copy: Chalk, tmp_data_dir: Path, random_hex: str, cosign: Cosign
):
    """`platform` is optional on index descriptors; the config supplies it"""
    chalk_copy.setup(cosign=cosign)
    layout = Layout(tmp_data_dir / "in").write(Image(platform=HOST_PLATFORM))
    output = tmp_data_dir / "out"
    insert(chalk_copy, layout.path, output)
    index = Layout(output).index
    for descriptor in index["manifests"]:
        descriptor.pop("platform")
    (output / "index.json").write_text(json.dumps(index))

    tag = f"{REGISTRY}/oci_noplatform_{random_hex}:latest"
    assert run(["crane", "push", "--insecure", "--index", str(output), tag])
    digest = run(["crane", "digest", "--insecure", tag]).text.strip()
    reference = tag.rsplit(":", 1)[0] + "@" + digest

    result = attest(chalk_copy, reference)
    assert result.mark.has(DOCKER_PLATFORM=str(HOST_PLATFORM))


@pytest.mark.parametrize("command", ["insert", "attest"])
def test_failure_report_exit_code(
    chalk: Chalk, tmp_data_dir: Path, random_hex: str, command: str
):
    """the report of a failed run records the failing exit code"""
    if command == "insert":
        params = ["oci", "insert", "--layout=missing", "--output=out"]
    else:
        layout = Layout(tmp_data_dir / "in").write(Image(platform=HOST_PLATFORM))
        reference = crane_push(layout.path, f"{REGISTRY}/oci_exit_{random_hex}")
        params = ["oci", "attest", f"--image={reference}"]
    result = chalk.run(
        params=params,
        expected_success=False,
        expecting_report=False,
        ignore_errors=True,
    )
    assert result.first_report.has(_OP_EXIT_CODE=1)
