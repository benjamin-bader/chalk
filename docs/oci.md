# Chalking OCI image layouts (`chalk oci`)

`chalk docker build` chalks an image by editing the Dockerfile before the
build: it appends `COPY /chalk.json`, `LABEL` and `ENV` instructions. Builders
that don't use a Dockerfile, such as Bazel's rules_oci, crane, ko and jib,
can't be wrapped that way. `chalk oci` chalks the image after it is built
instead, so it needs no Dockerfile and no container engine.

| Step | Command | Network | Key |
| --- | --- | --- | --- |
| Add the mark | `chalk oci insert` | none | none |
| Sign after push | `chalk oci attest` | registry | `chalk setup` key + its password |

## `chalk oci insert`

```sh
chalk oci insert \
  --layout  path/to/image          # OCI image layout: oci-layout, index.json, blobs/
  --output  path/to/image.chalked  # new layout; must not exist or must be empty
  [--platform linux/amd64]         # required if the layout holds several images
  [--tag registry.example.com/app:1.2.3 ...]   # recorded as DOCKER_TAGS
  [--context path/to/source ...]   # where to find git metadata; default: cwd
  [--mark-output mark.json]        # also write the inserted mark here
  [--digest-output digest.txt]     # write the new manifest digest (sha256:...)
  [--mark-template reproducable]   # see "Reproducibility"
  [--wrap-entrypoint --chalk-binary path/to/linux/chalk]
```

The output is the input image with these changes:

* **One new top layer.** It contains only `chalk.json` (mode 0444, owner 0:0,
  mtime 0), gzip-compressed with a matching `rootfs.diff_ids` entry. Its history
  entry is `COPY chalk.json /chalk.json # chalk oci insert`. Chalk identifies a
  marked image in a registry by this last layer and history entry, so
  `chalk extract` and `chalk oci attest` find the mark the same way they do
  for docker builds.
* **Labels and environment variables.** These are the same ones
  `chalk docker build` adds, driven by the same configuration:
  `docker.label_template`, `docker.label_prefix`, `docker.custom_labels` and
  `docker.additional_env_vars`. They go into the image config's `Labels` and
  `Env`.
* **Optional entrypoint wrapping.** `--wrap-entrypoint` adds the given chalk
  binary as `/chalk` in its own layer below the mark, and rewrites
  `Entrypoint` to `["/chalk","exec","--exec-command-name",…,"--",…]`. If the
  image has only `CMD`, the rewrite also needs `docker.wrap_cmd`. The binary
  must match the image platform.

Everything else is copied unchanged: other layers (hard-linked when possible),
the config, and the descriptor annotations. The new `index.json` points at the
one chalked image.

Unlike docker builds, `CHALK_ID` is derived from the input manifest digest,
which is also recorded as `HASH`. File chalking derives `CHALK_ID` from the
unchalked file hash the same way. As a result, the same input always gets the
same `CHALK_ID`, and the mark records exactly which image it was attached to.

The command reports as a `build` operation, and `_OP_ARTIFACT_TYPE` is
`Docker Image`.

### Reproducibility

The output digest depends only on the input layout and the mark. The default
mark template (`mark_default`) includes `TIMESTAMP_WHEN_CHALKED`,
`DATETIME_WHEN_CHALKED` and `CHALK_RAND`, so every run produces a new digest.
For build systems with caching, use a template without them. The built-in
`reproducable` template works, or define your own. CI keys such as `BUILD_ID`
vary between CI runs, so leave them out of the template if outputs must be
shared across runs.

### Multi-platform images

Chalk one platform image at a time, then assemble the index. With rules_oci,
that means chalking each `oci_image` before `oci_image_index`. A chalk mark
describes one platform (`DOCKER_PLATFORM` is part of `METADATA_ID`), as with
multi-platform docker builds.

## `chalk oci attest`

```sh
chalk oci attest \
  --image registry.example.com/app@sha256:<digest>  # image or image index
  [--platform linux/amd64]                          # default: every platform
  [--authfile path/to/config.json]
```

This reads `/chalk.json` from the published image's last layer. It then pushes
the attestation that `chalk docker push` pushes: an in-toto SCAI statement
carrying the mark, signed with the chalk key as a DSSE envelope in a sigstore
bundle, and attached as an OCI referrer of the image manifest. If the registry
has no referrers API, it falls back to the `sha256-<digest>` tag. Running it
again on an already-attested image finds the existing attestation and does
not push another. After pushing, it reads the attestation back from the
registry and fails if it cannot be found.

Attest always needs the private key, even for images that are already
attested. It signs with the key that `chalk setup` embedded in the chalk
binary, and gets the key's password the same way `chalk docker push` does,
from the configured `attestation.key_provider`: `CHALK_PASSWORD` for the
default `embed` provider, or the key service for the `get` provider (for
example, when chalk is set up by CrashOverride's GitHub action with
`connect: true`). Run attest with that same chalk binary.

Attest only signs a mark it can vouch for:

- The mark is always read from the image's last layer. Attestations already
  attached to the image are never used as its source, since anyone who can
  push to the repository can add one.
- The mark must be internally consistent: its `METADATA_ID` must match its
  contents.
- The mark's `INJECTOR_PUBLIC_KEY` must be the key attest signs with, because
  `chalk extract` verifies the attestation with that key. `chalk oci insert`
  records the key of the chalk binary that runs it, so **run insert with a
  chalk binary that has been set up with the signing key** (`chalk setup`).
  Insert itself only needs the public key, not the password.

Credentials come from `--authfile`, `REGISTRY_AUTH_FILE`,
`$DOCKER_CONFIG/config.json` and `~/.docker/config.json`, in that order. Only
static `auths` entries are supported; credential helpers (`credsStore`,
`credHelpers`) are not. Registries are reached over HTTPS; only `localhost`
registries are also tried over plain HTTP, the same rule chalk's podman
support uses. Registries with self-signed certificates are not supported.

The command exits non-zero if any selected image has no chalk mark or could
not be signed.

## With Bazel rules_oci

```starlark
oci_image(name = "image", ...)

genrule(
    name = "image_chalked",
    srcs = [":image"],
    outs = ["image_chalked"],   # use a TreeArtifact rule in practice
    cmd = "$(location //tools:chalk) oci insert --layout $(location :image) " +
          "--output $@ --mark-template reproducable",
    tools = ["//tools:chalk"],
)

oci_push(name = "push", image = ":image_chalked", repository = "...")
```

Then sign after the push, for example in the release pipeline:

```sh
bazel run //:push
chalk oci attest --image "registry.example.com/app@$(crane digest registry.example.com/app:tag)"
```

The sandbox has no `.git`, so git keys (COMMIT_ID, BRANCH, ORIGIN_URI, …)
come out empty unless `--context` points at the source checkout, which makes
the action non-hermetic. There is not yet a way to take them from Bazel's
workspace status (`--stamp`) instead.

## Limits

* Only directory layouts are read, not `oci-archive` tarballs or
  `docker save` output.
* Docker v2 and OCI media types are supported; the new layer uses the
  matching gzip layer type.
* A base image's chalk mark is not read from lower layers, so the
  `DOCKER_BASE_IMAGE*` keys are not set.
* Wrapping does not add docker's `ONBUILD` hook or `prep_postexec` step.
* Signing uses the same bundle format as `chalk docker push`. That bundle stores
  the public key where sigstore expects a certificate, so `cosign
  verify-attestation` cannot verify it. Use chalk to verify.
