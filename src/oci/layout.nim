##
## Copyright (c) 2026, Crash Override, Inc.
##
## This file is part of Chalk
## (see https://crashoverride.com/docs/chalk)
##

## Reading, mutating and writing OCI image layouts on disk.
##
## An OCI image layout (https://github.com/opencontainers/image-spec/blob/main/image-layout.md)
## is a directory with an `oci-layout` marker, an `index.json` and a
## content-addressed `blobs/<alg>/<hex>` store. It is what rules_oci's
## `oci_image` produces, and what `crane`, `skopeo` and `oci_push` consume.
##
## Nothing here talks to a registry or a container engine. Everything is
## deterministic: given the same input layout and the same added files, the
## output layout is byte-for-byte identical, which is what lets a build system
## cache it.

import std/[
  os,
  re,
  strutils,
]
import pkg/[
  zippy,
]
import ".."/[
  types,
  utils/json,
  utils/strings,
]
import "../docker"/[
  ids,
]

const
  ociLayoutFile*        = "oci-layout"
  ociIndexFile*         = "index.json"
  ociLayoutVersion*     = "1.0.0"

  mtOciIndex*           = "application/vnd.oci.image.index.v1+json"
  mtOciManifest*        = "application/vnd.oci.image.manifest.v1+json"
  mtOciLayerGzip*       = "application/vnd.oci.image.layer.v1.tar+gzip"
  mtDockerList*         = "application/vnd.docker.distribution.manifest.list.v2+json"
  mtDockerManifest*     = "application/vnd.docker.distribution.manifest.v2+json"
  mtDockerLayerGzip*    = "application/vnd.docker.image.rootfs.diff.tar.gzip"

  ## `created_by` of the history entry for the layer holding the mark.
  ## Chalk recognizes a marked image from a registry by the LAST history
  ## entry mentioning both `COPY` and `/chalk.json` (see hasChalkLayer in
  ## src/docker/extract.nim), so this must keep both substrings.
  chalkMarkCreatedBy*   = "COPY chalk.json /chalk.json # chalk oci insert"
  chalkBinaryCreatedBy* = "COPY chalk /chalk # chalk oci insert"
  chalkHistoryComment*  = "chalk"

let digestRe = re"^sha256:[0-9a-f]{64}$"

type
  OciLayoutError* = object of ValueError

  OciTarEntry* = object
    name*: string
    data*: string
    mode*: int

  OciImage* = ref object
    ## One image manifest from a layout, plus its config, ready to be mutated.
    layoutPath*:       string
    descriptor*:       JsonNode ## descriptor that pointed at the manifest
    manifest*:         JsonNode
    config*:           JsonNode
    inputDigest*:      string   ## manifest digest before any mutation
    inputConfigDigest*: string
    platform*:         DockerPlatform
    newBlobs*:         seq[tuple[digest: string, data: string]]

  OciWritten* = object
    manifestDigest*: string
    manifestSize*:   int
    configDigest*:   string
    descriptor*:     JsonNode

proc layoutError(msg: string) {.noreturn.} =
  raise newException(OciLayoutError, msg)

proc digestOf*(data: string): string =
  return "sha256:" & data.sha256Hex()

proc validateDigest*(digest: string): string =
  ## Only sha256 is accepted; it is also what keeps a hostile index.json from
  ## naming a path outside of blobs/.
  if not digest.match(digestRe):
    layoutError("unsupported or malformed digest: " & digest)
  return digest

proc blobPath*(layout, digest: string): string =
  let (alg, hex) = validateDigest(digest).splitBy(":")
  return layout / "blobs" / alg / hex

proc readBlob*(layout, digest: string): string =
  let path = layout.blobPath(digest)
  if not fileExists(path):
    layoutError("blob " & digest & " is missing from " & layout)
  result = readFile(path)
  if digestOf(result) != digest:
    layoutError("blob " & digest & " in " & layout & " does not match its digest")

proc readJsonBlob(layout, digest: string): JsonNode =
  try:
    return parseJson(layout.readBlob(digest))
  except OciLayoutError:
    raise
  except:
    layoutError("blob " & digest & " is not valid JSON: " & getCurrentExceptionMsg())

proc mediaTypeOf(descriptor: JsonNode, document: JsonNode = nil): string =
  result = descriptor{"mediaType"}.getStr()
  if result == "" and document != nil:
    result = document{"mediaType"}.getStr()

proc isIndexType(mediaType: string): bool =
  return mediaType in [mtOciIndex, mtDockerList]

proc isManifestType(mediaType: string): bool =
  return mediaType in [mtOciManifest, mtDockerManifest]

proc isAttestationDescriptor(descriptor: JsonNode): bool =
  ## buildx stores provenance/SBOM manifests next to images in an index;
  ## they are not runnable images and must never be selected.
  let annotations = descriptor{"annotations"}
  if annotations != nil and
      annotations{"vnd.docker.reference.type"}.getStr() == "attestation-manifest":
    return true
  let platform = descriptor{"platform"}
  if platform != nil and
      platform{"os"}.getStr() == "unknown" and
      platform{"architecture"}.getStr() == "unknown":
    return true
  return false

proc platformOfConfig(config: JsonNode): DockerPlatform =
  return DockerPlatform(
    os:           config{"os"}.getStr(),
    architecture: config{"architecture"}.getStr(),
    variant:      config{"variant"}.getStr(),
  )

proc declaredPlatform(descriptor: JsonNode): DockerPlatform =
  ## The platform an index descriptor claims, if any. Same field names as a
  ## config; unknown when absent.
  let platform = descriptor{"platform"}
  if platform == nil or platform.kind != JObject:
    return DockerPlatform(nil)
  return platform.platformOfConfig()

proc collectManifestDescriptors(layout: string,
                                descriptors: JsonNode,
                                depth: int,
                                result: var seq[JsonNode]) =
  if depth > 4:
    layoutError("image index nesting is too deep in " & layout)
  for descriptor in descriptors.getElems():
    if descriptor.kind != JObject or descriptor.isAttestationDescriptor():
      continue
    let digest = descriptor{"digest"}.getStr()
    var mediaType = descriptor.mediaTypeOf()
    if mediaType == "":
      # mediaType is required on descriptors but tolerate tools that omit it
      mediaType = layout.readJsonBlob(digest).mediaTypeOf(newJObject())
    if mediaType.isIndexType():
      let nested = layout.readJsonBlob(digest)
      layout.collectManifestDescriptors(nested{"manifests"}, depth + 1, result)
    elif mediaType.isManifestType():
      result.add(descriptor)
    else:
      trace("oci: ignoring descriptor " & digest & " with media type " & mediaType)

proc loadOciImage*(layout: string, platform: DockerPlatform = nil): OciImage =
  ## Select exactly one image manifest from `layout`. Nested indexes are
  ## searched. `platform` disambiguates multi-platform layouts.
  if not dirExists(layout):
    layoutError(layout & " is not a directory")
  if not fileExists(layout / ociLayoutFile):
    layoutError(layout & " is not an OCI image layout (no " & ociLayoutFile & ")")
  let index =
    try:
      parseJson(readFile(layout / ociIndexFile))
    except:
      layoutError("could not read " & layout / ociIndexFile & ": " & getCurrentExceptionMsg())

  var descriptors: seq[JsonNode]
  layout.collectManifestDescriptors(index{"manifests"}, 0, descriptors)
  if len(descriptors) == 0:
    layoutError("no image manifest found in " & layout)

  proc load(descriptor: JsonNode): OciImage =
    let
      digest   = validateDigest(descriptor{"digest"}.getStr())
      manifest = layout.readJsonBlob(digest)
      cfgDesc  = manifest{"config"}
    if cfgDesc == nil or cfgDesc.kind != JObject:
      layoutError("manifest " & digest & " has no config descriptor")
    let
      configDigest = validateDigest(cfgDesc{"digest"}.getStr())
      config       = layout.readJsonBlob(configDigest)
    return OciImage(
      layoutPath:        layout,
      descriptor:        descriptor.copy(),
      manifest:          manifest,
      config:            config,
      inputDigest:       digest,
      inputConfigDigest: configDigest,
      platform:          config.platformOfConfig(),
    )

  proc select(descriptors: seq[JsonNode]): seq[OciImage] =
    for descriptor in descriptors:
      let image = load(descriptor)
      if platform.isKnown() and image.platform != platform:
        continue
      result.add(image)

  var candidates: seq[OciImage]
  if platform.isKnown():
    # Only read the blobs of images that claim the requested platform, so a
    # broken image for another platform does not get in the way. Descriptors
    # without a platform are always read. If nothing matches, fall back to
    # reading every config, as the descriptor platform can be wrong
    # (https://github.com/moby/buildkit/issues/6518).
    var likely: seq[JsonNode]
    for descriptor in descriptors:
      let declared = descriptor.declaredPlatform()
      if not declared.isKnown() or declared == platform:
        likely.add(descriptor)
    candidates = select(likely)
    if len(candidates) == 0 and len(likely) < len(descriptors):
      candidates = select(descriptors)
  else:
    candidates = select(descriptors)

  if len(candidates) == 0:
    layoutError("no image manifest for platform " & $platform & " in " & layout)
  if len(candidates) > 1:
    var found: seq[string]
    for c in candidates:
      found.add($c.platform)
    layoutError(layout & " has " & $len(candidates) & " images (" &
                found.join(", ") & "); select one with --platform")
  return candidates[0]

proc isDockerMediaTypes*(self: OciImage): bool =
  return self.descriptor.mediaTypeOf(self.manifest) == mtDockerManifest

proc layerMediaType*(self: OciImage): string =
  if self.isDockerMediaTypes(): mtDockerLayerGzip else: mtOciLayerGzip

proc lastHistoryCreatedBy*(self: OciImage): string =
  let history = self.config{"history"}
  if history == nil or history.kind != JArray or len(history) == 0:
    return ""
  return history[^1]{"created_by"}.getStr()

proc hasChalkMarkLayer*(self: OciImage): bool =
  let createdBy = self.lastHistoryCreatedBy()
  return "COPY" in createdBy and "/chalk.json" in createdBy

# ----------------------------------------------------------------------------
# tar

proc toOctalField(n: int64, width: int): string =
  ## NUL-terminated, zero-padded octal of width-1 digits
  result = toOct(n, width - 1) & "\0"

proc tarHeader(name: string, size: int64, mode: int): string =
  if len(name) > 100:
    layoutError("tar entry name too long: " & name)
  result = newString(512)
  for i in 0 ..< 512:
    result[i] = '\0'
  template put(offset: int, value: string) =
    for i, ch in value:
      result[offset + i] = ch
  put(0,   name)
  put(100, toOctalField(mode, 8))
  put(108, toOctalField(0, 8))    # uid
  put(116, toOctalField(0, 8))    # gid
  put(124, toOctalField(size, 12))
  put(136, toOctalField(0, 12))   # mtime: epoch, for reproducibility
  put(148, "        ")            # checksum placeholder (8 spaces)
  put(156, "0")                   # regular file
  put(257, "ustar\0")
  put(263, "00")
  var sum = 0
  for ch in result:
    sum += ord(ch)
  put(148, toOct(sum, 6) & "\0 ")

proc buildTar*(entries: openArray[OciTarEntry]): string =
  ## Minimal, deterministic ustar archive of regular files owned by 0:0.
  result = ""
  for entry in entries:
    result &= tarHeader(entry.name, len(entry.data), entry.mode)
    result &= entry.data
    let pad = (512 - (len(entry.data) mod 512)) mod 512
    result &= repeat('\0', pad)
  result &= repeat('\0', 1024)

# ----------------------------------------------------------------------------
# mutation

proc addBlob(self: OciImage, data: string): string =
  result = digestOf(data)
  for (digest, _) in self.newBlobs:
    if digest == result:
      return
  self.newBlobs.add((result, data))

proc ensureObject(node: JsonNode, key: string): JsonNode =
  result = node{key}
  if result == nil or result.kind != JObject:
    result = newJObject()
    node[key] = result

proc ensureArray(node: JsonNode, key: string): JsonNode =
  result = node{key}
  if result == nil or result.kind != JArray:
    result = newJArray()
    node[key] = result

proc appendLayer*(self: OciImage,
                  entries: openArray[OciTarEntry],
                  createdBy: string,
                  comment = chalkHistoryComment) =
  ## Append a gzip layer with `entries`, its diff_id and a history entry.
  let
    tarball    = buildTar(entries)
    compressed = compress(tarball, BestCompression, dfGzip)
    diffId     = digestOf(tarball)
    digest     = self.addBlob(compressed)
    layers     = self.manifest.ensureArray("layers")
    rootfs     = self.config.ensureObject("rootfs")
    diffIds    = rootfs.ensureArray("diff_ids")
    history    = self.config.ensureArray("history")

  if rootfs{"type"} == nil:
    rootfs["type"] = %"layers"

  # Every non-empty history entry corresponds to a layer, in order. When the
  # input under-reports history (some tools omit it entirely), pad it so the
  # entry appended below still lines up with the new layer.
  var nonEmpty = 0
  for item in history.getElems():
    if not item{"empty_layer"}.getBool(false):
      inc nonEmpty
  for _ in nonEmpty ..< len(layers):
    history.add(%*{"created_by": "", "comment": "chalk: history padded for existing layer"})

  layers.add(%*{
    "mediaType": self.layerMediaType(),
    "digest":    digest,
    "size":      len(compressed),
  })
  diffIds.add(%diffId)
  var entry = newJObject()
  # Reuse the image's own creation time so the output stays reproducible.
  let created = self.config{"created"}
  if created != nil and created.kind == JString:
    entry["created"] = created
  entry["created_by"] = %createdBy
  entry["comment"]    = %comment
  history.add(entry)

proc imageConfig(self: OciImage): JsonNode =
  return self.config.ensureObject("config")

proc mergeLabels*(self: OciImage, labels: openArray[(string, string)]) =
  if len(labels) == 0:
    return
  let target = self.imageConfig().ensureObject("Labels")
  for (k, v) in labels:
    target[k] = %v

proc mergeEnv*(self: OciImage, env: openArray[(string, string)]) =
  if len(env) == 0:
    return
  let current = self.imageConfig().ensureArray("Env")
  var updated = newJArray()
  var replaced: seq[string]
  for item in current.getElems():
    let (name, _) = item.getStr().splitBy("=")
    var hit = false
    for (k, v) in env:
      if k == name:
        updated.add(%(k & "=" & v))
        replaced.add(k)
        hit = true
        break
    if not hit:
      updated.add(item)
  for (k, v) in env:
    if k notin replaced:
      updated.add(%(k & "=" & v))
  self.imageConfig()["Env"] = updated

proc entrypoint*(self: OciImage): JsonNode =
  result = self.imageConfig(){"Entrypoint"}
  if result != nil and result.kind != JArray:
    result = nil

proc cmd*(self: OciImage): JsonNode =
  result = self.imageConfig(){"Cmd"}
  if result != nil and result.kind != JArray:
    result = nil

proc setEntrypoint*(self: OciImage, value: JsonNode) =
  self.imageConfig()["Entrypoint"] = value

# ----------------------------------------------------------------------------
# output

proc linkOrCopy(src, dst: string) =
  if fileExists(dst):
    return
  # Layouts made by build tools (rules_oci among them) may hold blobs as
  # symlinks. link(2) does not follow symlinks on Linux, and a relative one
  # would dangle in the output, so always link or copy the real file.
  let real = expandFilename(src)
  try:
    createHardlink(real, dst)
  except:
    copyFile(real, dst)

proc writeLayout*(self: OciImage, output: string): OciWritten =
  ## Write a new single-image OCI layout to `output`, which must not exist or
  ## be an empty directory. Blobs shared with the input are hard-linked when
  ## possible and copied otherwise.
  if dirExists(output):
    for _ in walkDir(output):
      layoutError(output & " already exists and is not empty")
  elif fileExists(output):
    layoutError(output & " already exists and is not a directory")

  let
    configData   = $self.config
    configDigest = self.addBlob(configData)
    cfgDesc      = self.manifest.ensureObject("config")
  cfgDesc["digest"] = %configDigest
  cfgDesc["size"]   = %len(configData)

  let
    manifestData   = $self.manifest
    manifestDigest = self.addBlob(manifestData)

  createDir(output / "blobs" / "sha256")
  writeFile(output / ociLayoutFile, $(%*{"imageLayoutVersion": ociLayoutVersion}))

  for layer in self.manifest{"layers"}.getElems():
    let digest = validateDigest(layer{"digest"}.getStr())
    var isNew = false
    for (d, _) in self.newBlobs:
      if d == digest:
        isNew = true
    if not isNew:
      linkOrCopy(self.layoutPath.blobPath(digest), output.blobPath(digest))
  for (digest, data) in self.newBlobs:
    writeFile(output.blobPath(digest), data)

  var descriptor = newJObject()
  descriptor["mediaType"] = %self.descriptor.mediaTypeOf(self.manifest)
  descriptor["digest"]    = %manifestDigest
  descriptor["size"]      = %len(manifestData)
  # keep everything the input descriptor says about the platform (os.version,
  # os.features, features, ...) and only take os/architecture/variant from
  # the config, which is what selected the image
  var platformJson = self.descriptor{"platform"}
  platformJson =
    if platformJson != nil and platformJson.kind == JObject: platformJson.copy()
    else:                                                     newJObject()
  if self.platform.isKnown():
    for k, v in self.platform.asJson():
      platformJson[k] = v
  if len(platformJson) > 0:
    descriptor["platform"] = platformJson
  let annotations = self.descriptor{"annotations"}
  if annotations != nil and annotations.kind == JObject and len(annotations) > 0:
    descriptor["annotations"] = annotations.copy()

  let index = %*{
    "schemaVersion": 2,
    "mediaType":     mtOciIndex,
    "manifests":     [descriptor],
  }
  writeFile(output / ociIndexFile, $index)

  return OciWritten(
    manifestDigest: manifestDigest,
    manifestSize:   len(manifestData),
    configDigest:   configDigest,
    descriptor:     descriptor,
  )
