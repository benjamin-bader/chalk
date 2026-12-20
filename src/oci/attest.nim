##
## Copyright (c) 2026, Crash Override, Inc.
##
## This file is part of Chalk
## (see https://crashoverride.com/docs/chalk)
##

## `chalk oci attest`: sign an already-published chalked image.
##
## `chalk docker build --push` / `chalk docker push` sign as a side effect of
## pushing. When something else pushes (rules_oci's oci_push, crane, skopeo),
## this command does that half on its own: it reads /chalk.json back out of
## the published image's last layer, then pushes the same in-toto/DSSE
## sigstore bundle referrer docker flows push (signBySigStore in
## src/attestation_api.nim).
##
## Registry access is HTTP only and reads credentials from auth files; it
## never shells out to docker.
##
## What gets signed is only ever the mark in the image's own last layer, and
## only if it is internally consistent (METADATA_ID) and names the signing
## key (INJECTOR_PUBLIC_KEY), since that is the key `chalk extract` later
## verifies the attestation with.

import std/[
  options,
  os,
  strutils,
]
import ".."/[
  attestation_api,
  chalkjson,
  collect,
  config,
  normalize,
  plugin_api,
  run_management,
  types,
  utils/json,
]
import "../docker"/[
  collect,
  ids,
  manifest,
  registry,
]

proc ociAuthFiles(authfile: string): seq[string] =
  ## Same places crane / go-containerregistry and podman look, most specific
  ## first. Only static `auths` entries are understood (no credential helpers).
  if authfile != "":
    result.add(authfile)
  let registryAuthFile = getEnv("REGISTRY_AUTH_FILE")
  if registryAuthFile != "":
    result.add(registryAuthFile)
  let dockerConfig = getEnv("DOCKER_CONFIG")
  if dockerConfig != "":
    result.add(dockerConfig / "config.json")
  result.add(getHomeDir() / ".docker" / "config.json")

proc isAttestationManifest(item: DockerManifest): bool =
  ## buildx stores provenance/SBOM manifests next to images in an index
  return (
    item.annotations != nil and
    item.annotations{"vnd.docker.reference.type"}.getStr() == "attestation-manifest"
  )

proc platformsOf(reference: DockerImage, requested: DockerPlatform): seq[DockerPlatform] =
  let top = fetchManifest(reference, fetchConfig = true)
  case top.kind
  of DockerManifestType.list:
    for item in top.manifests:
      if item.isAttestationManifest():
        continue
      var platform = item.platform
      if not platform.isKnown():
        # `platform` is optional on index descriptors; the config has it
        try:
          platform = fetchImageManifest(item.asImage(), DockerPlatform(nil)).platform
        except:
          trace("oci: skipping " & $item.asImage() & ": " & getCurrentExceptionMsg())
          continue
        if not platform.isKnown():
          continue
      if requested.isKnown() and platform != requested:
        continue
      if platform notin result:
        result.add(platform)
  of DockerManifestType.image:
    if requested.isKnown() and top.platform != requested:
      raise newException(ValueError,
        $reference & " is " & $top.platform & ", not " & $requested)
    result.add(top.platform)
  else:
    raise newException(ValueError, $reference & " is not an image or image index")
  if len(result) == 0:
    raise newException(ValueError, "no image for " & $requested & " in " & $reference)

proc extractLayerMark(chalk: ChalkObj, reference: DockerImage) =
  ## Read /chalk.json from the image's last layer in the registry, and nothing
  ## else: attestations attached to the image are never the source (anyone who
  ## can push to the repository can add one) and docker is never run. The
  ## docker extract path (src/docker/extract.nim) tries those first.
  let
    manifest = fetchImageManifest(reference, chalk.platform)
    history  = manifest.config.json{"history"}
  if history == nil or history.kind != JArray or len(history) == 0:
    raise newException(ValueError, "the image config has no history")
  let createdBy = history[^1]{"created_by"}.getStr()
  if "COPY" notin createdBy or "/chalk.json" notin createdBy:
    raise newException(ValueError, "the last layer does not add /chalk.json")
  let mark = manifest.layers[^1].asImage().layerGetFileString(
    name   = "chalk.json",
    accept = manifest.mediaType,
  )
  if mark == "":
    raise newException(ValueError, "/chalk.json is empty")
  let extract = extractOneChalkJson(mark, $reference)
  chalk.collectedData.update(extract)
  chalk.extract    = extract
  chalk.cachedMark = mark
  chalk.marked     = true

proc isConsistent(mark: ChalkDict): bool =
  ## METADATA_ID / METADATA_HASH match the mark's contents; the same check
  ## validateMetaData (src/plugins/system.nim) makes on extract.
  if "CHALK_ID" notin mark or "METADATA_ID" notin mark:
    return false
  let computed = mark.normalizeChalk().sha256()
  if computed.idFormat() != unpack[string](mark["METADATA_ID"]):
    return false
  if "METADATA_HASH" in mark and computed.hex() != unpack[string](mark["METADATA_HASH"]):
    return false
  return true

proc signingPublicKey(): string =
  ## The public key this chalk binary signs with (`chalk setup`), or "".
  let key = selfChalkGetKey("$CHALK_PUBLIC_KEY")
  if key.isNone():
    return ""
  return unpack[string](key.get())

proc checkSignable(chalk: ChalkObj, label: string): bool =
  ## Refuse marks that must not be signed. Errors are logged.
  if not chalk.extract.isConsistent():
    error("oci: " & label & ": the chalk mark is not internally consistent " &
          "(METADATA_ID does not match its contents); refusing to sign it")
    return false
  let publicKey = signingPublicKey()
  if publicKey == "":
    error("oci: " & label & ": this chalk binary has no attestation key; run `chalk setup`")
    return false
  if "INJECTOR_PUBLIC_KEY" notin chalk.extract:
    error("oci: " & label & ": the chalk mark has no INJECTOR_PUBLIC_KEY, so its " &
          "attestation could never be verified. Insert with a chalk binary " &
          "that has been set up with the signing key (`chalk setup`).")
    return false
  if unpack[string](chalk.extract["INJECTOR_PUBLIC_KEY"]) != publicKey:
    error("oci: " & label & ": the chalk mark names a different public key " &
          "(INJECTOR_PUBLIC_KEY) than the one this chalk signs with; " &
          "`chalk extract` would not be able to verify the attestation")
    return false
  return true

proc signatureOf(chalk: ChalkObj): string =
  ## The signature pushed for `chalk` in this run, "" if none was pushed
  ## (for instance because a matching attestation already existed).
  if "_SIGNATURES" notin chalk.collectedData:
    return ""
  try:
    let dsses = parseJson(chalk.collectedData["_SIGNATURES"].boxToJson())
    for dsse in dsses.getElems():
      for sig in dsse{"signatures"}.getElems():
        return sig{"sig"}.getStr()
  except:
    discard
  return ""

proc isDiscoverable(chalk: ChalkObj, signature: string): bool =
  ## Read back the attestation just pushed. On registries without the
  ## referrers API it can only be found through the `sha256-<digest>` tag,
  ## whose push failures are logged but not reported back to us.
  for image in chalk.repos.manifests:
    try:
      for (dsse, _) in image.fetchDsseInTotoMark():
        for sig in dsse{"signatures"}.getElems():
          if sig{"sig"}.getStr() == signature:
            return true
    except:
      trace("oci: reading back attestations for " & $image & ": " &
            getCurrentExceptionMsg())
  return false

proc attestPlatform(reference: DockerImage, platform: DockerPlatform): ChalkObj =
  ## The attested chalk, or nil if it could not be attested (errors are
  ## logged).
  let
    label = $reference & " (" & $platform & ")"
    chalk = newChalk(
      name         = $reference,
      resourceType = {ResourceImage},
      codec        = getPluginByName("oci"),
      platform     = platform,
    )
  chalk.withErrorContext():
    # fills chalk.repos with the registry digests, which is what signing
    # attaches the attestation to, plus image metadata for the report
    chalk.collectImageManifest(reference)
    try:
      chalk.extractLayerMark(reference)
    except:
      error("oci: " & label & " has no chalk mark: " & getCurrentExceptionMsg())
      return nil
    forceChalkKeys(["DOCKER_PLATFORM"])
    chalk.addToAllChalks()
    chalk.collectedData["_OP_ARTIFACT_CONTEXT"] = pack("push")
    if not chalk.checkSignable(label):
      return nil
    chalk.collectChalkTimeArtifactInfo()
    # signs (attestation plugin) once chalk.repos is populated; skips the
    # push when an attestation by this key for this mark already exists
    chalk.collectRunTimeArtifactInfo()
    if not chalk.signed:
      error("oci: " & label & " was not signed. " &
            "Is a signing key set up (chalk setup), and can its password be " &
            "retrieved (CHALK_PASSWORD, or the configured attestation.key_provider)?")
      return nil
    info("oci: attested " & label)
    return chalk

proc ociAttest*(): int =
  let
    imageArg    = attrGetOpt[string]("oci.image").get("")
    authfile    = attrGetOpt[string]("oci.authfile").get("")
    platformArg = attrGetOpt[string]("oci.platform").get("")
  if imageArg == "":
    raise newException(ValueError, "--image is required")

  let
    reference = parseImage(imageArg, defaultTag = "").normalize()
    platform  =
      if platformArg == "": DockerPlatform(nil)
      else:                 parseDockerPlatform(platformArg)
  if reference.digest == "":
    warn("oci: " & imageArg & " is not pinned by digest; " &
         "the tag will be resolved now and may not be what was pushed")

  setFullCommandName("push")
  loadAttestation(forceLoad = true, withPrivateKey = true)
  initCollection()

  proc newAccess(): RegistryAccess =
    newAuthFilesRegistryAccess(ociAuthFiles(authfile))

  var
    failed = false
    pushed: seq[(ChalkObj, string)]
  withRegistryAccess(newAccess()):
    for p in platformsOf(reference, platform):
      try:
        let chalk = attestPlatform(reference, p)
        if chalk == nil:
          failed = true
        else:
          let signature = chalk.signatureOf()
          if signature != "":
            pushed.add((chalk, signature))
      except:
        error("oci: could not attest " & $reference & " (" & $p & "): " &
              getCurrentExceptionMsg())
        dumpExOnDebug()
        failed = true
    flushAttestationTags()
  # read back with a fresh client: the one above has cached what the
  # attestation lookups saw before anything was pushed
  withRegistryAccess(newAccess()):
    for (chalk, signature) in pushed:
      if not chalk.isDiscoverable(signature):
        error("oci: the attestation for " & chalk.name & " (" & $chalk.platform &
              ") was pushed but cannot be found on the registry; " &
              "see the errors above")
        failed = true
  return (if failed: 1 else: 0)
