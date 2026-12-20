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

import std/[
  options,
  os,
]
import ".."/[
  attestation_api,
  collect,
  config,
  plugin_api,
  run_management,
  types,
]
import "../docker"/[
  collect,
  extract,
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

proc platformsOf(reference: DockerImage, requested: DockerPlatform): seq[DockerPlatform] =
  let top = fetchManifest(reference, fetchConfig = true)
  case top.kind
  of DockerManifestType.list:
    for item in top.allImages().filterKnownPlatforms().all():
      if requested.isKnown() and item.platform != requested:
        continue
      if item.platform notin result:
        result.add(item.platform)
  of DockerManifestType.image:
    if requested.isKnown() and top.platform != requested:
      raise newException(ValueError,
        $reference & " is " & $top.platform & ", not " & $requested)
    result.add(top.platform)
  else:
    raise newException(ValueError, $reference & " is not an image or image index")
  if len(result) == 0:
    raise newException(ValueError, "no image for " & $requested & " in " & $reference)

proc attestPlatform(reference: DockerImage, platform: DockerPlatform): bool =
  let chalk = newChalk(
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
      chalk.extractImage()
    except:
      error("oci: " & $reference & " (" & $platform & ") has no chalk mark: " &
            getCurrentExceptionMsg())
      return false
    forceChalkKeys(["DOCKER_PLATFORM"])
    chalk.addToAllChalks()
    chalk.collectedData["_OP_ARTIFACT_CONTEXT"] = pack("push")
    chalk.collectChalkTimeArtifactInfo()
    # signs (attestation plugin) once chalk.repos is populated
    chalk.collectRunTimeArtifactInfo()
    if not chalk.signed:
      error("oci: " & $reference & " (" & $platform & ") was not signed. " &
            "Is a signing key set up (chalk setup) and CHALK_PASSWORD set?")
      return false
    info("oci: attested " & $reference & " (" & $platform & ")")
    return true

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

  var failed = false
  withRegistryAccess(newAuthFilesRegistryAccess(ociAuthFiles(authfile))):
    for p in platformsOf(reference, platform):
      try:
        if not attestPlatform(reference, p):
          failed = true
      except:
        error("oci: could not attest " & $reference & " (" & $p & "): " &
              getCurrentExceptionMsg())
        dumpExOnDebug()
        failed = true
    flushAttestationTags()
  collectRunTimeHostInfo()
  return (if failed: 1 else: 0)
