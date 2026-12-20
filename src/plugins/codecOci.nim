##
## Copyright (c) 2026, Crash Override, Inc.
##
## This file is part of Chalk
## (see https://crashoverride.com/docs/chalk)
##

## Codec for images handled by `chalk oci`: OCI image layouts chalked offline
## (`oci insert`) and published images attested later (`oci attest`).
##
## It never scans the file system. Chalk objects are created directly by the
## oci command, which attaches an OciArtifactCache describing the image.

import ".."/[
  chalkjson,
  plugin_api,
  run_management,
  types,
]
import "../docker"/[
  ids,
]

type
  OciArtifactCache* = ref object of RootRef
    ## Manifest digest of the image as it was before chalk changed it. This is
    ## the "unchalked hash" of the artifact, so CHALK_ID and HASH are derived
    ## from it, exactly like they are derived from a file's unchalked hash.
    ## Deriving CHALK_ID from content (instead of randomly, like docker
    ## builds do) is what keeps a chalked layout reproducible.
    inputManifestDigest*: string
    ## Image config after chalking, for run-time reporting.
    config*:              JsonNode
    configDigest*:        string
    manifestDigest*:      string

proc ociCache(chalk: ChalkObj): OciArtifactCache =
  if chalk.cache != nil and chalk.cache of OciArtifactCache:
    return OciArtifactCache(chalk.cache)
  return nil

proc ociGetUnchalkedHash(self: Plugin, chalk: ChalkObj): Option[string] {.cdecl.} =
  let cache = chalk.ociCache()
  if cache == nil or cache.inputManifestDigest == "":
    return none(string)
  return some(cache.inputManifestDigest.extractDockerHash())

proc ociGetChalkId(self: Plugin, chalk: ChalkObj): string {.cdecl.} =
  if chalk.extract != nil and "CHALK_ID" in chalk.extract:
    return unpack[string](chalk.extract["CHALK_ID"])
  let hash = self.ociGetUnchalkedHash(chalk)
  if hash.isSome():
    return hash.get().idFormat()
  return dockerGenerateChalkId()

proc ociGetEndingHash(self: Plugin, chalk: ChalkObj): Option[string] {.cdecl.} =
  let cache = chalk.ociCache()
  if cache != nil and cache.configDigest != "":
    return some(cache.configDigest.extractDockerHash())
  if chalk.imageId != "":
    return some(chalk.imageId.extractDockerHash())
  return none(string)

proc ociGetRunTimeArtifactInfo(self: Plugin, chalk: ChalkObj, ins: bool):
                              ChalkDict {.cdecl.} =
  result = ChalkDict()
  result.setIfNeeded("_OP_ARTIFACT_TYPE", artTypeDockerImage)
  result.setIfNeeded("_CURRENT_HASH",     chalk.callGetEndingHash())
  let cache = chalk.ociCache()
  if cache == nil or cache.config == nil:
    return
  let
    config = cache.config
    inner  = config{"config"}
  result.setIfNeeded("_IMAGE_CONFIG_DIGEST", cache.configDigest.extractDockerHash())
  result.setIfNeeded("_IMAGE_OS",            config{"os"}.getStr())
  result.setIfNeeded("_IMAGE_ARCHITECTURE",  config{"architecture"}.getStr())
  result.setIfNeeded("_IMAGE_VARIANT",       config{"variant"}.getStr())
  if inner != nil and inner.kind == JObject:
    result.setIfNeeded("_IMAGE_USER",        inner{"User"}.getStr())
    result.setIfNeeded("_IMAGE_WORKINGDIR",  inner{"WorkingDir"}.getStr())
    for (field, key) in [("Entrypoint", "_IMAGE_ENTRYPOINT"),
                         ("Cmd",        "_IMAGE_CMD"),
                         ("Env",        "_IMAGE_ENV"),
                         ("Labels",     "_IMAGE_LABELS")]:
      let value = inner{field}
      if value != nil and value.kind != JNull:
        result.setIfNeeded(key, value.nimJsonToBox())

proc ociWrite(self: Plugin, chalk: ChalkObj, enc: Option[string]) {.cdecl.} =
  # the oci command writes the mark into the layout itself
  discard

proc loadCodecOci*() =
  newCodec("oci",
           rtArtCallback    = RunTimeArtifactCb(ociGetRunTimeArtifactInfo),
           getUnchalkedHash = UnchalkedHashCb(ociGetUnchalkedHash),
           getPrechalkingHash = PrechalkingHashCb(ociGetUnchalkedHash),
           getEndingHash    = EndingHashCb(ociGetEndingHash),
           getChalkId       = ChalkIdCb(ociGetChalkId),
           handleWrite      = HandleWriteCb(ociWrite),
           enabled          = true)
