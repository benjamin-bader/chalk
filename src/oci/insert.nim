##
## Copyright (c) 2026, Crash Override, Inc.
##
## This file is part of Chalk
## (see https://crashoverride.com/docs/chalk)
##

## `chalk oci insert`: chalk an OCI image layout without a container engine.
##
## This produces the same artifact `chalk docker build` does, but by editing
## the image after the fact instead of editing the Dockerfile before it:
##
##   * the chalk mark as /chalk.json (0444) in a new last layer, with a
##     `COPY ... /chalk.json` history entry so existing extraction finds it,
##   * `docker.custom_labels` and `docker.label_template` labels,
##   * `docker.additional_env_vars` environment variables,
##   * optionally /chalk plus an ENTRYPOINT that runs through `chalk exec`.
##
## The command only reads and writes local files. It never contacts a
## registry and never signs: signing needs the digest the image is published
## under, which is `chalk oci attest`'s job.

import std/[
  options,
  os,
  unicode,
]
import ".."/[
  chalkjson,
  collect,
  config,
  plugin_api,
  plugins/codecOci,
  run_management,
  types,
  utils/json,
]
import "../docker"/[
  ids,
  util,
]
import "../podman"/[
  chalk_platform,
]
import "."/[
  layout,
]

proc ociWrapEntrypoint(image: OciImage, chalkBinary: string): seq[string] =
  ## Add /chalk and route startup through `chalk exec`. Returns a description
  ## of what was changed, for DOCKER_CHALK_ADDED_TO_DOCKERFILE-style reporting.
  if not attrGet[bool]("exec.command_name_from_args"):
    raise newException(ValueError,
      "wrapping requires the exec.command_name_from_args config to be enabled")
  if chalkBinary == "":
    raise newException(ValueError, "--wrap-entrypoint requires --chalk-binary")
  if not fileExists(chalkBinary):
    raise newException(ValueError, "chalk binary not found: " & chalkBinary)

  let
    binaryPlatform = readChalkPlatform(chalkBinary)
    imagePlatform  = chalkPlatformOf(image.platform)
  if binaryPlatform.isNone():
    raise newException(ValueError, chalkBinary & " is not a linux/amd64 or linux/arm64 chalk binary")
  if imagePlatform.isNone() or imagePlatform.get() != binaryPlatform.get():
    raise newException(ValueError,
      chalkBinary & " is for " & $binaryPlatform.get() &
      " but the image is " & $image.platform)

  let
    entrypoint = image.entrypoint()
    cmd        = image.cmd()
  var wrapped: JsonNode
  if entrypoint != nil and len(entrypoint) > 0:
    if len(entrypoint) > 1 and entrypoint[0].getStr() == "/chalk" and
        entrypoint[1].getStr() == "exec":
      trace("oci: ENTRYPOINT is already wrapped by /chalk. skipping")
      return @[]
    wrapped = parseJson(formatChalkExec(entrypoint))
  elif cmd != nil and len(cmd) > 0:
    if not attrGet[bool]("docker.wrap_cmd"):
      raise newException(ValueError,
        "cannot wrap: the image has CMD but no ENTRYPOINT. " &
        "To wrap CMD enable the 'docker.wrap_cmd' config option")
    # an ENTRYPOINT of `chalk exec --` runs CMD; CMD stays as it is
    wrapped = parseJson(formatChalkExec())
  else:
    raise newException(ValueError, "cannot wrap: the image has no ENTRYPOINT or CMD")

  image.appendLayer(
    [OciTarEntry(name: "chalk", data: readFile(chalkBinary), mode: 0o755)],
    createdBy = chalkBinaryCreatedBy,
  )
  image.setEntrypoint(wrapped)
  info("oci: wrapped ENTRYPOINT with " & chalkBinary)
  return @["COPY chalk /chalk", "ENTRYPOINT " & $wrapped]

proc builtValue(v: string): Option[string] =
  ## The value a docker build ends up storing for a LABEL or ENV value that
  ## chalk writes into a Dockerfile (formatLabelValue in src/docker/util.nim):
  ## none for a blank value, which docker builds skip, and an explicitly
  ## double-quoted value without its quotes. Image configs are written
  ## directly here, so the Dockerfile parser's part is done by hand.
  if unicode.strip(v).len() == 0:
    return none(string)
  if v.startsWith('"') and v[^1] == '"':
    if len(v) < 2:
      return none(string)
    try:
      let parsed = parseJson(v)
      if parsed.kind == JString:
        return some(parsed.getStr())
    except:
      discard
    return some(v[1 ..^ 2])
  return some(v)

proc collectEnvVars(chalk: ChalkObj): seq[(string, string)] =
  ## Same rules as `docker build` (addEnvVars in src/docker/build.nim).
  for k, v in attrGet[TableRef[string, string]]("docker.additional_env_vars"):
    if not k.isValidEnvVarName():
      warn("oci: ENV var " & k & " NOT added. Environment vars may only have " &
           "Letters (which will be upper-cased), numbers, and underscores.")
      continue
    var value = v
    if v.startsWith("@"):
      try:
        value = chalk.getChalkKey(v[1..^1])
      except:
        warn("oci: ENV VAR " & k & " NOT added due to: " & getCurrentExceptionMsg())
        continue
    let built = builtValue(value)
    if built.isNone():
      trace("oci: ENV " & k & " skipped: empty value")
      continue
    result.add((k.toUpperAscii(), built.get()))

proc ociInsert*(): int =
  let
    layoutPath  = attrGetOpt[string]("oci.layout").get("")
    outputPath  = attrGetOpt[string]("oci.output").get("")
    platformArg = attrGetOpt[string]("oci.platform").get("")
    markOutput  = attrGetOpt[string]("oci.mark_output").get("")
    digestOut   = attrGetOpt[string]("oci.digest_output").get("")
    tags        = attrGetOpt[seq[string]]("oci.tags").get(@[])
    contexts    = attrGetOpt[seq[string]]("oci.context").get(@[])
    wrap        = attrGetOpt[bool]("oci.wrap_entrypoint").get(false)
    chalkBinary = attrGetOpt[string]("oci.chalk_binary").get("")

  if layoutPath == "":
    raise newException(ValueError, "--layout is required")
  if outputPath == "":
    raise newException(ValueError, "--output is required")
  if absolutePath(layoutPath) == absolutePath(outputPath):
    raise newException(ValueError, "--output must differ from --layout")

  let platform =
    if platformArg == "": DockerPlatform(nil)
    else:                 parseDockerPlatform(platformArg)

  setFullCommandName("build")
  setContextDirectories(if len(contexts) > 0: contexts else: @[getCurrentDir()])
  # DOCKER_PLATFORM keeps METADATA_ID distinct per platform, as for docker.
  forceChalkKeys(["DOCKER_PLATFORM"])
  initCollection()

  let image = loadOciImage(layoutPath, platform)
  info("oci: chalking " & image.inputDigest & " (" & $image.platform & ") from " & layoutPath)
  if image.hasChalkMarkLayer():
    warn("oci: " & layoutPath & " is already chalked; its mark will be shadowed by the new one")

  let
    cache = OciArtifactCache(inputManifestDigest: image.inputDigest)
    chalk = newChalk(
      name         = (if len(tags) > 0: tags[0] else: image.inputDigest),
      resourceType = {ResourceImage},
      codec        = getPluginByName("oci"),
      platform     = image.platform,
      cache        = cache,
    )
    dict  = chalk.collectedData
  dict.setIfNeeded("DOCKER_PLATFORM",  $(image.platform.normalize()))
  dict.setIfNeeded("DOCKER_PLATFORMS", @[$(image.platform.normalize())])
  dict.setIfNeeded("DOCKER_TAGS",      tags)

  chalk.collectChalkTimeArtifactInfo()

  # Labels and env values may refer to chalk-time keys, so they come after
  # collection but before the mark is serialized, as in docker builds.
  let labelInfo = collectLabelInstructions(chalk)
  var labels: seq[(string, string)]
  for k, v in labelInfo.addedLabels:
    # same value rules as docker LABEL lines: blank values are skipped and
    # explicitly quoted values lose their quotes
    let built = builtValue(v)
    if built.isSome():
      labels.add((formatLabelKey(k), built.get()))
  let env = chalk.collectEnvVars()

  # Serializing caches the mark; keys added to collectedData after this line
  # are reported but are not part of /chalk.json or METADATA_ID.
  let mark = chalk.getChalkMarkAsStr()

  var added: seq[string]
  image.mergeLabels(labels)
  for (k, v) in labels:
    added.add("LABEL " & k & "=" & escapeJson(v))
  image.mergeEnv(env)
  for (k, v) in env:
    added.add("ENV " & k & "=" & escapeJson(v))
  if wrap:
    added &= image.ociWrapEntrypoint(chalkBinary)
  image.appendLayer(
    [OciTarEntry(name: "chalk.json", data: mark, mode: 0o444)],
    createdBy = chalkMarkCreatedBy,
  )
  added.add("COPY --chmod=0444 chalk.json /chalk.json")

  let written = image.writeLayout(outputPath)
  chalk.marked = true
  info("oci: wrote " & written.manifestDigest & " to " & outputPath)

  cache.config         = image.config
  cache.configDigest   = written.configDigest
  cache.manifestDigest = written.manifestDigest
  chalk.imageId          = written.configDigest.extractDockerHash()
  chalk.cachedEndingHash = chalk.imageId

  dict.setIfNeeded("DOCKER_CHALK_ADDED_LABELS",        labelInfo.addedLabels)
  dict.setIfNeeded("DOCKER_CHALK_ADDED_TO_DOCKERFILE", added)

  if markOutput != "":
    writeFile(markOutput, mark)
  if digestOut != "":
    writeFile(digestOut, written.manifestDigest)

  chalk.addToAllChalks()
  dict["_OP_ARTIFACT_CONTEXT"] = pack("build")
  chalk.collectRunTimeArtifactInfo()
  # run-time host info (including _OP_EXIT_CODE) is collected by doReporting
  # once the exit code is final
  return 0
