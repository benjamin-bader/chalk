import std/[
  json,
  os,
  strutils,
  tempfiles,
]
import pkg/zippy/tarballs
import ../../src/types
import ../../src/docker/ids
import ../../src/oci/layout

template assertEq(a, b: untyped) =
  doAssert a == b, $a & " != " & $b

template assertRaises(body: untyped) =
  var raised = false
  try:
    body
  except OciLayoutError:
    raised = true
  doAssert raised, "expected OciLayoutError"

proc putBlob(layout, data: string): string =
  result = digestOf(data)
  createDir(layout / "blobs" / "sha256")
  writeFile(layout.blobPath(result), data)

proc descriptor(mediaType, digest: string, size: int,
                platform: JsonNode = nil): JsonNode =
  result = %*{"mediaType": mediaType, "digest": digest, "size": size}
  if platform != nil:
    result["platform"] = platform

proc makeImage(layout, arch: string, withHistory = true,
               env = @["PATH=/bin"]): JsonNode =
  ## writes a one-layer image into `layout`, returns its index descriptor
  let
    layerTar = buildTar([OciTarEntry(name: "hello-" & arch, data: "hi " & arch, mode: 0o644)])
    layer    = layout.putBlob(layerTar)
  var config = %*{
    "architecture": arch,
    "os":           "linux",
    "created":      "2026-01-01T00:00:00Z",
    "config":       {"Env": env, "Entrypoint": ["/bin/app"]},
    "rootfs":       {"type": "layers", "diff_ids": [layer]},
  }
  if withHistory:
    config["history"] = %*[{"created_by": "ADD hello /"}]
  let
    configData = $config
    configDig  = layout.putBlob(configData)
    manifest   = %*{
      "schemaVersion": 2,
      "mediaType":     mtOciManifest,
      "config":        {"mediaType": "application/vnd.oci.image.config.v1+json",
                        "digest": configDig, "size": len(configData)},
      "layers":        [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                         "digest": layer, "size": len(layerTar)}],
    }
    manifestData = $manifest
    manifestDig  = layout.putBlob(manifestData)
  return descriptor(mtOciManifest, manifestDig, len(manifestData),
                    %*{"os": "linux", "architecture": arch})

proc writeIndex(layout: string, manifests: seq[JsonNode]) =
  writeFile(layout / ociLayoutFile, """{"imageLayoutVersion":"1.0.0"}""")
  writeFile(layout / ociIndexFile, $(%*{
    "schemaVersion": 2, "mediaType": mtOciIndex, "manifests": manifests,
  }))

proc testTar(tmp: string) =
  let tarball = buildTar([
    OciTarEntry(name: "chalk.json", data: """{"MAGIC":"x"}""", mode: 0o444),
    OciTarEntry(name: "big", data: repeat('a', 1300), mode: 0o755),
  ])
  assertEq(len(tarball) mod 512, 0)
  writeFile(tmp / "t.tar", tarball)
  extractAll(tmp / "t.tar", tmp / "untar")
  assertEq(readFile(tmp / "untar" / "chalk.json"), """{"MAGIC":"x"}""")
  assertEq(len(readFile(tmp / "untar" / "big")), 1300)
  # same input, same bytes
  assertEq(tarball, buildTar([
    OciTarEntry(name: "chalk.json", data: """{"MAGIC":"x"}""", mode: 0o444),
    OciTarEntry(name: "big", data: repeat('a', 1300), mode: 0o755),
  ]))

proc testDigests() =
  discard validateDigest("sha256:" & repeat('a', 64))
  assertRaises:
    discard validateDigest("sha256:../../../etc/passwd")
  assertRaises:
    discard validateDigest("sha512:" & repeat('a', 128))
  assertRaises:
    discard validateDigest("sha256:" & repeat('A', 64))

proc testSelection(tmp: string) =
  let layout = tmp / "multi"
  createDir(layout)
  let
    arm = layout.makeImage("arm64")
    amd = layout.makeImage("amd64")
    att = descriptor(mtOciManifest, arm{"digest"}.getStr(), 1,
                     %*{"os": "unknown", "architecture": "unknown"})
  # attestation-like descriptors are never candidates
  layout.writeIndex(@[arm, amd, att])
  assertRaises:
    discard loadOciImage(layout)
  let picked = loadOciImage(layout, parseDockerPlatform("linux/amd64"))
  assertEq($picked.platform, "linux/amd64")
  assertEq(picked.inputDigest, amd{"digest"}.getStr())
  assertRaises:
    discard loadOciImage(layout, parseDockerPlatform("linux/s390x"))

  # a nested index is followed
  let nestedData = $(%*{"schemaVersion": 2, "mediaType": mtOciIndex,
                        "manifests": [arm]})
  let nested = layout.putBlob(nestedData)
  layout.writeIndex(@[descriptor(mtOciIndex, nested, len(nestedData))])
  assertEq($loadOciImage(layout).platform, "linux/arm64")

  # corrupted blobs are rejected
  writeFile(layout.blobPath(arm{"digest"}.getStr()), "{}")
  assertRaises:
    discard loadOciImage(layout)

proc configDigestOf(layout: string, desc: JsonNode): string =
  parseJson(readFile(layout.blobPath(desc{"digest"}.getStr())))["config"]["digest"].getStr()

proc testSelectionReadsOnlyRequestedPlatform(tmp: string) =
  ## a broken image for another platform must not block selecting this one
  let layout = tmp / "broken-other"
  createDir(layout)
  let
    arm = layout.makeImage("arm64")
    amd = layout.makeImage("amd64")
  layout.writeIndex(@[arm, amd])
  removeFile(layout.blobPath(layout.configDigestOf(amd)))
  let picked = loadOciImage(layout, parseDockerPlatform("linux/arm64"))
  assertEq(picked.inputDigest, arm{"digest"}.getStr())
  # without --platform every image is read, so the broken one is reported
  assertRaises:
    discard loadOciImage(layout)
  assertRaises:
    discard loadOciImage(layout, parseDockerPlatform("linux/amd64"))

proc testSelectionWrongDescriptorPlatform(tmp: string) =
  ## the config decides when the descriptor platform is wrong
  let layout = tmp / "wrong-descriptor"
  createDir(layout)
  var arm = layout.makeImage("arm64")
  arm["platform"] = %*{"os": "linux", "architecture": "amd64"}
  layout.writeIndex(@[arm])
  let picked = loadOciImage(layout, parseDockerPlatform("linux/arm64"))
  assertEq($picked.platform, "linux/arm64")

proc testPlatformPreserved(tmp: string) =
  let
    input  = tmp / "platform-in"
    output = tmp / "platform-out"
  createDir(input)
  var amd = input.makeImage("amd64")
  amd["platform"] = %*{
    "os": "linux", "architecture": "amd64",
    "os.version": "10.0.17763.1234",
    "os.features": ["win32k"],
    "features": ["sse4"],
  }
  input.writeIndex(@[amd])
  let
    written  = loadOciImage(input).writeLayout(output)
    platform = written.descriptor["platform"]
  assertEq(platform{"os"}.getStr(), "linux")
  assertEq(platform{"architecture"}.getStr(), "amd64")
  assertEq(platform{"os.version"}.getStr(), "10.0.17763.1234")
  assertEq(platform{"os.features"}, %*["win32k"])
  assertEq(platform{"features"}, %*["sse4"])
  assertEq(parseJson(readFile(output / ociIndexFile))["manifests"][0]["platform"], platform)

proc chalkIt(input, output: string): OciWritten =
  let image = loadOciImage(input)
  doAssert not image.hasChalkMarkLayer()
  image.mergeLabels([("run.crashoverride.commit-id", "abc")])
  image.mergeEnv([("PATH", "/chalk"), ("CHALKED", "1")])
  image.appendLayer([OciTarEntry(name: "chalk.json", data: """{"MAGIC":"m"}""", mode: 0o444)],
                    createdBy = chalkMarkCreatedBy)
  return image.writeLayout(output)

proc testMutateAndWrite(tmp: string) =
  let input = tmp / "in"
  createDir(input)
  input.writeIndex(@[input.makeImage("arm64")])

  let written = chalkIt(input, tmp / "out")
  let image   = loadOciImage(tmp / "out")
  assertEq(image.inputDigest, written.manifestDigest)
  doAssert image.hasChalkMarkLayer()
  let
    config  = image.config
    layers  = image.manifest{"layers"}
    history = config{"history"}
  assertEq(len(layers), 2)
  assertEq(len(config{"rootfs"}{"diff_ids"}), 2)
  assertEq(layers[^1]{"mediaType"}.getStr(), mtOciLayerGzip)
  assertEq(history[^1]{"created"}.getStr(), "2026-01-01T00:00:00Z")
  assertEq(config{"config"}{"Labels"}{"run.crashoverride.commit-id"}.getStr(), "abc")
  assertEq(config{"config"}{"Env"}, %*["PATH=/chalk", "CHALKED=1"])

  # the new layer holds exactly the mark, and its diff_id matches
  let gz = readBlob(tmp / "out", layers[^1]{"digest"}.getStr())
  writeFile(tmp / "mark.tar.gz", gz)
  extractAll(tmp / "mark.tar.gz", tmp / "mark")
  assertEq(readFile(tmp / "mark" / "chalk.json"), """{"MAGIC":"m"}""")

  # reproducible: same input, same output digest
  assertEq(chalkIt(input, tmp / "out-again").manifestDigest, written.manifestDigest)

  # refuses to write into a non-empty directory
  assertRaises:
    discard chalkIt(input, tmp / "out")

proc testSymlinkedBlobs(tmp: string) =
  ## build tools may store blobs as relative symlinks; the output must hold
  ## real files, not links that dangle once out of the input directory
  let input = tmp / "linked"
  createDir(input)
  input.writeIndex(@[input.makeImage("arm64")])
  let
    image = loadOciImage(input)
    layer = image.manifest{"layers"}[0]{"digest"}.getStr()
    path  = input.blobPath(layer)
  createDir(tmp / "store")
  moveFile(path, tmp / "store" / "layer")
  createSymlink("../../../store/layer", path)
  doAssert symlinkExists(path)
  discard chalkIt(input, tmp / "linked-out")
  let copied = (tmp / "linked-out").blobPath(layer)
  doAssert not symlinkExists(copied)
  discard readBlob(tmp / "linked-out", layer)

proc testHistoryPadding(tmp: string) =
  let input = tmp / "nohist"
  createDir(input)
  input.writeIndex(@[input.makeImage("arm64", withHistory = false)])
  discard chalkIt(input, tmp / "nohist-out")
  let history = loadOciImage(tmp / "nohist-out").config{"history"}
  # one padded entry for the existing layer, then the mark
  assertEq(len(history), 2)
  assertEq(history[0]{"created_by"}.getStr(), "")
  assertEq(history[1]{"created_by"}.getStr(), chalkMarkCreatedBy)

proc main() =
  let tmp = createTempDir("chalk-oci-", "-test")
  try:
    testTar(tmp)
    testDigests()
    testSelection(tmp)
    testSelectionReadsOnlyRequestedPlatform(tmp)
    testSelectionWrongDescriptorPlatform(tmp)
    testPlatformPreserved(tmp)
    testMutateAndWrite(tmp)
    testSymlinkedBlobs(tmp)
    testHistoryPadding(tmp)
  finally:
    removeDir(tmp)

main()
