##
## Copyright (c) 2026, Crash Override, Inc.
##
## This file is part of Chalk
## (see https://crashoverride.com/docs/chalk)
##

## `chalk oci insert` and `chalk oci attest`.

import ".."/[
  reporting,
  types,
  utils/exec,
]
import "../oci"/[
  attest,
  insert,
]

template runOciCommand(name: string, body: untyped) =
  var exitCode = 1
  try:
    exitCode = body
  except:
    error("oci " & name & ": " & getCurrentExceptionMsg())
    dumpExOnDebug()
    exitCode = 1
  setExitCode(exitCode)
  try:
    # a failed run is still reported; its errors are in _OP_ERRORS
    doReporting("report")
  except:
    error("oci " & name & ": reporting failed: " & getCurrentExceptionMsg())

proc runCmdOciInsert*() =
  runOciCommand("insert"):
    ociInsert()

proc runCmdOciAttest*() =
  runOciCommand("attest"):
    ociAttest()
