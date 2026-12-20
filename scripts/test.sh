#!/bin/sh
# Runs the tests. With Xcode selected, plain `swift test` works. With only the
# Command Line Tools, Swift Testing's macro plugin and framework sit in paths
# the compiler does not search by default, so they are passed here (kept out
# of Package.swift: unsafe flags there would stop the package being used as a
# dependency).
set -e
cd "$(dirname "$0")/.."
DEV=$(xcode-select -p)
case "$DEV" in
  */CommandLineTools)
    exec swift test \
      -Xswiftc -plugin-path -Xswiftc "$DEV/usr/lib/swift/host/plugins/testing" \
      -Xswiftc -F -Xswiftc "$DEV/Library/Developer/Frameworks" \
      -Xlinker -rpath -Xlinker "$DEV/Library/Developer/Frameworks" "$@" ;;
  *) exec swift test "$@" ;;
esac
