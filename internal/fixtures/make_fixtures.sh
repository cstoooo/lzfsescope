#!/bin/sh
# Regenerates every committed sample in this directory.
#
# Requires macOS with the Xcode command line tools. The samples come from
# Apple's own encoder in libcompression, which is the ground truth the decoder
# is tested against. Re-running this on the same machine must produce identical
# bytes, and the script checks that before it exits.
#
# Nothing here is a third-party file: every sample is written by
# make_samples.swift, which is in this directory.

set -eu

cd "$(dirname "$0")"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== compiling make_samples.swift"
swiftc -O -o "$WORK/make_samples" make_samples.swift

echo "== writing samples"
"$WORK/make_samples" "$WORK"

echo "== checking reproducibility"
# Build the whole set a second time in a fresh directory and compare. A single
# run proves nothing: the failure this catches is a sample seeded from
# something that varies between processes, which would otherwise be committed
# unnoticed.
mkdir "$WORK/first"
for f in "$WORK"/*.lzfse "$WORK"/*.raw; do
    [ -e "$f" ] || continue
    cp "$f" "$WORK/first/"
done
"$WORK/make_samples" "$WORK" > /dev/null
for f in "$WORK"/*.lzfse "$WORK"/*.raw; do
    [ -e "$f" ] || continue
    name=$(basename "$f")
    if ! cmp -s "$f" "$WORK/first/$name"; then
        echo "NOT REPRODUCIBLE: $name differs between two runs" >&2
        exit 1
    fi
done
echo "   all samples identical across two runs"

echo "== installing into the repository"
for f in "$WORK"/*.lzfse "$WORK"/*.raw; do
    [ -e "$f" ] || continue
    cp "$f" .
done

echo "== recording expected values"
swiftc -O -o "$WORK/expect" expect.swift
"$WORK/expect" . > expected.txt
echo "   wrote expected.txt"

echo
echo "done. $(ls ./*.lzfse | wc -l | tr -d ' ') samples."
