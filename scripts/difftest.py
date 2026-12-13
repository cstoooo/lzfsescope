#!/usr/bin/env python3
"""Decode every fixture with lzfsescope and compare it to Apple's decoder.

Run from the repository root:

    $ python3 scripts/difftest.py

Apple's `compression_decode_buffer` is the oracle, reached through the small
Swift program in `internal/fixtures/expect.swift`. The comparison is byte for
byte, not a checksum: a decoder that produced the right length and the wrong
contents is exactly the failure this is here to catch.
"""
import glob
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, 'internal', 'fixtures')


def build_oracle(work):
    exe = os.path.join(work, 'expect')
    subprocess.run(
        ['swiftc', '-O', '-o', exe, os.path.join(FIXTURES, 'expect.swift')],
        check=True,
    )
    return exe


def appledecode(exe, path):
    """Decodes one file with Apple's decoder, into bytes."""
    out = subprocess.run([exe, os.path.dirname(path), os.path.basename(path)],
                         capture_output=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.decode())
    return out.stdout


def ours(work, path):
    """Decodes one file with lzfsescope's command line."""
    out_path = os.path.join(work, os.path.basename(path) + '.out')
    shutil.copy(path, os.path.join(work, os.path.basename(path)))
    result = subprocess.run(
        ['moon', 'run', 'cmd/main', '--', os.path.join(work, os.path.basename(path))],
        capture_output=True, cwd=ROOT,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode())
    with open(out_path, 'rb') as handle:
        return handle.read()


def main():
    samples = sorted(glob.glob(os.path.join(FIXTURES, '*.lzfse')))
    if not samples:
        print('no samples found', file=sys.stderr)
        return 1
    failures = 0
    with tempfile.TemporaryDirectory() as work:
        exe = build_oracle(work)
        for path in samples:
            name = os.path.basename(path)
            want = appledecode(exe, path)
            got = ours(work, path)
            if got == want:
                print(f'  ✓ {name} ({len(want)} bytes)')
                continue
            failures += 1
            print(f'  ✗ {name}: {len(got)} bytes, Apple has {len(want)}')
            for i, (a, b) in enumerate(zip(got, want)):
                if a != b:
                    lo = max(0, i - 8)
                    print(f'     first difference at {i}:')
                    print(f'       lzfsescope {got[lo:i + 8].hex()}')
                    print(f'       apple      {want[lo:i + 8].hex()}')
                    break
    print()
    print('ALL MATCH' if failures == 0 else f'{failures} MISMATCH')
    return 0 if failures == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
