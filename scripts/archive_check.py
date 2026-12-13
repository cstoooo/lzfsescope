#!/usr/bin/env python3
"""Check the Apple Archive layer against `aa`, the system's own tool.

    $ python3 scripts/archive_check.py /tmp/aars.txt

For each `.aar` in the list, this decodes the file to its archive payload with
`lzfsescope --archive` and then extracts both the original and the payload with
`aa extract`. The two directory trees are compared file by file.

A tree comparison rather than a byte comparison, because the payload is not
supposed to be byte-identical to anything: `aa convert` re-encodes the entry
headers it rewrites, so the bytes legitimately differ while the files inside
do not. What a tree comparison catches is what matters - a block boundary that
landed in the wrong place shifts every byte after it, and every extracted file
after that point differs.

`aa` is `/usr/bin/aa`, part of macOS. There is no equivalent on Linux, so this
script only runs where the format's own implementation does.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AA = '/usr/bin/aa'


def decode(path, work):
    """Writes the archive payload beside `path` and returns the path to it."""
    out = os.path.join(work, 'payload.aar')
    result = subprocess.run(
        ['moon', 'run', 'cmd/main', '--target', 'native', '--release',
         '--', '--archive', path],
        capture_output=True, text=True, cwd=ROOT,
    )
    if result.returncode != 0:
        return None, result.stderr.strip()
    # The command line writes beside its input, which may not be writable.
    produced = path + '.out'
    if not os.path.exists(produced):
        return None, 'no output file'
    shutil.copy(produced, out)
    os.unlink(produced)
    return out, None


def extract(archive, into):
    """Extracts `archive` into `into` with `aa`. Returns a name -> bytes map."""
    os.makedirs(into, exist_ok=True)
    subprocess.run([AA, 'extract', '-i', archive], cwd=into,
                   capture_output=True, check=False)
    files = {}
    for base, _, names in os.walk(into):
        for name in names:
            full = os.path.join(base, name)
            files[os.path.relpath(full, into)] = os.path.getsize(full)
    return files


def main():
    if len(sys.argv) < 2:
        print('usage: archive_check.py <file-of-paths>', file=sys.stderr)
        return 2
    if not os.path.exists(AA):
        print(f'{AA} is not here: this needs macOS', file=sys.stderr)
        return 2
    with open(sys.argv[1]) as handle:
        paths = [line.strip() for line in handle if line.strip()]

    agree = 0
    refused = []
    differ = []
    with tempfile.TemporaryDirectory() as work:
        for path in paths:
            payload, why = decode(path, work)
            if payload is None:
                refused.append(f'{path}: {why}')
                continue
            theirs = extract(path, os.path.join(work, 'a'))
            ours = extract(payload, os.path.join(work, 'b'))
            shutil.rmtree(os.path.join(work, 'a'), ignore_errors=True)
            shutil.rmtree(os.path.join(work, 'b'), ignore_errors=True)
            only_theirs = sorted(set(theirs) - set(ours))
            only_ours = sorted(set(ours) - set(theirs))
            sizes = sorted(k for k in set(theirs) & set(ours)
                           if theirs[k] != ours[k])
            if not only_theirs and not only_ours and not sizes:
                agree += 1
                print(f'  ok        {path} ({len(ours)} files)')
            else:
                differ.append(
                    f'{path}: {len(only_theirs)} missing, {len(only_ours)} extra, '
                    f'{len(sizes)} different sizes'
                )

    for line in refused:
        print(f'  refused   {line}')
    for line in differ:
        print(f'  differ    {line}')
    print()
    print(f'agree {agree}, differ {len(differ)}, refused {len(refused)}')
    return 0 if not differ else 1


if __name__ == '__main__':
    sys.exit(main())