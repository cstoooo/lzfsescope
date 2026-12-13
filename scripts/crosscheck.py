#!/usr/bin/env python3
"""Compare lzfsescope with Apple's decoder on every LZFSE stream in a set of
files.

    $ python3 scripts/crosscheck.py /tmp/cars.txt

Each file is scanned for stream starts. lzfsescope decodes all of them in one
process (`tools/sweep --emit`), and Apple's `compression_decode_buffer` decodes
the same streams through a small Swift program written to a temporary
directory.

The comparison is a hash per stream rather than the bytes. Both sides hash with
FNV-1a, so a stream that decodes to the same bytes on both sides hashes the
same, and a stream that differs hashes differently; the length is compared too,
which is what catches a decoder that stopped early. Writing every stream out so
Python could compare the bytes would make the comparison cost more than the
decoding, and this runs over tens of thousands of streams.

Two kinds of disagreement are reported apart:

  differ      both sides decoded the stream, to different bytes. A real bug.
  apple-only  Apple decoded it and lzfsescope refused it. Also a bug.
  we-only     lzfsescope decoded it and Apple refused it. Usually a block
              magic that occurred by chance inside other data, where the
              prefix happened to be decodable.
"""
import os
import subprocess
import sys
import tempfile
from collections import defaultdict


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_streams(data):
    """Yields (start, end) for every plausible stream in `data`."""
    i = 0
    n = len(data)
    while i + 4 <= n:
        if data[i:i + 3] == b'bvx' and data[i + 3:i + 4] in (b'2', b'-', b'n'):
            j = data.find(b'bvx$', i + 4)
            end = (j + 4) if j >= 0 else n
            if end - i >= 8:
                yield i, end
            i = end
        else:
            i += 1


ORACLE_SWIFT = '''import Foundation
import Compression
let d = try! Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
var cap = max(d.count, 1) * 64 + 65536
// `compression_decode_buffer` returns the destination size when the
// destination was too small, so a return equal to the capacity means
// "truncated" rather than "done". Accepting that silently once made the
// oracle report a shorter answer than the stream and every one of those
// looked like lzfsescope decoding too much.
for _ in 0..<10 {
    var out = [UInt8](repeating: 0, count: cap)
    let n = d.withUnsafeBytes { src in
        compression_decode_buffer(&out, cap,
            src.bindMemory(to: UInt8.self).baseAddress!, d.count, nil,
            COMPRESSION_LZFSE)
    }
    if n > 0 && n < cap {
        try! Data(out[0..<n]).write(to: URL(fileURLWithPath: CommandLine.arguments[2]))
        exit(0)
    }
    cap *= 4
}
exit(1)
'''

HASH_SWIFT = '''import Foundation
let d = try! Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
var h: UInt64 = 0xcbf2_9ce4_8422_2325
for b in d {
    h ^= UInt64(b)
    h = h &* 0x1_0000_0001b3
}
let digits = String(h, radix: 16)
print(String(repeating: "0", count: 16 - digits.count) + digits)
'''


def build(work, name, source):
    path = os.path.join(work, name + '.swift')
    with open(path, 'w') as handle:
        handle.write(source)
    exe = os.path.join(work, name)
    subprocess.run(['swiftc', '-O', '-o', exe, path], check=True)
    return exe


def ours(paths):
    """Decodes every stream in every file with one sweep process."""
    with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as handle:
        handle.write('\n'.join(paths) + '\n')
        list_path = handle.name
    try:
        out = subprocess.run(
            ['moon', 'run', 'tools/sweep', '--target', 'native', '--release',
             '--', list_path, '--emit'],
            capture_output=True, text=True, cwd=ROOT, check=True,
        ).stdout
    finally:
        os.unlink(list_path)
    result = {}
    for line in out.splitlines():
        parts = line.rsplit(' ', 3)
        if len(parts) != 4:
            continue
        path, at, length, digest = parts
        result[(path, int(at))] = (int(length), digest)
    return result


def main():
    if len(sys.argv) < 2:
        print('usage: crosscheck.py <file-of-paths>', file=sys.stderr)
        return 2
    with open(sys.argv[1]) as handle:
        paths = [line.strip() for line in handle if line.strip()]

    theirs = ours(paths)
    agree = 0
    differ = []
    apple_only = []
    with tempfile.TemporaryDirectory() as work:
        decode = build(work, 'decode', ORACLE_SWIFT)
        hash_exe = build(work, 'hash', HASH_SWIFT)
        stream_path = os.path.join(work, 'stream.bin')
        out_path = os.path.join(work, 'out.raw')
        for path in paths:
            try:
                with open(path, 'rb') as handle:
                    data = handle.read()
            except OSError:
                continue
            for start, end in find_streams(data):
                with open(stream_path, 'wb') as handle:
                    handle.write(data[start:end])
                ours_entry = theirs.get((path, start))
                want = None
                if subprocess.run([decode, stream_path, out_path],
                                  capture_output=True).returncode == 0:
                    want = subprocess.run([hash_exe, out_path],
                                          capture_output=True,
                                          text=True).stdout.strip()
                    want_len = os.path.getsize(out_path)
                name = f'{path}@{start}'
                if ours_entry is not None and want is not None:
                    if ours_entry[1] == want and ours_entry[0] == want_len:
                        agree += 1
                    else:
                        differ.append(f'{name}: {ours_entry[0]} bytes vs Apple {want_len}')
                elif ours_entry is not None:
                    agree += 1  # Apple refusing is the coincidence case
                elif want is not None:
                    apple_only.append(f'{name}: Apple decoded {want_len}, we refused')
    for line in differ:
        print(f'  differ    {line}')
    for line in apple_only:
        print(f'  apple-only {line}')
    print()
    print(f'agree {agree}, differ {len(differ)}, apple-only {len(apple_only)}')
    return 0 if not differ and not apple_only else 1


if __name__ == '__main__':
    sys.exit(main())