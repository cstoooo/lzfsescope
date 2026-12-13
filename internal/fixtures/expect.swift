// Decodes one LZFSE stream with Apple's decoder and writes the result to
// standard output.
//
// This is the oracle. `scripts/difftest.py` runs it on every fixture and
// compares the bytes with what lzfsescope produced. A hash would be smaller,
// but a hash says only that something differs; the byte comparison can point
// at where.
//
// A directory argument keeps the older behaviour of printing a per-file
// summary, which `make_fixtures.sh` uses to write expected.txt.

import Foundation
import Compression

func fnv1a(_ d: Data) -> String {
    var h: UInt64 = 0xcbf2_9ce4_8422_2325
    for b in d {
        h ^= UInt64(b)
        h = h &* 0x1_0000_0001b3
    }
    // Not `String(format: "%016x", h)`: `CVarArg` for `UInt64` goes through a
    // 32-bit path in this toolchain, and every digest came out with the same
    // eight leading zeros.
    let digits = String(h, radix: 16)
    return String(repeating: "0", count: 16 - digits.count) + digits
}

func decode(_ packed: Data) -> Data? {
    // `compression_decode_buffer` returns the number of bytes written, which is
    // zero both for a stream that decodes to nothing and for one it could not
    // read. An empty stream is legal - `empty.lzfse` is one - so the two are
    // told apart by retrying with a larger buffer: a stream that really is
    // empty gives zero again, and one that did not fit gives something on the
    // retry.
    var cap = max(packed.count, 1) * 32 + 65536
    for _ in 0..<8 {
        var out = [UInt8](repeating: 0, count: cap)
        let n = packed.withUnsafeBytes { src in
            compression_decode_buffer(&out, cap,
                src.bindMemory(to: UInt8.self).baseAddress!, packed.count,
                nil, COMPRESSION_LZFSE)
        }
        if n > 0 { return Data(out[0..<n]) }
        if cap > 1 << 26 { return Data() }
        cap *= 4
    }
    return nil
}

let args = CommandLine.arguments
if args.count >= 3 {
    // One file: write its decoded bytes.
    let path = URL(fileURLWithPath: args[1]).appendingPathComponent(args[2])
    let packed = try! Data(contentsOf: path)
    guard let plain = decode(packed) else {
        FileHandle.standardError.write("decode failed\n".data(using: .utf8)!)
        exit(1)
    }
    FileHandle.standardOutput.write(plain)
} else {
    // A directory: print a summary per stream, for expected.txt.
    let dir = URL(fileURLWithPath: args.count > 1 ? args[1] : ".")
    let names = try! FileManager.default.contentsOfDirectory(atPath: dir.path)
        .filter { $0.hasSuffix(".lzfse") }
        .sorted()
    for name in names {
        let packed = try! Data(contentsOf: dir.appendingPathComponent(name))
        guard let plain = decode(packed) else {
            print("== \(name)")
            print("decoded 0 bytes")
            continue
        }
        print("== \(name)")
        print("decoded \(plain.count) bytes")
        print("fnv \(fnv1a(plain))")
    }
}
