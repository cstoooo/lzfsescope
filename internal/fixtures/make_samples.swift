// Writes every LZFSE sample in this directory, plus the plaintext each one
// decodes to, using Apple's own encoder.
//
// The encoder is `libcompression.dylib` through the `Compression` framework.
// That is ground truth by construction: the decoder under test is asked to
// read exactly what Apple's compressor produced. Apple's *decoder* is the
// separate oracle in `expect.swift`.
//
// Nothing here captures a path, a date or the host name: a sample embedding
// any of those would differ per machine and per day, and the committed bytes
// could not be reproduced.

import Foundation
import Compression

let outDir = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "."

func lzfse(_ input: Data) -> Data? {
    var cap = max(input.count * 4, 4096)
    while cap < 1 << 26 {
        var out = [UInt8](repeating: 0, count: cap)
        let n = input.withUnsafeBytes { src in
            compression_encode_buffer(&out, cap,
                src.bindMemory(to: UInt8.self).baseAddress!, input.count,
                nil, COMPRESSION_LZFSE)
        }
        if n > 0 { return Data(out[0..<n]) }
        cap *= 2
    }
    return nil
}

func write(_ name: String, _ plain: Data, using encode: (Data) -> Data?) {
    guard let packed = encode(plain) else {
        FileHandle.standardError.write("\(name): encoder refused\n".data(using: .utf8)!)
        exit(1)
    }
    try! plain.write(to: URL(fileURLWithPath: outDir).appendingPathComponent("\(name).raw"))
    try! packed.write(to: URL(fileURLWithPath: outDir).appendingPathComponent("\(name).lzfse"))
    print("\(name)\t\(plain.count) -> \(packed.count)")
}

// A deterministic byte source. A `SystemRandomNumberGenerator` would make the
// committed samples impossible to reproduce.
struct Xorshift {
    var s: UInt64
    mutating func next() -> UInt8 {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17
        return UInt8(s & 0xFF)
    }
}

func bytes(_ n: Int, seed: UInt64) -> Data {
    var g = Xorshift(s: seed)
    return Data((0..<n).map { _ in g.next() })
}

func text(_ n: Int) -> Data {
    var d = Data()
    var i = 0
    while d.count < n {
        d.append(contentsOf: "line \(i): the quick brown fox jumps over the lazy dog\n".utf8)
        i += 1
    }
    return d.prefix(n)
}

// Small sizes, because the format's block structure only shows up at the
// boundaries: empty input, one byte, and the point where the encoder switches
// from the raw form to a compressed one.
write("empty", Data(), using: lzfse)
write("one", Data([0x41]), using: lzfse)
write("repeat1k", Data(repeating: 0x41, count: 1024), using: lzfse)
write("text10k", text(10000), using: lzfse)
write("noise1k", bytes(1024, seed: 1), using: lzfse)
// Above roughly 128 KB the encoder splits the input into several blocks, which
// is the only way to reach the cross-block match distance path.
write("noise100k", bytes(100_000, seed: 2), using: lzfse)
write("text200k", text(200_000), using: lzfse)
// Incompressible input forces the raw-block path; compressible input forces
// the entropy-coded path; alternating forces both in one stream.
write("mixed", text(4000) + bytes(4000, seed: 3) + text(4000), using: lzfse)
// A run whose last few bytes differ from the run itself. The LZVN encoder ends
// such a stream with a small-literal opcode, and a decoder that mistakes that
// opcode for a small match still produces the right answer on a pure run,
// because both copy the same repeated byte. This sample makes the two
// decodings differ in value rather than only in how they were reached.
write("lzvn_tail", Data(repeating: 0x41, count: 900) + Data("XYZ".utf8),
      using: lzfse)
