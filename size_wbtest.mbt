// `stream_size` against `decode`.

///|
/// `stream_size` agrees with `decode` on every sample.
///
/// The two answer the same question by different routes: `decode` produces the
/// bytes and counts them, `stream_size` reads the lengths out of the block
/// headers and never looks at a payload. A stream they disagree on means one
/// of them is reading a header wrongly, and `stream_size` is the one that has
/// no way to notice on its own.
///
/// This is here because `stream_size` used to refuse `bvx2` blocks outright -
/// the commonest kind - and every test passed, because no test asked it.
test "lzfse: stream_size agrees with decode on every sample" {
  for
    name in [
      "empty", "one", "repeat1k", "noise1k", "noise100k", "text10k", "text200k",
      "mixed", "lzvn_tail",
    ] {
    let packed = read("internal/fixtures/\{name}.lzfse")
    let decoded = decode(packed) catch {
      e => fail("\{name}: decode failed: \{e.to_string()}")
    }
    let declared = stream_size(packed) catch {
      e => fail("\{name}: stream_size failed: \{e.to_string()}")
    }
    if declared.to_int() != decoded.length() {
      fail(
        "\{name}: stream_size says \{declared}, decode produced \{decoded.length()}",
      )
    }
  }
}

///|
/// `stream_size` reads the declared lengths and skips the bodies.
///
/// The point of the function is the caller who wants to know whether a
/// gigabyte will fit before allocating for it, so the answer has to come from
/// the headers rather than from decoding, and it must not touch the payload:
/// here the block claims a gigabyte and carries sixteen bytes, and a version
/// that decoded to count would grind through whatever it could find before
/// producing a number that is not the one the header declared.
///
/// What it must *not* do is skip blindly past the end of the buffer. A
/// declared length is a claim about a file this function has in hand, and a
/// caller told "one gigabyte" would allocate for a block that is not there. So
/// the answer for a claim the file cannot support is a refusal, and the
/// refusal names the body it could not reach.
test "lzfse: stream_size reads lengths, not bodies" {
  let b : Array[Byte] = []
  for v in [0x62, 0x76, 0x78, 0x2D] {
    b.push(v.to_byte())
  }
  // A length that does not fit the file, in little-endian.
  for v in [0x00, 0x00, 0x00, 0x40] {
    b.push(v.to_byte())
  }
  for i in 0..<16 {
    b.push(i.to_byte())
  }
  let src = Bytes::from_array(b)
  // Skipping the body runs off the end, and that is a refusal rather than a
  // number: `stream_size` cannot verify the block exists, so it says so.
  let r = try {
    let n = stream_size(src)
    "returned \{n}"
  } catch {
    e => e.to_string()
  }
  // The field it failed on, the offset, and how far the claim reached. The
  // magic is four bytes, the length is four, so the body starts at 8 and the
  // claim is the 0x40000000 in the header - not the sixteen bytes present.
  assert_eq(
    r, "lzfse: bvx- body: [8, 8 + 1073741824) is outside the readable range ending at 24",
  )
}
