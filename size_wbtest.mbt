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
    if declared != decoded.length().to_int64() {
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

///|
/// A `bvxn` block declaring a size with the top bit set reports it unsigned.
///
/// `stream_size` adds the declared length of every block to a running total, and
/// for a `bvxn` block it adds `n_raw` without passing it to `take` - the field
/// is not used as a slice length, so the bounds check that guards the other two
/// block kinds never sees it. Reading it signed made a declared `0xFFFFFFFF`
/// equal to `-1`, and this sixteen-byte stream returned `-1` as its size.
///
/// That is worse than a wrong number. The documented purpose of `stream_size`
/// is for a caller to decide whether a stream will fit before allocating, and
/// `-1` passes any check written as `size > budget`. The sum is an `Int64` now,
/// so what comes back is the four billion the header claims - which is a number
/// a budget check rejects, and is what the caller needs to see.
///
/// `decode` on the same bytes refuses, because it checks the block's output
/// against the declaration and there is no output at all.
test "stream_size: a bvxn size with the top bit set stays unsigned" {
  let b : Array[Byte] = []
  for v in [0x62, 0x76, 0x78, 0x6E] {
    b.push(v.to_byte()) // 'bvxn'
  }
  for v in [0xFF, 0xFF, 0xFF, 0xFF] {
    b.push(v.to_byte()) // raw length: -1 read as signed
  }
  for v in [0x00, 0x00, 0x00, 0x00] {
    b.push(v.to_byte()) // payload length: none
  }
  for v in [0x62, 0x76, 0x78, 0x24] {
    b.push(v.to_byte()) // 'bvx$'
  }
  let src = Bytes::from_array(b)
  // The body is empty and the end marker is there, so every framing field in
  // this stream is well-formed. Only the declared output size is a lie.
  let n = stream_size(src) catch { e => fail(e.to_string()) }
  // Not -1, and not a refusal either: the header really does say four billion,
  // and reporting what the file says is this function's whole job. A caller
  // comparing it against a budget gets the right answer for a block that size.
  assert_eq(n, 4294967295L)
  // `decode` is where the declaration is checked against actual output, and
  // there is none, so it refuses.
  let d = try {
    let _ = decode(src)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(d.contains("declares 4294967295"), msg=d)
}

///|
/// Two blocks whose declared sizes sum past `Int32` do not wrap.
///
/// This needs no malformed field at all: two `bvxn` blocks each declaring
/// `0x7FFFFFFF` bytes are each individually in range for an `Int32`, and their
/// sum is 4294967294 - which as an `Int32` running total is `-2`. The total is
/// an `Int64` now, so the answer is the number the two headers add up to.
test "stream_size: a total past Int32 does not wrap negative" {
  let b : Array[Byte] = []
  for _ in 0..<2 {
    for v in [0x62, 0x76, 0x78, 0x6E] {
      b.push(v.to_byte())
    }
    for v in [0xFF, 0xFF, 0xFF, 0x7F] {
      b.push(v.to_byte()) // raw length 0x7FFFFFFF
    }
    for v in [0x00, 0x00, 0x00, 0x00] {
      b.push(v.to_byte()) // no payload
    }
  }
  for v in [0x62, 0x76, 0x78, 0x24] {
    b.push(v.to_byte())
  }
  let n = stream_size(Bytes::from_array(b)) catch { e => fail(e.to_string()) }
  assert_eq(n, 4294967294L)
}

///|
/// A `bvx2` block that produces less than its header declares is refused.
///
/// The header of a `bvx2` block carries its output size *and* the counts that
/// determine how much it produces. This decoder read the counts and ignored the
/// size, so a block declaring `0x7FFFFFFF` bytes decoded without a word of
/// complaint - and `stream_size`, which believes the declaration, said the
/// stream was two gigabytes while `decode` handed back ten thousand bytes.
/// Two public functions disagreeing about the same file, silently.
///
/// The fixture here is a real block with one field replaced, so everything about
/// it is valid except the size it claims.
test "reject: a bvx2 block that declares more than it produces" {
  // The first block of `text10k`, whose raw length is a genuine 10000.
  let original = read("internal/fixtures/single_bvx2.bin")
  let b : Array[Byte] = []
  for i in 0..<4 {
    b.push(original.at(i)) // 'bvx2'
  }
  for v in [0xFF, 0xFF, 0xFF, 0x7F] {
    b.push(v.to_byte()) // raw length: 2147483647
  }
  for i in 8..<original.length() {
    b.push(original.at(i))
  }
  let src = Bytes::from_array(b)
  let r = try {
    let _ = decode(src)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  // The block is otherwise intact, so it decodes all 10000 bytes and then
  // finds the count short. That is the shape of the error worth having: it
  // names both numbers, so the reader sees which field is the liar.
  assert_eq(
    r, "lzfse: entropy-coded block: describes 2147483647 bytes and decoded to 10000",
  )
  // And the two functions now agree that this stream is not to be trusted.
  let n = stream_size(src) catch { e => fail(e.to_string()) }
  assert_eq(n, 2147483647L)
}
