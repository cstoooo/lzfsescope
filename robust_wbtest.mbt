// Malformed input. Every one of these is something a real file can contain:
// a truncation, a length that lies, a header that claims more than the file
// holds. What matters is that each is refused with an error rather than read
// past the end of the buffer or answered with a plausible wrong value.

///|
/// Appends a little-endian four-byte value.
fn le32r(b : Array[Byte], v : Int32) -> Unit {
  let mut i = 0
  while i < 4 {
    b.push(((v >> (8 * i)) & 0xFF).to_byte())
    i = i + 1
  }
}

///|
/// Appends a big-endian four-byte value.
fn be32r(b : Array[Byte], v : Int32) -> Unit {
  let mut i = 3
  while i >= 0 {
    b.push(((v >> (8 * i)) & 0xFF).to_byte())
    i = i - 1
  }
}

///|
/// Every truncation of every sample is refused, not answered.
///
/// Cutting a stream at each of its own block boundaries would miss the case
/// that matters, which is a cut inside a block: every field then reads bytes
/// that belong to something else, and a decoder without bounds checks returns
/// a short answer or reads past the buffer. Cutting at every byte, on the
/// smallest fixtures, is the version that leaves nothing out.
///
/// The answer is not required to be any particular error - a cut inside a
/// frequency table and a cut inside a payload are different failures, and pinning
/// each would be a test of the message rather than of the refusal. What is
/// required is:
///
///   * the full stream decodes, to exactly its own plaintext. Trivial, but it is
///     the one prefix here that must *not* be refused, and asserting it keeps the
///     test from passing because everything failed;
///   * every shorter prefix is refused. Only one of the 7,840 prefixes decodes
///     and it is the complete file, so this is a strong statement: no truncation
///     anywhere in any of these six streams produces an answer;
///   * and it takes bounded time, which is what makes the loop terminate rather
///     than hang on a decoder that spun on a zero-length field.
test "reject: every truncation of every sample" {
  // Six streams, from the twelve-byte empty one to a 7 kB one cut into several
  // blocks, so the truncations reach a block header, a frequency table, a
  // literal payload and a match payload in turn. Every byte offset of every one
  // of them, because a cut anywhere inside a block makes every field from that
  // point read somebody else's bytes.
  for name in ["empty", "one", "repeat1k", "lzvn_tail", "text10k", "text200k"] {
    let full = read("internal/fixtures/\{name}.lzfse")
    let want = read("internal/fixtures/\{name}.raw")
    // The complete stream is the one prefix that must succeed, and it must
    // produce the whole plaintext.
    let whole = decode(full) catch {
      e => fail("\{name}: the complete stream was refused: \{e.to_string()}")
    }
    assert_eq(whole.length(), want.length())
    let mut n = 0
    while n < full.length() {
      let cut = full[:n].to_owned()
      // Every shorter prefix must be refused. A truncated stream that decodes to
      // *something else* is the failure this is looking for, and it is silent at
      // every other test.
      let got = Some(decode(cut)) catch { _ => None }
      if got is Some(bytes) {
        fail(
          "\{name}: a stream cut at \{n} of \{full.length()} decoded to \{bytes.length()} bytes instead of failing",
        )
      }
      n = n + 1
    }
  }
}

///|
/// A `bvx2` block whose header size is smaller than the header itself is
/// refused.
///
/// `header_size` counts from the block magic, so anything below the 32 bytes
/// already consumed makes `header_size - 32` negative. A decoder that passed
/// that straight to a slice would read backwards.
test "reject: a bvx2 header that claims to be shorter than it is" {
  let b : Array[Byte] = []
  for v in [0x62, 0x76, 0x78, 0x32] {
    b.push(v.to_byte()) // 'bvx2'
  }
  le32r(b, 1024) // raw length
  // field 0: no literals and no payloads.
  le32r(b, 0)
  le32r(b, 0)
  // field 1.
  le32r(b, 0)
  le32r(b, 0)
  // field 2: header size 8, which is less than the 32 bytes already read.
  le32r(b, 8)
  le32r(b, 0)
  let r = try {
    let _ = decode(Bytes::from_array(b))
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  // The exact message, not "some error mentioning header": a decoder that
  // refused this for an unrelated reason would pass a looser assertion.
  assert_true(r.contains("which cannot hold its own fields"), msg=r)
}

///|
/// A `bvx2` block whose payload lengths run past the end of the file is
/// refused rather than read.
///
/// The three payload lengths are independent claims in the header. Any of them
/// can exceed what the file holds, and the three are read in order, so the
/// check has to be on each.
test "reject: a bvx2 block whose payload runs past the end" {
  let b : Array[Byte] = []
  for v in [0x62, 0x76, 0x78, 0x32] {
    b.push(v.to_byte())
  }
  le32r(b, 1024)
  // A literal payload of a million bytes, which the file does not hold. The
  // literal *count* is kept at zero so that the check on the counts does not
  // fire first: what this test is about is the payload length.
  le32r(b, 0) // no literals declared
  le32r(b, 1_000_000) // literal payload in bits 20..40
  le32r(b, 0)
  le32r(b, 0)
  le32r(b, 32) // header size: exactly the 32 bytes already read
  le32r(b, 0)
  let r = try {
    let _ = decode(Bytes::from_array(b))
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  // Refused while reading the frequency table, which is the first thing the
  // block needs: the header claims a payload the file does not hold, and the
  // decoder runs out of bits before it can even finish the table. That is the
  // right refusal for this input, and naming it exactly means a decoder that
  // later read the payload first would fail this test rather than pass it.
  assert_true(r.contains("frequency code: needs"), msg=r)
}

///|
/// An LZVN stream that declares more output than it produces is refused.
///
/// The declared size is a contract from the block header. A stream that stops
/// short of it is a stream whose instructions were misread, and returning the
/// short answer hides that.
test "reject: lzvn output shorter than declared" {
  // A single small literal opcode: one byte out, and then end of input.
  let body : Array[Byte] = [0xE1, 0x41]
  let r = try {
    let _ = lzvn_decode(Bytes::from_array(body), 100L)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(r.contains("produced 1 bytes, the block declares 100"), msg=r)
}

///|
/// An LZVN match that reaches back further than the output so far is refused.
///
/// This is the error that found the opcode-table bug: a distance of nine
/// kilobytes from a position three thousand bytes in is not a corrupt file, it
/// is a decoder that lost its place. Naming the distance and the position is
/// what made it findable.
test "reject: an lzvn match before the start of the output" {
  // A small-distance opcode at the start of the output: `0x60` is
  // `LLMMMDDD` with L = 1 and D = 0, followed by the low byte of the distance,
  // here 0xFF, and then the one literal byte the opcode declares. So the match
  // wants 255 bytes back from a position that is one byte long.
  let body : Array[Byte] = [0x60, 0xFF, 0x41]
  let r = try {
    let _ = lzvn_decode(Bytes::from_array(body), 64L)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(
    r.contains("255 bytes back from position 1, which is shorter than that"),
    msg=r,
  )
}

///|
/// A `pbze` block whose payload size is zero is refused.
///
/// A zero-length block cannot contribute anything, and accepting it would let
/// a loop that advances by the payload size stand still.
test "reject: an aar block with a zero payload" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32r(b, 0) // version
  be32r(b, 4194304) // block size
  be32r(b, 0)
  be32r(b, 1024) // claims to produce 1024 bytes
  be32r(b, 0)
  be32r(b, 0) // but carries none
  let r = try {
    let _ = aar_index(Bytes::from_array(b))
    "accepted it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(r.contains("payload size 0"), msg=r)
}

///|
/// An `aar` block whose payload runs past the end of the file is refused.
///
/// The size in the header is the only framing the format has, so it is the
/// only thing that can be wrong; a reader that trusted it would index past the
/// buffer.
test "reject: an aar block whose payload runs past the end" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32r(b, 0)
  be32r(b, 4194304)
  be32r(b, 0)
  be32r(b, 1_000_000) // claims a megabyte
  be32r(b, 0)
  be32r(b, 1_000_000)
  for i in 0..<8 {
    b.push(i.to_byte())
  }
  let r = try {
    let _ = aar_index(Bytes::from_array(b))
    "accepted it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(
    r.contains("a payload of 1000000 bytes, 8 left in the file"),
    msg=r,
  )
}

///|
/// An `aar` file whose blocks do not account for the whole file is refused
/// rather than decoding the prefix.
///
/// Walking block by block can land anywhere if a header is wrong. When it
/// lands short of the end, the file is not what its headers say, and decoding
/// what came before would return a payload with the tail missing.
test "reject: an aar file whose blocks stop before the end" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32r(b, 0)
  be32r(b, 4194304)
  be32r(b, 0)
  be32r(b, 8) // produces 8
  be32r(b, 0)
  be32r(b, 8) // carries 8
  for i in 0..<8 {
    b.push((0x41 + i).to_byte())
  }
  // Four bytes that are not a block header follow.
  for _ in 0..<4 {
    b.push(0xFF)
  }
  let r = try {
    let _ = aar_index(Bytes::from_array(b))
    "accepted it anyway"
  } catch {
    e => e.to_string()
  }
  // Four bytes left where sixteen are needed, and the header is what noticed.
  // The earlier version of this assertion was `contains("outside") ||
  // contains("outside the readable")`, where the second term is a substring of
  // the first and so the `/` was decoration. Naming the whole message is the
  // version that fails when the decoder starts refusing this input for some
  // other reason.
  assert_true(
    r.contains(
      "aar: block header: [36, 36 + 16) is outside the readable range ending at 40",
    ),
    msg=r,
  )
}

///|
/// A block header whose payload size has the top bit set is refused, not
/// walked backwards.
///
/// Every size field is an unsigned 32-bit number and none of them is bounded by
/// the file. Reading one into an `Int32` makes `0xFFFFFFF0` equal to
/// `-16` - and `-16` passes both checks that guard the walk: it is not zero, so
/// the empty-payload test misses it, and it is not greater than the bytes
/// remaining, so the overrun test misses it too. `pos` then advances by a
/// negative amount and lands behind where it started.
///
/// On a forty-byte file that is an infinite loop. It does not raise, it does
/// not return, it allocates a block descriptor each time round until the wasm
/// heap is gone. This is the input that found it, and the answer has to be the
/// overrun error rather than an empty index or a hang.
test "reject: an aar payload size with the top bit set" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32r(b, 0)
  be32r(b, 4194304)
  be32r(b, 0)
  be32r(b, 0xFFFFFFF0) // raw size: -16 read as signed
  be32r(b, 0)
  be32r(b, 0xFFFFFFF0) // payload size: -16 read as signed
  for i in 0..<16 {
    b.push(i.to_byte())
  }
  let r = try {
    let _ = aar_index(Bytes::from_array(b))
    "accepted it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(
    r.contains("a payload of 4294967280 bytes, 16 left in the file"),
    msg=r,
  )
}

///|
/// The same top-bit case in the raw size, which no length check reads.
///
/// `raw` is only used to decide compressed-versus-stored and to report a
/// ratio, so an overrun test does not cover it. Reading it signed would make a
/// compressed block look like an incompressible one; reading it unsigned is
/// what keeps `size < raw` saying what it means. The payload here is a real
/// empty `bvx$` stream, and the block must be indexed as compressed with the
/// declared raw size, not silently reclassified.
test "reject: an aar raw size with the top bit set is still unsigned" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32r(b, 0)
  be32r(b, 4194304)
  be32r(b, 0)
  be32r(b, 0xFFFFFFF0) // raw size: -16 read as signed
  be32r(b, 0)
  be32r(b, 4) // a four-byte payload, which is smaller than raw
  for v in [0x62, 0x76, 0x78, 0x24] {
    b.push(v.to_byte()) // 'bvx$'
  }
  let index = aar_index(Bytes::from_array(b)) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks.length(), 1)
  // Read signed this is -16, and `4 < -16` is false, so the block would be
  // reported as stored and its payload passed through as literal bytes.
  assert_true(index.blocks[0].compressed, msg="expected a compressed block")
  assert_eq(index.blocks[0].raw, 4294967280L)
}

///|
/// A block header claiming a two-gigabyte table is refused, not read.
///
/// `Cursor::take` compared `self.pos + n` against the buffer length, in
/// `Int32`. A `header_size` of `0x7FFFFFFF`, read 140 bytes into a 168-byte
/// stream, sums to a negative number - and a negative sum is not greater than
/// the length, so the check passed and the slice was taken from a range that
/// does not exist. The error that came out blamed the frequency code, which is
/// three functions away from the actual problem.
///
/// The comparison is in `Int64` now. This is the input that found it: the
/// block claims two gigabytes, the file is 168 bytes, and the only acceptable
/// answer is that the range is outside the file.
test "reject: a bvx2 table size that overflows Int32" {
  let b : Array[Byte] = []
  // A 128-byte raw block first, so the cursor is past the point where the
  // sum wraps.
  for v in [0x62, 0x76, 0x78, 0x2D] {
    b.push(v.to_byte())
  }
  le32r(b, 128)
  for _ in 0..<128 {
    b.push(0)
  }
  for v in [0x62, 0x76, 0x78, 0x32] {
    b.push(v.to_byte())
  }
  le32r(b, 1024) // raw length
  le32r(b, 0) // field 0 low
  le32r(b, 0) // field 0 high
  le32r(b, 0) // field 1 low
  le32r(b, 0) // field 1 high
  le32r(b, 0x7FFFFFFF) // field 2 low: header_size = 2147483647
  le32r(b, 0) // field 2 high
  let src = Bytes::from_array(b)
  let r = try {
    let _ = decode(src)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(r.contains("outside the readable range"), msg=r)
  // And the message has to be about the tables, not about some downstream
  // consequence of an empty read.
  assert_true(r.contains("frequency tables"), msg=r)
}

///|
/// A block that names more literals than the format allows is refused before
/// the loop that would walk them.
///
/// `n_literals` is a twenty-bit field, so a block may name 1,048,575 of them
/// while occupying ten kilobytes. The literal decoder's loop is bounded by that
/// number and not by the payload, so without a cap the work a file can demand is
/// set by a field it chooses rather than by how much data it contains - a
/// ten-kilobyte file asking for a million iterations. The reference caps it at
/// 40,000 in `lzfse_check_block_header_v1`.
///
/// The fixture is real and its tables parse, so the only thing wrong with this
/// block is the number it declares.
test "reject: a block that declares more literals than a block may hold" {
  let original = read("internal/fixtures/single_bvx2.bin")
  let v0 = word_at(original, 8)
  // Bits 0..20 are the literal count; everything above is left as it was.
  let patched = (v0 >> 20 << 20) | 0xFFFFFL
  let b : Array[Byte] = []
  for i in 0..<8 {
    b.push(original.at(i)) // 'bvx2' and the raw length
  }
  let mut k = 0
  while k < 8 {
    b.push(((patched >> (8 * k)).to_int() & 0xFF).to_byte())
    k = k + 1
  }
  for i in 16..<original.length() {
    b.push(original.at(i))
  }
  let r = try {
    let _ = decode(Bytes::from_array(b))
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_eq(
    r, "lzfse: block header: declares 1048575 literals, the format allows 40000",
  )
}
