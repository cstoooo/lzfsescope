// The block kinds, built by hand.
//
// The fixtures prove the decoder against Apple's encoder on input this
// repository chose. These prove the parts of the format that input never
// reaches: a block with no literals, a table with a single symbol, a block
// whose payload is empty - and `bvx1`, which no `lzfse`-produced file contains
// at all, so it has to be constructed rather than found.

///|
/// Appends a little-endian four-byte value.
fn le32b(b : Array[Byte], v : Int32) -> Unit {
  let mut i = 0
  while i < 4 {
    b.push(((v >> (8 * i)) & 0xFF).to_byte())
    i = i + 1
  }
}

///|
/// Appends a little-endian eight-byte value.
fn le64b(b : Array[Byte], v : Int64) -> Unit {
  let mut i = 0
  while i < 8 {
    b.push(((v >> (8 * i)).to_int() & 0xFF).to_byte())
    i = i + 1
  }
}

///|
/// A `bvx-` block produces its bytes verbatim.
///
/// The raw form is what the encoder writes for incompressible input, and it is
/// the one block kind that carries no state at all. Zero bytes is legal:
/// `empty.lzfse` is a stream whose only block is an empty raw block.
test "lzfse: a bvx- block copies its body" {
  let b : Array[Byte] = []
  for v in [0x62, 0x76, 0x78, 0x2D] {
    b.push(v.to_byte()) // 'bvx-'
  }
  le32b(b, 5)
  for v in [0x10, 0x20, 0x30, 0x40, 0x50] {
    b.push(v.to_byte())
  }
  for v in [0x62, 0x76, 0x78, 0x24] {
    b.push(v.to_byte()) // 'bvx$'
  }
  let got = decode(Bytes::from_array(b)) catch { e => fail(e.to_string()) }
  assert_eq(got.length(), 5)
  assert_eq(got.at(0).to_int(), 0x10)
  assert_eq(got.at(4).to_int(), 0x50)
}

///|
/// Several blocks arrive in order, and a zero-length one contributes nothing.
///
/// A stream is a sequence, and the decoder runs the blocks in the file's
/// order. An empty block in the middle is the case that a loop which stops at
/// the first zero-size result would end early on.
test "lzfse: blocks of zero length do not end the stream" {
  let b : Array[Byte] = []
  // 0 bytes of raw.
  for v in [0x62, 0x76, 0x78, 0x2D] {
    b.push(v.to_byte())
  }
  le32b(b, 0)
  // 2 bytes of raw.
  for v in [0x62, 0x76, 0x78, 0x2D] {
    b.push(v.to_byte())
  }
  le32b(b, 2)
  for v in [0xAA, 0xBB] {
    b.push(v.to_byte())
  }
  // Another empty one.
  for v in [0x62, 0x76, 0x78, 0x2D] {
    b.push(v.to_byte())
  }
  le32b(b, 0)
  for v in [0x62, 0x76, 0x78, 0x24] {
    b.push(v.to_byte())
  }
  let got = decode(Bytes::from_array(b)) catch { e => fail(e.to_string()) }
  assert_eq(got.length(), 2)
  assert_eq(got.at(0).to_int(), 0xAA)
}

///|
/// A `bvx2` block balances its two payloads against its declared size.
///
/// The literal count, the match count and the two payload lengths are separate
/// fields in the header, and a decoder that mixed up any two of them still
/// produces a stream that runs to the end without raising. What distinguishes
/// them is the arithmetic: every literal is one byte, every match is at least
/// three, and the block's declared output size is the total.
///
/// The block is the first one out of `text10k.lzfse`, committed on its own so
/// that the numbers here are a property of the file rather than of this
/// decoder.
test "lzfse: a bvx2 block's header fields agree with its declared size" {
  let block = read("internal/fixtures/single_bvx2.bin")
  let report = inspect(block) catch { e => fail(e.to_string()) }
  // 240 literals and 189 matches in 10000 bytes. The matches have to account
  // for the difference: 10000 - 240 = 9760 bytes over 189 matches.
  //
  // The whole line. Three `contains` calls would have passed on a report that
  // printed those numbers in the wrong order or attached the wrong one to the
  // wrong noun, which is the only way this line can be wrong.
  assert_eq(
    report, "block 0: entropy-coded, 10000 bytes, 240 literals across 189 matches\n1 blocks, 10000 bytes decoded\n",
  )
  let decoded = decode(block) catch { e => fail(e.to_string()) }
  let want = read("internal/fixtures/text10k.raw")
  if decoded.length() != want.length() {
    fail("decoded \{decoded.length()} bytes, plaintext is \{want.length()}")
  }
  let mut i = 0
  while i < want.length() {
    if decoded.at(i) != want.at(i) {
      fail("byte \{i} differs")
    }
    i = i + 1
  }
}

///|
/// The real block with its three 64-bit words replaced whole.
///
/// The frequency tables and payloads are the fixture's own, so the block still
/// parses and the fields under test are the only numbers this test wrote. That
/// is what makes it a test of the field offsets rather than of the whole block:
/// everything else about this input is known good.
fn inspect_with_words(
  n_raw : Int32,
  v0 : Int64,
  v1 : Int64,
  v2 : Int64,
) -> String raise {
  let original = read("internal/fixtures/single_bvx2.bin")
  let b : Array[Byte] = []
  for i in 0..<4 {
    b.push(original.at(i)) // 'bvx2'
  }
  le32b(b, n_raw)
  le64b(b, v0)
  le64b(b, v1)
  le64b(b, v2)
  for i in 32..<original.length() {
    b.push(original.at(i))
  }
  inspect(Bytes::from_array(b))
}

///|
/// The fields `inspect` prints, each placed where no other field shares its bits.
///
/// The fixture above is one real header, and a header is a *product*: every
/// field holds some value, so a decoder that read `n_literals` from the match
/// field is caught only because those two happen to differ. A decoder that
/// reads it from a neighbouring field with the same value is not caught at all.
/// That is the fixture's blind spot.
///
/// So one field is moved at a time to a number nothing else in the header holds,
/// and at a value that only its own width can represent. A mask one bit too wide
/// or too narrow then shows up as a wrong number rather than as an overrun
/// somewhere else.
test "lzfse: each bvx2 header field is read from its own bit offset" {
  // Three numbers that appear nowhere else in this header, and that are legal:
  // both counts are capped by the format, so the distinctive values have to be
  // under the cap. 39999 is the largest legal literal count and 9999 the
  // largest legal match count, and neither equals the fixture's 240 or 189.
  //
  //   n_literals = 39999 (bits 0..20)
  //   n_literal_payload = the fixture's own, because the payload has to still
  //   be there (bits 20..40)
  //   n_matches = 9999 (40..60), literal_bits = -7 stored as 0 (60..63)
  let original = read("internal/fixtures/single_bvx2.bin")
  let orig_v0 = word_at(original, 8)
  let n_literal_payload = (orig_v0 >> 20) & 0xFFFFFL
  let v0 : Int64 = 39999L | (n_literal_payload << 20) | (9999L << 40)
  let v1 : Int64 = word_at(original, 16)
  let v2 : Int64 = word_at(original, 24)
  let report = inspect_with_words(10000, v0, v1, v2) catch {
    e => fail(e.to_string())
  }
  // The whole line, not a substring of it. `inspect` prints three of the
  // sixteen fields; the other thirteen are what the state test below is for.
  assert_eq(
    report, "block 0: entropy-coded, 10000 bytes, 39999 literals across 9999 matches\n1 blocks, 10000 bytes decoded\n",
  )
}

///|
/// The three starting states `inspect` unpacks and never prints.
///
/// A starting state is an index into a table of 64, 64 or 256 entries. Reading
/// one from the wrong bit offset lands on a number that is legal for some other
/// table - and then the decoder runs happily with the wrong starting symbol and
/// produces wrong bytes hundreds of positions later, far from the header that
/// caused it. Reading one with a mask too wide does the same thing without even
/// landing out of range.
///
/// The only way to see either is to make one state at a time impossible, so
/// that stepping off its offset lands on a value that *is* legal and the
/// decoder proceeds instead of raising. Each call below sets one state to a
/// number that is out of range for the table it belongs to and legal for the
/// other two, so the error names exactly the number this test wrote when the
/// field is read correctly, and names nothing when it is not.
///
/// Patching the real block rather than synthesising one keeps the frequency
/// tables, the payloads and the header size honest: the fixture parses, so the
/// only thing that can be wrong when the decoder raises is the state under test.
fn decode_with_states(
  l_state : Int64,
  m_state : Int64,
  d_state : Int64,
) -> String raise {
  let original = read("internal/fixtures/single_bvx2.bin")
  // The three packed words are at 8, 16 and 24: four bytes of magic, four of
  // raw length, then twenty-four of fields.
  let v2_at = 24
  let old_v2 = word_at(original, v2_at)
  let header_size = old_v2 & 0xFFFF_FFFFL
  let patched_v2 = header_size |
    (l_state << 32) |
    (m_state << 42) |
    (d_state << 52)
  let b : Array[Byte] = []
  for i in 0..<v2_at {
    b.push(original.at(i))
  }
  le64b(b, patched_v2)
  for i in (v2_at + 8)..<original.length() {
    b.push(original.at(i))
  }
  try {
    let _ = decode(Bytes::from_array(b))
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
}

///|
/// 200 is out of range for the 64-entry L table and inside the 256-entry D
/// table. Read from the distance offset it is legal, so the decoder would carry
/// on instead of raising, and this test would see a decode rather than an error.
test "lzfse: the l state is read from bits 32..42" {
  let r = decode_with_states(200L, 0L, 0L)
  assert_true(r.contains("fse: value state: value 200"), msg=r)
}

///|
/// The same argument for the M table, which shares the L table's 64 entries but
/// not its offset. A decoder that read both from one place would pass the L
/// test and fail this one.
test "lzfse: the m state is read from bits 42..52" {
  let r = decode_with_states(0L, 200L, 0L)
  assert_true(r.contains("fse: value state: value 200"), msg=r)
}

///|
/// And for the D table, which holds 256 entries and so rejects a larger number.
/// 300 is out of range for all three tables, and what makes this a test of the
/// offset rather than of the range is that the other two states are zero: a
/// decoder reading this field from either of their offsets gets zero, decodes
/// the fixture normally, and returns bytes instead of an error.
test "lzfse: the d state is read from bits 52..62" {
  let r = decode_with_states(0L, 0L, 300L)
  assert_true(r.contains("fse: value state: value 300"), msg=r)
}

///|
/// A state field is ten bits, so the bits above it belong to nothing.
///
/// The three states end at bit 62 and the last two bits of the word are unused.
/// A decoder that masked twelve bits would fold those two into `d_state` and
/// read a state that is not in the header at all. Putting ones there is how to
/// see it: if the mask is ten bits the fixture still decodes, and if it is
/// wider the distance state becomes 1023 and the decoder says so.
test "lzfse: the two bits above the last state are not part of it" {
  let original = read("internal/fixtures/single_bvx2.bin")
  let v2_at = 24
  // Bits 62 and 63 of the word, which no field claims.
  let b : Array[Byte] = []
  for i in 0..<v2_at {
    b.push(original.at(i))
  }
  le64b(b, word_at(original, v2_at) | (3L << 62))
  for i in (v2_at + 8)..<original.length() {
    b.push(original.at(i))
  }
  let got = decode(Bytes::from_array(b)) catch { e => fail(e.to_string()) }
  let want = read("internal/fixtures/text10k.raw")
  assert_eq(got.length(), want.length())
  let mut i = 0
  while i < want.length() {
    if got.at(i) != want.at(i) {
      fail("byte \{i} differs once the unused high bits are set")
    }
    i = i + 1
  }
}

///|
/// Reads one little-endian 64-bit word at a byte offset.
fn word_at(src : Bytes, at : Int32) -> Int64 {
  let mut v : Int64 = 0L
  let mut i = 0
  while i < 8 {
    v = v | (src.at(at + i).to_int().to_int64() << (8 * i))
    i = i + 1
  }
  v
}

///|
/// Converts a `bvx2` block from a fixture into the equivalent `bvx1` block.
///
/// The two are the same block with different headers: `bvx2` packs the fields
/// into three 64-bit words and compresses the frequency tables, `bvx1` writes
/// seven 32-bit fields, three bit counts, nine 16-bit states and four tables of
/// sixteen-bit integers. The payloads are byte-identical and in the same order,
/// so a conversion is a header rewrite and the two blocks must decode to the
/// same output.
///
/// This is how the `bvx1` path is tested at all. The reference *encoder* never
/// writes a `bvx1` block - it builds the uncompressed header in memory and
/// compresses it, which is what `bvx2` is - so no `lzfse`-produced file
/// anywhere contains one. The format defines it, the reference decoder reads it,
/// and this is the only way to hand a decoder a valid one.
fn v1_from_v2(v2 : Bytes) -> Bytes raise {
  let v0 = word_at(v2, 8)
  let w1 = word_at(v2, 16)
  let w2 = word_at(v2, 24)
  // The low half of the word at offset 4, which is the raw length: a `bvx2`
  // block has magic, then a four-byte length, then the three packed words. The
  // mask is `Int64` so that a length with its top bit set stays a length.
  let n_raw = (word_at(v2, 4) & 0xFFFF_FFFFL).to_int()
  let n_literals = ((v0 >> 0) & 0xFFFFFL).to_int()
  let n_literal_payload = ((v0 >> 20) & 0xFFFFFL).to_int()
  let n_matches = ((v0 >> 40) & 0xFFFFFL).to_int()
  let literal_bits = (((v0 >> 60) & 7L) - 7L).to_int()
  let n_lmd_payload = ((w1 >> 40) & 0xFFFFFL).to_int()
  let lmd_bits = (((w1 >> 60) & 7L) - 7L).to_int()
  let header_size = (w2 & 0xFFFF_FFFFL).to_int()
  let l_state = ((w2 >> 32) & 0x3FFL).to_int()
  let m_state = ((w2 >> 42) & 0x3FFL).to_int()
  let d_state = ((w2 >> 52) & 0x3FFL).to_int()
  // The tables have to be decompressed to be written out, and that needs the
  // same reader the decoder uses. Copying its result here is what makes this a
  // conversion rather than a second implementation.
  let freq = decode_frequency_tables(v2[32:header_size].to_owned()) catch {
    e => fail("conversion: \{e.to_string()}")
  }
  let b : Array[Byte] = []
  for v in [0x62, 0x76, 0x78, 0x31] {
    b.push(v.to_byte()) // 'bvx1'
  }
  le32b(b, n_raw.to_int())
  le32b(b, n_literal_payload + n_lmd_payload) // n_payload_bytes
  le32b(b, n_literals)
  le32b(b, n_matches)
  le32b(b, n_literal_payload)
  le32b(b, n_lmd_payload)
  le32b(b, literal_bits)
  for k in 0..<4 {
    let s = ((w1 >> (10 * k)) & 0x3FFL).to_int()
    b.push((s & 0xFF).to_byte())
    b.push(((s >> 8) & 0xFF).to_byte())
  }
  le32b(b, lmd_bits)
  for s in [l_state, m_state, d_state] {
    b.push((s & 0xFF).to_byte())
    b.push(((s >> 8) & 0xFF).to_byte())
  }
  for table in freq {
    for value in table {
      b.push((value & 0xFF).to_byte())
      b.push(((value >> 8) & 0xFF).to_byte())
    }
  }
  if b.length().to_int64() != V1_HEADER_SIZE {
    fail(
      "conversion wrote \{b.length()} header bytes, the format defines \{V1_HEADER_SIZE}",
    )
  }
  // The payloads, unchanged and in the same order.
  for i in header_size..<v2.length() {
    b.push(v2.at(i))
  }
  Bytes::from_array(b)
}

///|
/// A `bvx1` block decodes to what the same block decodes to as a `bvx2`.
///
/// The block type is legal, this decoder used to refuse it, and no file Apple
/// ships contains one, so nothing before this test could tell whether the
/// implementation was right. Converting a real block is the whole test: the
/// payloads are the same bytes, so any difference in the output is a difference
/// in how the header was read.
///
/// The two are compared byte for byte against each other *and* against the
/// committed plaintext, because two readers agreeing on a wrong answer is
/// exactly what a shared code path with a bad field would produce.
test "lzfse: a bvx1 block decodes the same as the bvx2 it came from" {
  let original = read("internal/fixtures/single_bvx2.bin")
  let want = read("internal/fixtures/text10k.raw")
  let as_v2 = decode(original) catch { e => fail("v2: \{e.to_string()}") }
  let v1_block = v1_from_v2(original)
  let as_v1 = decode(v1_block) catch { e => fail("v1: \{e.to_string()}") }
  assert_eq(as_v1.length(), want.length())
  assert_eq(as_v1.length(), as_v2.length())
  let mut i = 0
  while i < want.length() {
    if as_v1.at(i) != want.at(i) {
      fail(
        "byte \{i}: bvx1 gives 0x\{hex(as_v1.at(i).to_int())}, plaintext has 0x\{hex(want.at(i).to_int())}",
      )
    }
    if as_v1.at(i) != as_v2.at(i) {
      fail("byte \{i}: the two block versions disagree")
    }
    i = i + 1
  }
}

///|
/// The same conversion on a stream of several blocks, and the sizes agree.
///
/// One block proves the header fields are read. A stream proves the cursor is
/// left in the right place afterwards: `bvx1` and `bvx2` headers are different
/// lengths, so a reader that consumed the wrong number of bytes would lose
/// alignment and fail on the *next* block rather than on this one.
test "lzfse: a multi-block stream converts to bvx1 block by block" {
  let original = read("internal/fixtures/noise100k.lzfse")
  // Walk the stream, converting each `bvx2` block and copying everything else
  // through unchanged.
  let out : Array[Byte] = []
  let mut pos = 0
  let mut converted = 0
  while pos < original.length() {
    if original.length() - pos < 4 {
      fail(
        "the walk left \{original.length() - pos} bytes at \{pos}, which is not a block",
      )
    }
    let magic = original.at(pos).to_int() |
      (original.at(pos + 1).to_int() << 8) |
      (original.at(pos + 2).to_int() << 16) |
      (original.at(pos + 3).to_int() << 24)
    if magic == 0x32787662 {
      // 'bvx2': find its extent from its own header, then convert it.
      let w2 = word_at(original, pos + 24)
      let header_size = (w2 & 0xFFFF_FFFFL).to_int()
      let n_literal = ((word_at(original, pos + 8) >> 20) & 0xFFFFFL).to_int()
      let n_lmd = ((word_at(original, pos + 16) >> 40) & 0xFFFFFL).to_int()
      let end = pos + header_size + n_literal + n_lmd
      let block = v1_from_v2(original[pos:end].to_owned())
      for x in block {
        out.push(x)
      }
      converted = converted + 1
      pos = end
    } else if magic == 0x24787662 {
      // 'bvx$': the end marker, and the last thing in the stream.
      for i in pos..<original.length() {
        out.push(original.at(i))
      }
      pos = original.length()
    } else {
      fail(
        "block at \{pos} has magic 0x\{hex(magic)}, which this walker does not handle; add it or use a fixture of bvx2 blocks only",
      )
    }
  }
  if converted < 3 {
    fail("expected several bvx2 blocks in this fixture, converted \{converted}")
  }
  let got = decode(Bytes::from_array(out)) catch {
    e => fail("converted stream: \{e.to_string()}")
  }
  let want = read("internal/fixtures/noise100k.raw")
  assert_eq(got.length(), want.length())
  let mut i = 0
  while i < want.length() {
    if got.at(i) != want.at(i) {
      fail("byte \{i} of \{want.length()} differs")
    }
    i = i + 1
  }
}

///|
/// `inspect` and `stream_size` read a `bvx1` block as they read a `bvx2` one.
///
/// Both were changed to take the shared header path, and neither had a test
/// that reached a `bvx1` block: every fixture is `bvx2`, because that is what
/// the encoder writes. A reader that handled `bvx1` in `decode` but left
/// `stream_size` rejecting it would pass every test above while making the
/// cheap size check unusable on exactly the blocks that need it least often.
///
/// The answer must also be *the same* as for the block it was converted from.
/// The two headers hold the same numbers in different places, so any difference
/// in what these functions report is a difference in how a header was read.
test "lzfse: inspect and stream_size read a bvx1 block" {
  let original = read("internal/fixtures/single_bvx2.bin")
  let converted = v1_from_v2(original)
  assert_eq(
    inspect(converted) catch {
      e => fail(e.to_string())
    },
    inspect(original) catch {
      e => fail(e.to_string())
    },
  )
  assert_eq(
    stream_size(converted) catch {
      e => fail(e.to_string())
    },
    stream_size(original) catch {
      e => fail(e.to_string())
    },
  )
  // And the number itself, so that two functions agreeing on a wrong answer
  // would still be caught by the fixture's known expansion.
  assert_eq(stream_size(converted) catch { e => fail(e.to_string()) }, 10000L)
}

///|
/// A `bvx1` block whose frequency tables do not fill their states is refused.
///
/// A `bvx2` block's tables are checked by the compression code that reads them.
/// A `bvx1` block's are plain integers, so nothing decodes them and the check
/// has to be made explicitly - otherwise a table whose counts add up to less
/// than the state space builds a table with uninitialised states, and the block
/// decodes to plausible-looking wrong bytes.
///
/// The conversion helper is what makes this reachable: it writes a real block's
/// tables, so corrupting one count is the only difference from a block that
/// decodes correctly.
test "reject: a bvx1 block whose frequency tables do not add up" {
  let converted = v1_from_v2(read("internal/fixtures/single_bvx2.bin"))
  // The literal table is the last of the four and holds 256 counts, so it ends
  // at the end of the header. The first count is the first two bytes of it.
  let literal_table_at = V1_HEADER_SIZE.to_int() - 256 * 2
  let b : Array[Byte] = []
  for i in 0..<literal_table_at {
    b.push(converted.at(i))
  }
  // Bump the first literal count by one. The literal table must sum to 1024;
  // this makes it 1025, which is as wrong as 1023 and easier to see.
  let lo = converted.at(literal_table_at).to_int()
  let hi = converted.at(literal_table_at + 1).to_int()
  let first = (hi << 8) | lo
  let bumped = first + 1
  b.push((bumped & 0xFF).to_byte())
  b.push(((bumped >> 8) & 0xFF).to_byte())
  for i in (literal_table_at + 2)..<converted.length() {
    b.push(converted.at(i))
  }
  let r = try {
    let _ = decode(Bytes::from_array(b))
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_eq(
    r, "lzfse: frequency table: literal sums to 1025, the format needs 1024",
  )
}

///|
/// A `bvx1` block's two bit counts are signed, and the fixture proves it.
///
/// `literal_bits` and `lmd_bits` say how many bits of the final accumulator are
/// left over, and they are `int32_t` because the answer is normally negative:
/// the encoder bias is seven, so a block that ended mid-byte stores `-7`..`0`.
/// Reading them unsigned gives 4294967289 instead, and the bit stream then tries
/// to read four billion bits it does not have.
///
/// This is checked through a real block rather than by calling the reader,
/// because the value's whole meaning is what it does to the stream. Converting
/// a real `bvx2` block writes its counts at the `bvx1` offsets, so a reader that
/// got the signedness wrong decodes this block incorrectly and one that got the
/// offsets wrong crashes into the states after it.
test "lzfse: a bvx1 block's bit counts are signed" {
  let converted = v1_from_v2(read("internal/fixtures/single_bvx2.bin"))
  // The header opens with magic and six 32-bit fields - raw length, payload
  // length, literal count, match count, literal payload length, LMD payload
  // length - so `literal_bits` begins at byte 28. Read it with the same accessor
  // the block reader uses, so that "signed" means the same thing to the test as
  // to the decoder.
  let at_28 = Cursor::{ bytes: converted[28:].to_owned(), pos: 0, }
  let signed = at_28.i32("test: literal bits")
  if signed >= 0 {
    fail(
      "this fixture's literal_bits is \{signed}, so it does not exercise the negative case; pick a block that ends mid-byte",
    )
  }
  // The block still decodes, which it can only do if the count was read as a
  // small negative number and not as the four-billion version of itself.
  let got = decode(converted) catch { e => fail(e.to_string()) }
  assert_eq(got.length(), 10000)
}
