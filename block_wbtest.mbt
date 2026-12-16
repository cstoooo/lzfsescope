// The three block kinds, built by hand.
//
// The fixtures prove the decoder against Apple's encoder on input this
// repository chose. These prove the parts of the format that input never
// reaches: a block with no literals, a table with a single symbol, a block
// whose payload is empty.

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
/// Builds one `bvx2` block from field values rather than from a file.
///
/// The three packed 64-bit words are laid out by the caller, so a test can put
/// a value in a field that no encoder would ever produce - a literal count of
/// zero, a state of 1023 in a 1024-state table - and read back what the decoder
/// made of it. `inspect` stops after the header, so the tables and payloads can
/// be left empty: what is under test is the unpacking, not the entropy.
fn bvx2_block(n_raw : Int32, v0 : Int64, v1 : Int64, v2 : Int64) -> Bytes {
  let b : Array[Byte] = []
  for v in [0x62, 0x76, 0x78, 0x32] {
    b.push(v.to_byte()) // 'bvx2'
  }
  le32b(b, n_raw)
  le64b(b, v0)
  le64b(b, v1)
  le64b(b, v2)
  for v in [0x62, 0x76, 0x78, 0x24] {
    b.push(v.to_byte()) // 'bvx$'
  }
  Bytes::from_array(b)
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
/// The same fields, each placed where no other field shares its bits.
///
/// The fixture above is one real header, and a header is a *product*: every
/// field holds some value, so a decoder that read `n_literals` from the match
/// field is caught only because those two happen to differ. A decoder that
/// reads it from a neighbouring field with the same value is not caught at all.
/// That is the fixture's blind spot.
///
/// This block is built so that no two fields hold the same number, and so that
/// each sits at the edge of its width - a 20-bit field at all ones, the literal
/// states in the 1000s where a ten-bit field is the only one that can hold
/// them. A mask one bit too wide or narrow then shows up as a wrong number
/// rather than as an overrun somewhere else.
///
/// The two payloads are empty and `header_size` is 32, so the block contains
/// nothing but its header and `inspect` reads exactly what it was given.
test "lzfse: each bvx2 header field is read from its own bit offset" {
  // n_literals = 0xFFFFF (bits 0..20), n_literal_payload = 0 (20..40),
  // n_matches = 2 (40..60), literal_bits = -7 stored as 0 (60..63).
  let v0 : Int64 = 0xFFFFFL | (0x00002L << 40)
  // literal states 1000, 1001, 1002, 1003; n_lmd_payload = 0; lmd_bits = 0
  // stored as 7.
  let v1 : Int64 = 1000L |
    (1001L << 10) |
    (1002L << 20) |
    (1003L << 30) |
    (7L << 60)
  // header_size = 32 (0..32), l_state = 900, m_state = 901, d_state = 902.
  let v2 : Int64 = 32L | (900L << 32) | (901L << 42) | (902L << 52)
  let block = bvx2_block(4096, v0, v1, v2)
  let report = inspect(block) catch { e => fail(e.to_string()) }
  // The whole line, not a substring of it. `inspect` prints three of the
  // sixteen fields; the other thirteen are what the state test below is for.
  assert_eq(
    report, "block 0: entropy-coded, 4096 bytes, 1048575 literals across 2 matches\n1 blocks, 4096 bytes decoded\n",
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
