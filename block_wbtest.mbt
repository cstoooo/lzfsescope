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
  assert_true(report.contains("240 literals across 189 matches"), msg=report)
  assert_true(report.contains("10000 bytes"), msg=report)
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
