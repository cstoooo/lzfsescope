// The Apple Archive block layer.

///|
/// Appends a little-endian four-byte value.
fn le32(b : Array[Byte], v : Int32) -> Unit {
  let mut i = 0
  while i < 4 {
    b.push(((v >> (8 * i)) & 0xFF).to_byte())
    i = i + 1
  }
}

///|
/// Appends a big-endian four-byte value.
fn be32(b : Array[Byte], v : Int32) -> Unit {
  let mut i = 3
  while i >= 0 {
    b.push(((v >> (8 * i)) & 0xFF).to_byte())
    i = i - 1
  }
}

///|
/// Appends `n` bytes of an LZFSE stream that stores them: a `bvx-` block and
/// the end marker.
fn stored_stream(b : Array[Byte], payload : Array[Int32]) -> Unit {
  for v in [0x62, 0x76, 0x78, 0x2D] {
    b.push(v.to_byte())
  }
  le32(b, payload.length())
  for v in payload {
    b.push(v.to_byte())
  }
  for v in [0x62, 0x76, 0x78, 0x24] {
    b.push(v.to_byte())
  }
}

///|
/// The block header is big-endian, and so is the marker's; the stream inside
/// them is not.
///
/// Reading the block header little-endian gives a payload size of
/// 70368744177664, which runs off the end of any small file - the failure that
/// made the byte order worth pinning. The stream's own header is little-endian
/// because every LZFSE header is, and both appear in the same five hundred
/// bytes here.
test "aar: the block headers are big-endian, the stream inside is not" {
  let b : Array[Byte] = []
  // The marker and its header, which stands in for the block header.
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32(b, 0) // version
  be32(b, 4194304) // block size
  be32(b, 0) // reserved
  be32(b, 4) // raw size
  be32(b, 0) // reserved
  be32(b, 16) // compressed size: `bvx-`, a four-byte length, four bytes, `bvx$`
  stored_stream(b, [0xAA, 0xBB, 0xCC, 0xDD])
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.block_size, 4194304L)
  assert_eq(index.blocks.length(), 1)
  assert_eq(index.blocks[0].compressed, true)
  assert_eq(index.blocks[0].raw, 4L)
  assert_eq(index.blocks[0].offset, 28L)
  let payload = aar_decode(src) catch { e => fail(e.to_string()) }
  assert_eq(payload.length(), 4)
  assert_eq(payload.at(1).to_int(), 0xBB)
}

///|
/// The `pbze` header is 28 bytes, and the stream starts exactly there.
///
/// This is the one number no other test pins. The other `pbze` cases build the
/// header by calling `be32` the same number of times the reader reads it, so
/// changing the constant moves the fixture and the reader together and every
/// test still passes - which is how a wrong header length survived a full
/// suite once. Here the payload is placed at a hard-coded 28 and the reader has
/// to agree.
test "aar: the pbze header is 28 bytes" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32(b, 0) // 4:  version
  be32(b, 4194304) // 8:  block size
  be32(b, 0) // 12: reserved
  be32(b, 4) // 16: raw size
  be32(b, 0) // 20: reserved
  be32(b, 16) // 24: compressed size
  assert_eq(b.length(), 28)
  stored_stream(b, [0xAA, 0xBB, 0xCC, 0xDD])
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  // The offset is the assertion that pins the header length: the payload
  // begins where the header ends, so a reader whose header is 16 bytes long
  // starts sixteen bytes early and finds the reserved words instead of `bvx2`.
  assert_eq(index.blocks[0].offset, 28L)
  assert_eq(index.blocks[0].size, 16L)
  let payload = aar_decode(src) catch { e => fail(e.to_string()) }
  assert_eq(payload.length(), 4)
  assert_eq(payload.at(0).to_int(), 0xAA)
}

///|
/// The fields the reader takes from a `pbze` header are the ones at 16 and 24,
/// not the ones at 4 and 12.
///
/// A header where the two positions disagree is the only fixture that can tell
/// a reader using the right offsets from one using the block-header offsets. In
/// the block above they happen to agree, because the raw size is four at both
/// places and the compressed size is sixteen at both.
///
/// Here the bytes at 4 and 12 say 999, which is a size no four-byte file can
/// satisfy, and the reader has to ignore them.
test "aar: the pbze sizes are read from 16 and 24, not from 4 and 12" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32(b, 999) // 4:  would be the raw size if this were a block header
  be32(b, 4194304) // 8:  block size
  be32(b, 999) // 12: would be the payload size if this were a block header
  be32(b, 4) // 16: the real raw size
  be32(b, 0) // 20: reserved
  be32(b, 16) // 24: the real compressed size
  stored_stream(b, [0xAA, 0xBB, 0xCC, 0xDD])
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks[0].raw, 4L)
  assert_eq(index.blocks[0].size, 16L)
  let payload = aar_decode(src) catch { e => fail(e.to_string()) }
  assert_eq(payload.length(), 4)
}

///|
/// A block with no marker is stored, and its payload begins right after the
/// sixteen-byte header.
///
/// This is the shape a `.aar` written with `-b` has for every block whose data
/// did not compress: sixteen bytes of header, then the bytes.
test "aar: a stored block" {
  let b : Array[Byte] = []
  be32(b, 0) // reserved
  be32(b, 8) // raw size
  be32(b, 0) // reserved
  be32(b, 8) // payload size: the same, because it is stored
  for i in 0..<8 {
    b.push((0x40 + i).to_byte())
  }
  let src = Bytes::from_array(b)
  assert_true(is_apple_archive(src), msg="a stored block is an archive")
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks.length(), 1)
  assert_eq(index.blocks[0].compressed, false)
  assert_eq(index.blocks[0].raw, 8L)
  assert_eq(index.blocks[0].offset, 16L)
  let payload = aar_decode(src) catch { e => fail(e.to_string()) }
  assert_eq(payload.length(), 8)
  assert_eq(payload.at(0).to_int(), 0x40)
}

///|
/// A stored block whose two sizes differ reports them apart.
///
/// In the block above the raw size and the payload size are both eight, at
/// offsets four and twelve, so a reader that took the wrong one still got the
/// right answer. A block where they differ is the only fixture that can tell
/// the two apart - and the format does allow it: `raw_size` is what the block
/// contributes to the archive and `payload_size` is what it occupies, and for a
/// stored block those are the same only by construction.
test "aar: a stored block's two sizes are read from their own offsets" {
  let b : Array[Byte] = []
  be32(b, 0) // reserved
  be32(b, 8) // raw size: what this block contributes
  be32(b, 0) // reserved
  be32(b, 4) // payload size: what it occupies
  for i in 0..<4 {
    b.push((0x61 + i).to_byte())
  }
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks[0].raw, 8L)
  assert_eq(index.blocks[0].size, 4L)
  // The block promises eight bytes and carries four, which `aar_decode` has to
  // notice rather than return what it found.
  let r = try {
    let _ = aar_decode(src)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(r.contains("describes 8 bytes and decoded to 4"), msg=r)
}

///|
/// A file that is nothing but the archive payload is an archive.
///
/// `aa convert -a raw` writes exactly this: no block headers, no marker, just
/// `AA01` and the entries. A reader that insisted on a block header would
/// refuse a file `aa` itself produced.
test "aar: a file with no framing at all" {
  let b : Array[Byte] = []
  for v in [0x41, 0x41, 0x30, 0x31] {
    b.push(v.to_byte()) // 'AA01'
  }
  for i in 0..<12 {
    b.push((i + 1).to_byte())
  }
  let src = Bytes::from_array(b)
  assert_true(is_apple_archive(src))
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks.length(), 1)
  assert_eq(index.blocks[0].compressed, false)
  assert_eq(index.blocks[0].raw, 16L)
  let payload = aar_decode(src) catch { e => fail(e.to_string()) }
  assert_eq(payload.length(), 16)
}

///|
/// A block whose two sizes disagree but whose payload is not a stream is
/// refused rather than decoded as one.
///
/// The sizes are the writer's claim; the payload is the evidence. A block that
/// claims to be smaller than it produces and holds no `bvx` anywhere is not
/// something this format writes, and treating it as a stream turns a corrupt
/// file into a confusing error from the LZFSE layer.
test "reject: a compressed block that holds no stream" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32(b, 0)
  be32(b, 4194304)
  be32(b, 0)
  be32(b, 64) // claims 64 bytes out
  be32(b, 0)
  be32(b, 8) // but carries eight
  for i in 0..<8 {
    b.push((0x90 + i).to_byte())
  }
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks[0].compressed, false)
  let r = try {
    let _ = aar_decode(src)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(r.contains("describes 64 bytes and decoded to 8"), msg=r)
}
