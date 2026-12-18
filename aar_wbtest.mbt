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
  // The raw size has to exceed the stream for the block to count as
  // compressed: a `bvx-` block costs sixteen bytes of overhead, so a block
  // declaring four would not be compressed in any real file.
  be32(b, 64) // raw size
  be32(b, 0) // reserved
  be32(b, 16) // compressed size: `bvx-`, a four-byte length, four bytes, `bvx$`
  stored_stream(b, [0xAA, 0xBB, 0xCC, 0xDD])
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.block_size, 4194304L)
  assert_eq(index.blocks.length(), 1)
  assert_eq(index.blocks[0].compressed, true)
  assert_eq(index.blocks[0].raw, 64L)
  assert_eq(index.blocks[0].offset, 28L)
  // The stream is real but four bytes short of what the block declares, and
  // that mismatch is what `aar_decode` reports.
  let r = try {
    let _ = aar_decode(src)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_eq(
    r, "aar: block: the block at 28 describes 64 bytes and decoded to 4",
  )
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
  be32(b, 64) // 16: raw size, larger than the stream so the block is compressed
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
  assert_eq(index.blocks[0].compressed, true)
}

///|
/// The fields the reader takes from a `pbze` header are the ones at 16 and 24,
/// not the ones at 4 and 12.
///
/// A header where the two positions disagree is the only fixture that can tell
/// a reader using the right offsets from one using the block-header offsets. In
/// the block above they happen to agree, because the raw size is 64 at both
/// places and the compressed size is 16 at both - the same numbers, written into
/// the block-header offsets as well as the marked ones.
///
/// Here the bytes at 4 and 12 say 999, which is a size no twenty-eight-byte file
/// can satisfy, and the reader has to ignore them.
test "aar: the pbze sizes are read from 16 and 24, not from 4 and 12" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32(b, 999) // 4:  would be the raw size if this were a block header
  be32(b, 4194304) // 8:  block size
  be32(b, 999) // 12: would be the payload size if this were a block header
  be32(b, 64) // 16: the real raw size
  be32(b, 0) // 20: reserved
  be32(b, 16) // 24: the real compressed size
  stored_stream(b, [0xAA, 0xBB, 0xCC, 0xDD])
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  // The two numbers the reader has to ignore are 999 at offset 4 and 999 at
  // offset 12. Taking either would make the payload size exceed the file.
  assert_eq(index.blocks[0].raw, 64L)
  assert_eq(index.blocks[0].size, 16L)
  assert_eq(index.blocks[0].compressed, true)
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
  assert_eq(r, "aar: block: the block at 16 describes 8 bytes and decoded to 4")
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
  // The sizes say compressed. Whether the payload really is a stream is not
  // something `aar_index` answers, and guessing from the first four bytes is
  // how a valid archive gets rejected, so the error surfaces at decode time.
  assert_eq(index.blocks[0].compressed, true)
  let r = try {
    let _ = aar_decode(src)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  // The whole message, so this test says the eight bytes of `0x90`-`0x97` were
  // handed to the LZFSE layer and refused there by their first four: 90, 91,
  // 92, 93 read little-endian is 0x93929190. `contains("magic")` would also
  // pass if `aar_index` had decided this was not a stream at all.
  assert_eq(r, "not an LZFSE, LZVN or Apple Archive stream: magic 0x93929190")
}

///|
/// A stored block whose payload begins with `bvx2` is still a stored block.
///
/// A stored block is a slice of the archive payload, the archive payload holds
/// file data, and a slice can begin with those four bytes by coincidence. One
/// did, at offset 208 of a 300 kB block on the machine this was written on, so
/// a block boundary landing there is a real possibility rather than a contrived
/// one.
///
/// The reader used to decide compression by sniffing the payload, which made
/// this archive fail: it handed eight bytes of file data to the LZFSE decoder
/// and reported a corrupt stream on a file that is perfectly valid. The
/// decision is now made from the two sizes, which is what the header says.
test "aar: a stored block whose payload begins with bvx2" {
  let b : Array[Byte] = []
  // Block 1: stored, and it contributes the entry header the payload needs.
  be32(b, 0)
  be32(b, 8)
  be32(b, 0)
  be32(b, 8)
  for v in [0x41, 0x41, 0x30, 0x31, 0x00, 0x00, 0x00, 0x00] {
    b.push(v.to_byte())
  }
  // Block 2: stored, and its data happens to start with the LZFSE magic.
  be32(b, 0)
  be32(b, 8)
  be32(b, 0)
  be32(b, 8)
  for v in [0x62, 0x76, 0x78, 0x32, 0x01, 0x02, 0x03, 0x04] {
    b.push(v.to_byte())
  }
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks.length(), 2)
  assert_eq(index.blocks[0].compressed, false)
  assert_eq(
    index.blocks[1].compressed,
    false,
    msg="sizes are equal, so this block is stored",
  )
  let payload = aar_decode(src) catch { e => fail(e.to_string()) }
  assert_eq(payload.length(), 16)
  assert_eq(payload.at(8).to_int(), 0x62)
}

///|
/// A marked block whose two sizes are equal is stored, even with the marker.
///
/// `aa archive` writes the `pbze` marker on blocks whose data did not
/// compress, with `raw_size == payload_size` and the archive bytes after the
/// header. A 300 kB archive on this machine is exactly one such block. Treating
/// "has a marker" as "is compressed" would decode those bytes as a stream.
test "aar: a marked block with equal sizes is stored" {
  let b : Array[Byte] = []
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32(b, 0) // version
  be32(b, 4194304) // block size
  be32(b, 0) // reserved
  be32(b, 8) // raw size
  be32(b, 0) // reserved
  be32(b, 8) // payload size: equal, so stored
  for v in [0x41, 0x41, 0x30, 0x31, 0x11, 0x22, 0x33, 0x44] {
    b.push(v.to_byte())
  }
  let src = Bytes::from_array(b)
  let index = aar_index(src) catch { e => fail(e.to_string()) }
  assert_eq(index.blocks[0].compressed, false)
  let payload = aar_decode(src) catch { e => fail(e.to_string()) }
  assert_eq(payload.length(), 8)
  assert_eq(payload.at(4).to_int(), 0x11)
}

///|
/// `aar_inspect` describes an archive's blocks without decoding them.
///
/// Nothing exercised this function before, and it is the one part of the archive
/// layer a caller reads as text: the totals it prints are the numbers someone
/// uses to decide whether a file is what they think it is. A reader that added
/// the compressed and stored byte counts to the wrong accumulator, or printed
/// the payload offset instead of where the payload starts past the marker, would
/// still produce output that looks right.
///
/// The archive is built here rather than read from a file, so every number in
/// the expected text is one this test put in the header.
test "aar: aar_inspect reports the blocks and the totals" {
  let b : Array[Byte] = []
  // A compressed block: `pbze`, 28-byte header, a four-byte stream that declares
  // more than it produces so the block counts as compressed.
  for v in [0x70, 0x62, 0x7A, 0x65] {
    b.push(v.to_byte())
  }
  be32(b, 0) // version
  be32(b, 4194304) // block size
  be32(b, 0) // reserved
  be32(b, 600) // raw size
  be32(b, 0) // reserved
  be32(b, 16) // payload size
  stored_stream(b, [0xAA, 0xBB, 0xCC, 0xDD])
  // A stored block: no marker, 16-byte header.
  be32(b, 0)
  be32(b, 10) // raw size
  be32(b, 0)
  be32(b, 10) // payload size, the same, so stored
  for i in 0..<10 {
    b.push((0x60 + i).to_byte())
  }
  let report = aar_inspect(Bytes::from_array(b)) catch {
    e => fail(e.to_string())
  }
  // The whole text. Two compressed-looking blocks would be a different report,
  // and the two byte totals are the numbers a caller acts on.
  assert_eq(
    report, "2 blocks (1 compressed), 610 bytes of archive, 16 compressed and 10 stored\nblock size 4194304\nblock 0: lzfse, 600 bytes from 16 at 28\nblock 1: stored, 10 bytes from 10 at 60\n",
  )
}
