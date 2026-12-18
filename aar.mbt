// Apple Archive: the container `.aar` files use.
//
// Apple Archive is the archive format `aa`, `ditto` and the `.ipsw` update
// pipeline write, and `.aar` is one of its encodings. This file reads the
// encoding whose payload is written in blocks, which is what the `.aar` files
// on a shipped system use.
//
// A file is a sequence of blocks, and every block is a sixteen-byte header
// followed by its payload:
//
//     u32 reserved                    zero
//     u32 raw_size                    bytes this block produces
//     u32 reserved                    zero
//     u32 payload_size                bytes the payload occupies
//     bytes[payload_size]
//
// The payload is one of two things, and the header does not say which; only the
// payload does:
//
//   * An LZFSE stream, which starts `bvx2`, `bvx-` or `bvxn`. In every file
//     here it is also introduced by a `pbze` marker with twenty-four more
//     bytes of header, and that marker is *outside* `payload_size`:
//
//         u32 'p','b','z','e'
//         u32 version                 0 in every file here
//         u32 block_size              the writer's block size, 4 MiB by default
//         u32 reserved                zero
//         u32 raw_size                the same value as the block header's
//         u32 reserved                zero
//         u32 compressed_size         the same value as the block header's
//
//   * The bytes as they are. Then `payload_size` equals `raw_size`.
//
// `payload_size` equal to `raw_size` means stored in every file here, but a
// stream that grew would break that, so this reader looks at the payload
// instead: `bvx` after the optional marker is a stream, anything else is
// stored.
//
// **The numbers in both headers are big-endian.** Every other part of this
// library is little-endian, because LZFSE's own headers are. Reading these the
// same way gives a block size of 70368744177664 and a payload that runs off the
// end of the file, which is what this reader did before the layout was worked
// out against files `aa` wrote at a known block size.
//
// A file need not have any blocks at all. `aa convert -a raw` writes the
// archive payload with no framing whatsoever, and the payload is recognised by
// its own first four bytes, `AA01`.
//
// The payload is the archive itself: entry headers introduced by `AA01`, each
// followed by its fields and, for a file, its data. This module does not parse
// that layer - it is a second format with its own header encoding - and returns
// the payload for a caller who does.

///|
/// The four bytes a compressed block's stream is introduced by, read
/// big-endian the way the rest of the block header is: 'p','b','z','e'.
const AAR_MAGIC_PBZE : Int64 = 0x70627A65L

///|
/// The four bytes an archive entry header begins with: 'A','A','0','1'.
const AAR_ENTRY_PREFIX : Int64 = 0x41413031L

///|
/// What a block's header occupies.
const AAR_BLOCK_HEADER_SIZE : Int32 = 16

///|
/// What a `pbze` marker occupies.
const AAR_PBZE_HEADER_SIZE : Int32 = 28

///|
/// One block.
pub(all) struct AarBlock {
  /// Where the block's payload starts in the file, past any marker.
  offset : Int64
  /// How many bytes the payload occupies.
  size : Int64
  /// How many bytes the block contributes to the archive payload.
  raw : Int64
  /// Whether the payload is an LZFSE stream.
  compressed : Bool
}

///|
/// What an Apple Archive's block structure says, without decoding anything.
pub(all) struct AarIndex {
  /// The block size the writer used, from the first compressed block. Zero for
  /// a file with no compressed blocks.
  block_size : Int64
  /// The blocks, in file order.
  blocks : Array[AarBlock]
}

///|
/// Reads an Apple Archive's block structure.
///
/// Every block's size is checked against the file length, so a caller can ask
/// what a file would cost before deciding to decode it.
pub fn aar_index(src : Bytes) -> AarIndex raise DecodeError {
  if src.length() < 4 {
    raise OutOfBounds(
      what="aar: header",
      offset=0L,
      size=4L,
      limit=src.length().to_int64(),
    )
  }
  let blocks : Array[AarBlock] = []
  let mut block_size : Int64 = 0L
  // A file whose payload begins `AA01` with nothing in front of it has no block
  // headers: the whole file is the archive. That is what `aa convert -a raw`
  // writes, and it is legal.
  if read_u32_be(src, 0) == AAR_ENTRY_PREFIX {
    blocks.push(AarBlock::{
      offset: 0L,
      size: src.length().to_int64(),
      raw: src.length().to_int64(),
      compressed: false,
    })
    return AarIndex::{ block_size, blocks, }
  }
  let mut pos = 0
  while pos < src.length() {
    // A block that is compressed starts with the marker, and the marker's own
    // header *is* the block header: `pbze` takes the place of the first
    // reserved word, and the fields after it are version, block size,
    // reserved, raw size, reserved, compressed size. A block that is stored has
    // no marker and starts with the reserved word at zero.
    let marked = pos + 4 <= src.length() &&
      read_u32_be(src, pos) == AAR_MAGIC_PBZE
    let header_size = if marked {
      AAR_PBZE_HEADER_SIZE
    } else {
      AAR_BLOCK_HEADER_SIZE
    }
    if pos + header_size > src.length() {
      raise OutOfBounds(
        what="aar: block header",
        offset=pos.to_int64(),
        size=header_size.to_int64(),
        limit=src.length().to_int64(),
      )
    }
    let raw = if marked {
      read_u32_be(src, pos + 16)
    } else {
      read_u32_be(src, pos + 4)
    }
    let size = if marked {
      read_u32_be(src, pos + 24)
    } else {
      read_u32_be(src, pos + 12)
    }
    // A stream can be larger than what it decodes to - four bytes of input
    // cost a `bvx-` block, a length and an end marker - so the two sizes are
    // not ordered. Only a block that carries nothing at all is refused.
    if size == 0L {
      raise Corrupt(
        what="aar: block header",
        detail="at byte \{pos}: raw size \{raw}, payload size 0",
      )
    }
    let payload_at = pos + header_size
    if size > (src.length() - payload_at).to_int64() {
      raise Corrupt(
        what="aar: block header",
        detail="at byte \{pos}: a payload of \{size} bytes, \{src.length() - payload_at} left in the file",
      )
    }
    if marked && block_size == 0L {
      block_size = read_u32_be(src, pos + 8)
    }
    // A block is compressed when it carries the `pbze` marker *and* the payload
    // is smaller than what it produces. Both halves are needed, and neither is
    // guessable from the other.
    //
    // The marker alone is not enough: `aa archive` writes it on blocks whose
    // data did not compress, with the two sizes equal and the archive bytes
    // stored as they are. A 300 kB archive on this machine is exactly one such
    // block, marker and all.
    //
    // The sizes alone are not enough either, in the other direction: whether
    // `size < raw` says anything depends on knowing the block was offered to
    // the compressor at all. Two sizes that are equal mean stored; two that
    // are not, on a block with a marker, mean the stream is there.
    //
    // What must *not* be used is the payload's first four bytes. A stored block
    // is a slice of the archive payload, the archive payload contains file
    // data, and a slice can begin with `bvx2` by coincidence - one did, at
    // offset 208 of the 300 kB block above. A block boundary landing there
    // would hand arbitrary bytes to the LZFSE decoder and fail the whole
    // archive, on a file that is perfectly valid.
    let compressed = marked && size < raw
    blocks.push(AarBlock::{
      offset: payload_at.to_int64(),
      size,
      raw,
      compressed,
    })
    pos = payload_at + size.to_int()
  }
  if blocks.length() == 0 {
    raise Corrupt(what="aar: blocks", detail="the file holds no blocks")
  }
  AarIndex::{ block_size, blocks, }
}

///|
/// Decodes an Apple Archive into its archive payload.
///
/// The result is the byte stream an entry reader parses: `AA01` headers, their
/// fields, and file data, with no framing of its own. It is returned as one
/// `Bytes` because a block boundary can fall anywhere, including inside an
/// entry header.
pub fn aar_decode(src : Bytes) -> Bytes raise DecodeError {
  let index = aar_index(src)
  let out = Buffer()
  let mut i = 0
  while i < index.blocks.length() {
    let block = index.blocks[i]
    // The slice is taken with `Bytes`' own range, which is checked, rather than
    // by narrowing the sizes to `Int` and adding. `aar_index` has already
    // guaranteed that `offset + size` is inside the file, so the check cannot
    // fire here; writing it this way means a future change to that guarantee
    // produces an out-of-range error instead of a wrapped index.
    let start = block.offset.to_int()
    let end = (block.offset + block.size).to_int()
    let payload = src[start:end].to_owned()
    let plain = if block.compressed {
      // A compressed block's payload is one complete LZFSE stream, ending in
      // `bvx$`, with its own match history. Decoding it alone is the format,
      // not a shortcut: treating the whole file as one stream would carry a
      // match distance across a boundary where nothing resets it.
      decode(payload)
    } else {
      payload
    }
    if plain.length().to_int64() != block.raw {
      raise Corrupt(
        what="aar: block",
        detail="the block at \{block.offset} describes \{block.raw} bytes and decoded to \{plain.length()}",
      )
    }
    out.write_bytesview(plain)
    i = i + 1
  }
  out.to_bytes()
}

///|
/// Whether a file looks like an Apple Archive.
///
/// Cheap and non-decoding, and deliberately conservative: a file that begins
/// with an entry header, or with a block header whose first size field could
/// belong to a file of this length.
///
/// The second test is the weak one. A block header opens with a reserved zero
/// and carries a payload size that has to fit what follows, which a file of
/// unrelated data almost never satisfies; but `is_apple_archive` on its own
/// cannot tell a stored archive from a coincidence, and `aar_index` is what
/// settles it. This function exists so a caller walking a directory can skip
/// the files that are obviously not archives without parsing them.
pub fn is_apple_archive(src : Bytes) -> Bool {
  if src.length() < 4 {
    return false
  }
  if read_u32_be(src, 0) == AAR_ENTRY_PREFIX {
    return true
  }
  if src.length() < AAR_BLOCK_HEADER_SIZE + 4 {
    return false
  }
  if read_u32_be(src, 0) != 0 || read_u32_be(src, 8) != 0 {
    return false
  }
  if read_u32_be(src, AAR_BLOCK_HEADER_SIZE) == AAR_MAGIC_PBZE ||
    starts_stream(src, AAR_BLOCK_HEADER_SIZE) {
    return true
  }
  // A stored block: the payload size has to be inside the file.
  let size = read_u32_be(src, 12)
  size > 0L && size <= (src.length() - AAR_BLOCK_HEADER_SIZE).to_int64()
}

///|
/// Describes an archive without decoding it.
pub fn aar_inspect(src : Bytes) -> String raise DecodeError {
  let index = aar_index(src)
  let out = StringBuilder()
  let mut stored : Int64 = 0L
  let mut compressed : Int64 = 0L
  let mut raw : Int64 = 0L
  let mut n_compressed = 0
  for block in index.blocks {
    if block.compressed {
      compressed = compressed + block.size
      n_compressed = n_compressed + 1
    } else {
      stored = stored + block.size
    }
    raw = raw + block.raw
  }
  out.write_string(
    "\{index.blocks.length()} blocks (\{n_compressed} compressed), \{raw} bytes of archive, \{compressed} compressed and \{stored} stored\n",
  )
  if index.block_size > 0L {
    out.write_string("block size \{index.block_size}\n")
  }
  let mut i = 0
  while i < index.blocks.length() {
    let block = index.blocks[i]
    let kind = if block.compressed { "lzfse" } else { "stored" }
    out.write_string(
      "block \{i}: \{kind}, \{block.raw} bytes from \{block.size} at \{block.offset}\n",
    )
    i = i + 1
  }
  out.to_string()
}

///|
/// Whether an LZFSE stream starts at `at`.
///
/// The three magics that begin a stream are `bvx2`, `bvx-` and `bvxn`; `bvx$`
/// ends one and cannot start here.
fn starts_stream(src : Bytes, at : Int32) -> Bool {
  if at + 4 > src.length() ||
    src.at(at).to_int() != 0x62 ||
    src.at(at + 1).to_int() != 0x76 ||
    src.at(at + 2).to_int() != 0x78 {
    return false
  }
  let k = src.at(at + 3).to_int()
  k == 0x32 || k == 0x2D || k == 0x6E
}

///|
/// Reads a big-endian 32-bit value, unsigned.
///
/// Big-endian, unlike every other integer in this library. The block headers
/// are the only part of these formats Apple wrote the other way round, and a
/// reader that assumes otherwise gets a block size in the tens of terabytes
/// rather than an error.
///
/// `Int64` and not `Int32`, because every field here is an unsigned 32-bit
/// size: a payload of `0xFFFFFFFF` bytes is a legal thing for a header to
/// claim and an illegal thing for a file to contain. Accumulating in `Int32`
/// makes that field `-1`, and `-1` passes both checks that follow - it is not
/// zero, and it is not larger than the bytes remaining - so the walk below
/// steps *backwards* by one and loops forever. It did, on a forty-byte file,
/// until the allocator ran out. Reading unsigned turns the same field into
/// 4294967295 and the existing "payload runs past the end" check catches it.
fn read_u32_be(src : Bytes, at : Int32) -> Int64 {
  let mut v : Int64 = 0L
  let mut i = 0
  while i < 4 {
    v = (v << 8) | src.at(at + i).to_int().to_int64()
    i = i + 1
  }
  v
}
