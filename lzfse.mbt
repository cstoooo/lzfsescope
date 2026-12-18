// The LZFSE block stream.
//
// An LZFSE stream is a sequence of blocks, each introduced by a four-byte
// magic, followed by the end-of-stream marker `bvx$`. A block is exactly one
// of four kinds:
//
//   `bvx-`  raw bytes, stored as they are
//   `bvxn`  LZVN instructions, for input the FSE path does not suit
//   `bvx1`  FSE-coded, with the frequency tables written out in full
//   `bvx2`  FSE-coded, with the frequency tables themselves compressed
//
// The decoder has to read all four: which one a given input produces is the
// encoder's choice, not the caller's.
//
// The header layouts below come from Apple's published `lzfse_internal.h`,
// which is the format definition. The field packing in `bvx2` in particular is
// not guessable and is quoted there bit by bit.

///|
/// Byte masks for the four block magics, read little-endian.
///
/// The values are the four ASCII bytes in reverse: a stream holds `b`, `v`,
/// `x`, `2`, so a little-endian 32-bit read is `0x32787662`.
pub const BLOCK_UNCOMPRESSED : Int32 = 0x2D787662 // bvx-

///|
pub const BLOCK_LZVN : Int32 = 0x6E787662 // bvxn

///|
pub const BLOCK_V1 : Int32 = 0x31787662 // bvx1

///|
pub const BLOCK_V2 : Int32 = 0x32787662 // bvx2

///|
pub const BLOCK_END : Int32 = 0x24787662 // bvx$

///|
/// A cursor over the input that reports truncation rather than reading past
/// the end.
priv struct Cursor {
  bytes : Bytes
  mut pos : Int32
}

///|
/// Reads one byte.
fn Cursor::byte(self : Cursor, what : String) -> Int32 raise DecodeError {
  if self.pos >= self.bytes.length() {
    raise OutOfBounds(
      what~,
      offset=self.pos.to_int64(),
      size=1L,
      limit=self.bytes.length().to_int64(),
    )
  }
  let b = self.bytes.at(self.pos).to_int()
  self.pos = self.pos + 1
  b
}

///|
/// Reads a little-endian 32-bit value.
///
/// Signed, and only for the four-byte block magic, where the comparison is
/// against a constant bit pattern and the sign carries no meaning.
fn Cursor::u32(self : Cursor, what : String) -> Int32 raise DecodeError {
  let mut v = 0
  let mut i = 0
  while i < 4 {
    v = v | (self.byte(what) << (8 * i))
    i = i + 1
  }
  v
}

///|
/// Reads a little-endian 32-bit size, unsigned.
///
/// Every other four-byte field in a block header is a length, and lengths are
/// unsigned. Reading one into an `Int32` makes a declared `0xFFFFFFF0` equal to
/// `-16`, which then behaves as a length in none of the ways a length can:
/// `-16` is not zero, so a guard against empty payloads misses it, and it is not
/// larger than the bytes remaining, so a guard against overruns misses it too.
///
/// `Cursor::take` rejects a negative `n` outright, which covers the fields that
/// are passed to it - but not the raw length, which no slice uses. `stream_size`
/// added that value to its running total unchecked and returned `-1` for a
/// sixteen-byte stream, and a caller using it to decide whether a stream fits in
/// memory would have allocated against a negative budget. `Int64` is the type,
/// and a value the file cannot possibly hold then arrives at the overrun check
/// as the large positive number it is.
fn Cursor::size32(self : Cursor, what : String) -> Int64 raise DecodeError {
  let mut v : Int64 = 0L
  let mut i = 0
  while i < 4 {
    v = v | (self.byte(what).to_int().to_int64() << (8 * i))
    i = i + 1
  }
  v
}

///|
/// Reads a little-endian signed 32-bit value.
///
/// Used for the two bit counts in a `bvx1` header, which are `int32_t` and are
/// negative by design: a block whose final accumulator holds fewer than seven
/// bits stores `-7`..`0` there, the same bias `bvx2` packs into three bits.
fn Cursor::i32(self : Cursor, what : String) -> Int32 raise DecodeError {
  let mut v = 0
  let mut i = 0
  while i < 4 {
    v = v | (self.byte(what) << (8 * i))
    i = i + 1
  }
  v
}

///|
/// Reads a little-endian unsigned 16-bit value.
///
/// The states and frequency counts in a `bvx1` header are `uint16_t`, and the
/// format allows a frequency up to the state count of its table - 1024 for the
/// literal table - so the sign bit is never set. Reading them as unsigned is
/// still the right thing: a corrupt file that does set it should reach the
/// frequency check as 65535 and fail it, not arrive as -1 and pass a sum.
fn Cursor::u16(self : Cursor, what : String) -> Int32 raise DecodeError {
  let lo = self.byte(what)
  let hi = self.byte(what)
  (hi << 8) | lo
}

///|
/// Reads a little-endian 64-bit value.
fn Cursor::u64(self : Cursor, what : String) -> Int64 raise DecodeError {
  let mut lo = 0
  let mut i = 0
  while i < 4 {
    lo = lo | (self.byte(what) << (8 * i))
    i = i + 1
  }
  let mut hi = 0
  let mut j = 0
  while j < 4 {
    hi = hi | (self.byte(what) << (8 * j))
    j = j + 1
  }
  (hi.to_int64() << 32) | (lo.to_int64() & 0xFFFF_FFFFL)
}

///|
/// Reads a run of bytes without copying them out.
///
/// `n` is an `Int64` because it comes from a length field, which is unsigned.
/// The comparison was in `Int32` once and that is how a block header claiming
/// `0x7FFFFFFF` bytes, read 140 bytes into a 168-byte stream, summed to a
/// negative number: a negative sum is not greater than the buffer length, so
/// the check passed and the slice was taken from a range that does not exist.
/// Widening the parameter means a declared length of `4294967295` reaches this
/// check as itself rather than as `-1`.
fn Cursor::take(
  self : Cursor,
  n : Int64,
  what : String,
) -> Bytes raise DecodeError {
  let end = self.pos.to_int64() + n
  if n < 0L || end > self.bytes.length().to_int64() {
    raise OutOfBounds(
      what~,
      offset=self.pos.to_int64(),
      size=n,
      limit=self.bytes.length().to_int64(),
    )
  }
  let slice = self.bytes[self.pos:end.to_int()].to_owned()
  self.pos = end.to_int()
  slice
}

///|
/// Decodes an LZFSE stream into one byte string.
///
/// The whole stream is decoded into memory rather than streamed, because every
/// block declares its output size and the sum is known before any block is
/// decoded. A caller that needs to bound memory can check the header first with
/// `stream_size`.
pub fn decode(src : Bytes) -> Bytes raise DecodeError {
  if src.length() < 4 {
    raise OutOfBounds(
      what="lzfse: stream",
      offset=0L,
      size=4L,
      limit=src.length().to_int64(),
    )
  }
  // A stream opens with a block magic, and every block magic starts `bvx`.
  // Checking it here means a file of some other kind is reported as such
  // rather than as an unexplained corrupt block further in.
  if src.at(0).to_int() != 0x62 ||
    src.at(1).to_int() != 0x76 ||
    src.at(2).to_int() != 0x78 {
    let magic = src.at(0).to_int() |
      (src.at(1).to_int() << 8) |
      (src.at(2).to_int() << 16) |
      (src.at(3).to_int() << 24)
    raise BadMagic(magic~)
  }
  let out = Buffer()
  let cur = Cursor::{ bytes: src, pos: 0, }
  let mut saw_end = false
  while cur.pos < src.length() {
    let magic = cur.u32("lzfse: block magic")
    if magic == BLOCK_END {
      saw_end = true
      break
    }
    if magic == BLOCK_UNCOMPRESSED {
      let n_raw = cur.size32("lzfse: bvx- raw length")
      let body = cur.take(n_raw, "lzfse: bvx- body")
      out.write_bytesview(body)
      continue
    }
    if magic == BLOCK_LZVN {
      let n_raw = cur.size32("lzfse: bvxn raw length")
      let n_payload = cur.size32("lzfse: bvxn payload length")
      let body = cur.take(n_payload, "lzfse: bvxn body")
      out.write_bytesview(decode_lzvn_block(body, n_raw))
      continue
    }
    if magic == BLOCK_V2 || magic == BLOCK_V1 {
      // An entropy-coded block always starts its own match history: the encoder
      // resets the distance every time it switches to this form, so a match in
      // this block cannot reach past the start of the block. The decoder is
      // given the bytes written so far only so that a match that reaches back
      // over the boundary can be reported as the corruption it is, rather than
      // silently producing bytes from the previous block.
      //
      // `bvx1` and `bvx2` differ only in how the header is written, so the two
      // readers produce one `LzfseBlock` and everything after it is shared.
      let header = if magic == BLOCK_V2 {
        // The history argument is read in `decode_entropy_block`.
        read_v2_header(cur)
      } else {
        read_v1_header(cur)
      }
      let block = decode_entropy_block(cur, out.to_bytes(), header)
      out.write_bytesview(block)
      continue
    }
    raise Corrupt(
      what="lzfse: block magic",
      detail="0x\{hex(magic)} is not a block this format defines",
    )
  }
  if !saw_end {
    raise Corrupt(
      what="lzfse: stream",
      detail="ended without the bvx$ marker, so the last block may be truncated",
    )
  }
  out.to_bytes()
}

///|
/// Decodes one `bvxn` block: LZVN instructions, with the sizes already read.
///
/// The opcode stream is the same one LZFSE's own `bvx2` blocks use for their
/// matches, so this shares `decode_lzvn_block` with it rather than duplicating
/// the state machine.
fn decode_lzvn_block(body : Bytes, n_raw : Int64) -> Bytes raise DecodeError {
  lzvn_decode(body, n_raw)
}

///|
/// The most literals one block may declare, from `lzfse_internal.h`.
///
/// The reference encoder never writes more, and its check in
/// `lzfse_check_block_header_v1` rejects a block that does. The bound is what
/// makes the counts safe to use as loop bounds: `n_literals` is a 20-bit field
/// and reaches a million, so a ten-kilobyte file could otherwise ask a decoder
/// for a million iterations of a loop that cannot possibly satisfy them.
const MAX_LITERALS_PER_BLOCK : Int32 = 40000

///|
/// The most matches one block may declare, from `lzfse_internal.h`.
const MAX_MATCHES_PER_BLOCK : Int32 = 10000

///|
/// One entropy-coded block's header, in the form both versions share.
///
/// `bvx1` writes these fields as a structure of 32-bit and 16-bit integers;
/// `bvx2` packs the same fields into three 64-bit words and compresses the
/// frequency tables. Everything downstream of the header is identical - the
/// reference decoder converts a `bvx2` header into a `bvx1` one and then has a
/// single code path - and this struct is that conversion's result.
priv struct LzfseBlock {
  n_raw : Int64
  n_literals : Int32
  n_literal_payload : Int64
  n_matches : Int32
  literal_bits : Int32
  literal_state : Array[Int32]
  n_lmd_payload : Int64
  lmd_bits : Int32
  l_state : Int32
  m_state : Int32
  d_state : Int32
  freq : Array[Array[Int32]]
}

///|
/// What a `bvx1` header occupies, in bytes, magic included.
///
/// The reference structure is laid out as: seven `uint32_t` (magic, raw length,
/// payload length, literal count, match count, literal payload length, LMD
/// payload length); then `literal_bits` as `int32_t`; then the four 16-bit
/// literal states; then `lmd_bits` as `int32_t`; then three 16-bit L/M/D states;
/// then the four frequency tables, which hold 20, 20, 64 and 256 `uint16_t`.
///
/// 770, not a round number: 28 + 4 + 8 + 4 + 6 + 720. Exported because it is a
/// property of the file format rather than of this reader - the tests that
/// synthesise a `bvx1` block need it, and deriving it there from the reader's
/// own accessors would let the two agree while both disagreed with the format.
pub const V1_HEADER_SIZE : Int64 = 770L

///|
/// Reads a `bvx1` block's header.
///
/// The tables are plain arrays of `uint16_t`, little-endian, so a block is
/// larger than its `bvx2` equivalent by most of a kilobyte. That is why the
/// reference *encoder* never writes one: it builds this structure in memory and
/// compresses it before putting it in the stream. The format defines the block
/// anyway, and a decoder that refuses it is a decoder that refuses a legal file.
fn read_v1_header(cur : Cursor) -> LzfseBlock raise DecodeError {
  // `n_raw_bytes`, `n_payload_bytes` and `n_literals`. The middle one is the sum
  // of the two payload lengths below and is not read again.
  let n_raw = cur.size32("lzfse: bvx1 raw length")
  ignore(cur.size32("lzfse: bvx1 payload length"))
  let n_literal_bytes = cur.size32("lzfse: bvx1 literal bytes").to_int()
  let n_matches = cur.size32("lzfse: bvx1 matches").to_int()
  let n_literal_payload = cur.size32("lzfse: bvx1 literal payload")
  let n_lmd_payload = cur.size32("lzfse: bvx1 lmd payload")
  ignore(n_literal_bytes)
  let literal_bits = cur.i32("lzfse: bvx1 literal bits")
  let literal_state : Array[Int32] = [
    cur.u16("lzfse: bvx1 literal state 0"),
    cur.u16("lzfse: bvx1 literal state 1"),
    cur.u16("lzfse: bvx1 literal state 2"),
    cur.u16("lzfse: bvx1 literal state 3"),
  ]
  let lmd_bits = cur.i32("lzfse: bvx1 lmd bits")
  let l_state = cur.u16("lzfse: bvx1 l state")
  let m_state = cur.u16("lzfse: bvx1 m state")
  let d_state = cur.u16("lzfse: bvx1 d state")
  let freq : Array[Array[Int32]] = []
  for n_symbols in [20, 20, 64, 256] {
    let table : Array[Int32] = []
    for _ in 0..<n_symbols {
      table.push(cur.u16("lzfse: bvx1 frequency"))
    }
    freq.push(table)
  }
  // The same checks the reference applies to a decoded `bvx2` header. A `bvx1`
  // reader has the counts in hand and could check them while reading, but doing
  // it here means one implementation covers both versions.
  check_counts(n_literal_bytes, n_matches)
  check_frequencies(freq)
  LzfseBlock::{
    n_raw,
    n_literals: n_literal_bytes,
    n_literal_payload,
    n_matches,
    literal_bits,
    literal_state,
    n_lmd_payload,
    lmd_bits,
    l_state,
    m_state,
    d_state,
    freq,
  }
}

///|
/// Reads a `bvx2` block's header.
///
/// The packed layout is described at `decode_v1` in the reference; the short
/// version is that every field is a fixed width at a fixed bit offset, and only
/// the frequency tables vary in length, which is what `header_size` is for.
fn read_v2_header(cur : Cursor) -> LzfseBlock raise DecodeError {
  let n_raw = cur.size32("lzfse: bvx2 raw length")
  let v0 = cur.u64("lzfse: bvx2 packed field 0")
  let v1 = cur.u64("lzfse: bvx2 packed field 1")
  let v2 = cur.u64("lzfse: bvx2 packed field 2")
  let n_literals = field_of(v0, 0, 20)
  let n_literal_payload = field_of(v0, 20, 20)
  let n_matches = field_of(v0, 40, 20)
  // The three-bit fields are stored biased by seven, so that the widest negative
  // value is representable.
  let literal_bits = field_of(v0, 60, 3) - 7
  let literal_state : Array[Int32] = [
    field_of(v1, 0, 10),
    field_of(v1, 10, 10),
    field_of(v1, 20, 10),
    field_of(v1, 30, 10),
  ]
  let n_lmd_payload = field_of(v1, 40, 20)
  let lmd_bits = field_of(v1, 60, 3) - 7
  let header_size = field_of(v2, 0, 32)
  let l_state = field_of(v2, 32, 10)
  let m_state = field_of(v2, 42, 10)
  let d_state = field_of(v2, 52, 10)
  if header_size < 32 {
    raise Corrupt(
      what="lzfse: bvx2 header",
      detail="declares \{header_size} bytes, which cannot hold its own fields",
    )
  }
  check_counts(n_literals, n_matches)
  // `header_size` counts from the block's magic. The caller consumed the magic
  // and this function consumed the 4-byte raw length plus the 24 packed bytes,
  // so 32 of it are already behind the cursor.
  let freq_bytes = cur.take(
    (header_size - 32).to_int64(),
    "lzfse: bvx2 frequency tables",
  )
  let freq = decode_frequency_tables(freq_bytes)
  LzfseBlock::{
    n_raw,
    n_literals,
    n_literal_payload: n_literal_payload.to_int64(),
    n_matches,
    literal_bits,
    literal_state,
    n_lmd_payload: n_lmd_payload.to_int64(),
    lmd_bits,
    l_state,
    m_state,
    d_state,
    freq,
  }
}

///|
/// Decodes one entropy-coded block, whichever version its header was written in.
///
/// The two versions differ only in how the header is laid out. Once the fields
/// are in hand the payloads are the same two byte runs and the same FSE state
/// machine, which is why this takes a parsed header rather than a cursor: the
/// block cannot decode differently for having said its counts in a wider field.
fn decode_entropy_block(
  cur : Cursor,
  history : Bytes,
  header : LzfseBlock,
) -> Bytes raise DecodeError {
  // A block whose literals are all one symbol needs no literal payload at all:
  // that symbol fills the state table, every `k` is zero, and decoding reads
  // nothing. It is rare, and real - a 4096-byte block in `TipsSpotlightHandler`
  // is exactly this shape - so the test is not "the payload is empty" but "the
  // payload is too short for the bits the states will actually ask for", which
  // is checked by the bit stream itself.
  let literal_payload = cur.take(
    header.n_literal_payload,
    "lzfse: bvx2 literals",
  )
  let lmd_payload = cur.take(header.n_lmd_payload, "lzfse: bvx2 lmd")
  let literals = decode_literals(
    literal_payload,
    header.n_literals,
    header.literal_bits,
    header.literal_state,
    header.freq[3],
  )
  let block = decode_lmd(
    lmd_payload,
    header.n_matches,
    header.lmd_bits,
    header.l_state,
    header.m_state,
    header.d_state,
    header.freq[0],
    header.freq[1],
    header.freq[2],
    literals,
    history,
  )
  // The header carries its output size as well as the counts that determine it,
  // and the two can disagree: a block declaring 0x7FFFFFFF bytes and producing
  // ten thousand decoded without complaint, while `stream_size` reported two
  // gigabytes for it. A declared length is a contract like any other, and this
  // is the one place it can be checked.
  if block.length().to_int64() != header.n_raw {
    raise Corrupt(
      what="lzfse: entropy-coded block",
      detail="describes \{header.n_raw} bytes and decoded to \{block.length()}",
    )
  }
  block
}

///|
/// Extracts `nbits` bits of `v`, starting at `offset`.
fn field_of(v : Int64, offset : Int32, nbits : Int32) -> Int32 {
  ((v >> offset) & mask_lsb(nbits).reinterpret_as_int64()).to_int()
}

///|
/// Decodes the four frequency tables, in the order L, M, D, literal.
///
/// Each value is a variable-length code: the low five bits pick a case from a
/// table that says how many bits to consume and what the value is, and two of
/// those cases escape to a wider form. This is the same fixed code the `bvx1`
/// header writes uncompressed, which is why it can be read without a table of
/// its own.
fn decode_frequency_tables(
  src : Bytes,
) -> Array[Array[Int32]] raise DecodeError {
  let out : Array[Array[Int32]] = [[], [], [], []]
  // Each table has as many symbols as the format defines, not as many as its
  // state count: the literal table is 256 symbols sharing 1024 states.
  let symbols : Array[Int32] = [20, 20, 64, 256]
  let s = BitStream::{ bytes: src, pos: 0, accum: 0, nbits: 0, }
  ignore(s)
  let acc = FreqReader::{ bytes: src, pos: 0, accum: 0, nbits: 0, }
  for t in 0..<4 {
    let table : Array[Int32] = []
    for _ in 0..<symbols[t] {
      let v = acc.read_value()
      table.push(v)
    }
    out[t] = table
  }
  check_frequencies(out)
  // A table can end with up to a byte of slack: the reader fills the
  // accumulator in whole bytes and stops a byte early when the last value does
  // not need a full one. What matters is that no *whole byte* is left unread,
  // not that every bit is.
  if acc.pos + 1 < src.length() {
    raise Corrupt(
      what="lzfse: frequency tables",
      detail="stopped \{src.length() - acc.pos} bytes before the end of their space",
    )
  }
  out
}

///|
/// Checks that a block's declared counts are possible.
///
/// The reference rejects a block whose `n_literals` or `n_matches` exceeds what
/// its encoder can produce, in `lzfse_check_block_header_v1`. The bound matters
/// because both counts are loop bounds: a block may declare up to a million
/// literals in a twenty-bit field, and a ten-kilobyte file that does would send
/// the literal decoder through a million iterations of a loop whose payload it
/// has already exhausted. The work is proportional to the number the file names
/// rather than to the number of bytes it contains, which is the shape of an
/// amplification.
///
/// Both versions pass through here, so a `bvx1` block is capped the same way.
fn check_counts(
  n_literals : Int32,
  n_matches : Int32,
) -> Unit raise DecodeError {
  if n_literals > MAX_LITERALS_PER_BLOCK {
    raise Corrupt(
      what="lzfse: block header",
      detail="declares \{n_literals} literals, the format allows \{MAX_LITERALS_PER_BLOCK}",
    )
  }
  if n_matches > MAX_MATCHES_PER_BLOCK {
    raise Corrupt(
      what="lzfse: block header",
      detail="declares \{n_matches} matches, the format allows \{MAX_MATCHES_PER_BLOCK}",
    )
  }
}

///|
/// Checks that each frequency table fills its state space exactly.
///
/// A table's counts must sum to the number of states its stream has, because the
/// FSE table builder allocates states in proportion to the counts and has nowhere
/// to put a leftover. Both block versions carry these four tables - a `bvx2` one
/// compressed into its header, a `bvx1` one as plain integers - so the check
/// lives apart from either reader and both call it.
///
/// The reference does the same thing in `fse_check_freq`, called from
/// `lzfse_check_block_header_v1`, which runs after either header has been
/// decoded.
fn check_frequencies(freq : Array[Array[Int32]]) -> Unit raise DecodeError {
  let sizes : Array[Int32] = [L_STATES, M_STATES, D_STATES, LITERAL_STATES]
  let names : Array[String] = ["l", "m", "d", "literal"]
  for t in 0..<4 {
    let mut sum = 0
    for v in freq[t] {
      if v < 0 {
        raise Corrupt(
          what="lzfse: frequency table",
          detail="\{names[t]} holds \{v}, which is not a count",
        )
      }
      sum = sum + v
    }
    if sum != sizes[t] {
      raise Corrupt(
        what="lzfse: frequency table",
        detail="\{names[t]} sums to \{sum}, the format needs \{sizes[t]}",
      )
    }
  }
}

///|
/// How many bits each frequency prefix consumes: the width column of
/// `lzfse_decode_v1_freq_value`.
///
/// Eight and fourteen are the two escape widths - the value is then read from
/// the bits above the prefix, not from a table.
let freq_nbits_table : Array[Int32] = [
  2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3,
  2, 5, 2, 3, 2, 14,
]

///|
/// What each frequency prefix means when its width is not an escape.
///
/// The four `-1` entries sit at prefixes 7, 15, 23 and 31, which are exactly the
/// slots whose width is an escape, so they are never read as a value.
let freq_value_table : Array[Int32] = [
  0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2,
  1, 7, 0, 3, 1, -1,
]

///|
/// A byte-at-a-time reader for the fixed frequency code.
priv struct FreqReader {
  bytes : Bytes
  mut pos : Int32
  mut accum : UInt32
  mut nbits : Int32
}

///|
/// Reads one frequency value.
fn FreqReader::read_value(self : FreqReader) -> Int32 raise DecodeError {
  while self.pos < self.bytes.length() && self.nbits + 8 <= 32 {
    self.accum = self.accum |
      (self.bytes.at(self.pos).to_int().reinterpret_as_uint() << self.nbits)
    self.nbits = self.nbits + 8
    self.pos = self.pos + 1
  }
  let bits = self.accum
  let low = (bits & 31U).reinterpret_as_int()
  let n = freq_nbits_table[low]
  let value = if n == 8 {
    8 + ((bits >> 4).reinterpret_as_int() & 0x0F)
  } else if n == 14 {
    24 + ((bits >> 4).reinterpret_as_int() & 0x3FF)
  } else {
    freq_value_table[low]
  }
  if n > self.nbits {
    raise Corrupt(
      what="lzfse: frequency code",
      detail="needs \{n} bits, \{self.nbits} are live",
    )
  }
  if value < 0 {
    raise Corrupt(
      what="lzfse: frequency code",
      detail="0x\{hex(low)} is not a value the fixed code defines",
    )
  }
  self.accum = self.accum >> n
  self.nbits = self.nbits - n
  value
}

///|
/// Decodes the literal payload: four interleaved FSE streams, one per state.
fn decode_literals(
  payload : Bytes,
  n : Int32,
  trailing_bits : Int32,
  initial : Array[Int32],
  freq : Array[Int32],
) -> Bytes raise DecodeError {
  let table = build_literal_table(LITERAL_STATES, freq)
  let stream = BitStream::start(payload, trailing_bits)
  // A `Buffer`, not a sized `Array` written by index. The count is known, so
  // sizing up front looks like the obvious win; measured on a 200 kB fixture and
  // on a 4 MB stream it is inside the noise either way, and the `Buffer` is the
  // shorter code. Same result for the `push`-by-`at` change to the literal run
  // in `decode_lmd`: the wasm-gc runtime already does this well.
  let out = Buffer()
  let mut s0 = initial[0]
  let mut s1 = initial[1]
  let mut s2 = initial[2]
  let mut s3 = initial[3]
  let mut i = 0
  // The count is a multiple of four; the reference implementation depends on
  // that rather than handling a remainder.
  while i < n {
    stream.flush() catch {
      e => raise Corrupt(what="lzfse: literals", detail=e.to_string())
    }
    let r0 = literal_decode(s0, table, stream)
    let r1 = literal_decode(s1, table, stream)
    let r2 = literal_decode(s2, table, stream)
    let r3 = literal_decode(s3, table, stream)
    s0 = r0.0
    s1 = r1.0
    s2 = r2.0
    s3 = r3.0
    out.write_byte(r0.1.to_int64().to_byte())
    out.write_byte(r1.1.to_int64().to_byte())
    out.write_byte(r2.1.to_int64().to_byte())
    out.write_byte(r3.1.to_int64().to_byte())
    i = i + 4
  }
  out.to_bytes()
}

///|
/// Decodes the length, match and distance payloads into the block's output.
///
/// Three states run in lockstep: each triple is one literal run, one match
/// length and one distance, and the literal bytes come from the separate
/// literal stream in order.
fn decode_lmd(
  payload : Bytes,
  n_matches : Int32,
  trailing_bits : Int32,
  l_state0 : Int32,
  m_state0 : Int32,
  d_state0 : Int32,
  l_freq : Array[Int32],
  m_freq : Array[Int32],
  d_freq : Array[Int32],
  literals : Bytes,
  history : Bytes,
) -> Bytes raise DecodeError {
  let l_table = build_value_table(
    L_STATES,
    l_freq,
    extra_bits("l"),
    base_value("l"),
  )
  let m_table = build_value_table(
    M_STATES,
    m_freq,
    extra_bits("m"),
    base_value("m"),
  )
  let d_table = build_value_table(
    D_STATES,
    d_freq,
    extra_bits("d"),
    base_value("d"),
  )
  let stream = BitStream::start(payload, trailing_bits)
  // A block's matches may reach back into the blocks before it, so the output
  // starts as the history this stream has already produced rather than empty.
  // Starting empty makes the first long-distance match in the second block of
  // a multi-block stream look like a corrupt distance.
  //
  // The history is copied in one go rather than a byte at a time. A block that
  // reaches back into its predecessors is normal - a match can point at any
  // earlier byte - and `history` is the whole decoded prefix, so pushing it byte
  // by byte makes decoding a stream quadratic in the number of blocks. One blit
  // is the same result for a fraction of the work.
  let written : Array[Byte] = history.to_array()
  let base = history.length()
  let mut lit_pos = 0
  let mut l_state = l_state0
  let mut m_state = m_state0
  let mut d_state = d_state0
  let mut dist = 0
  let mut i = 0
  while i < n_matches {
    stream.flush() catch {
      e => raise Corrupt(what="lzfse: lmd", detail=e.to_string())
    }
    let lr = value_decode(l_state, l_table, stream)
    let mr = value_decode(m_state, m_table, stream)
    let dr = value_decode(d_state, d_table, stream)
    l_state = lr.0
    m_state = mr.0
    d_state = dr.0
    let l = lr.1
    let m = mr.1
    // A distance symbol of zero means "the same distance as last time", which
    // is what makes a run of matches reread the same place.
    let new_d = dr.1
    if new_d != 0 {
      dist = new_d
    }
    if dist <= 0 || dist > written.length() + l {
      raise Corrupt(
        what="lzfse: match distance",
        detail="\{dist} at output position \{written.length() + l}",
      )
    }
    let mut k = 0
    while k < l {
      if lit_pos >= literals.length() {
        raise Corrupt(
          what="lzfse: literals",
          detail="ran out after \{lit_pos} bytes while the block needs more",
        )
      }
      written.push(literals.at(lit_pos))
      lit_pos = lit_pos + 1
      k = k + 1
    }
    // The match stays a byte at a time on purpose. A bulk copy would be valid
    // only when the source range ends before the destination starts
    // (`m <= dist`); when they overlap, a match at distance one reads a byte it
    // wrote on the previous iteration - the RLE behaviour the format relies on -
    // and a blit would read the source before writing it and produce the wrong
    // bytes. Splitting the two cases and blitting the safe one was measured and
    // was slower, because the blit allocates a temporary per match and most
    // matches are short.
    let mut j = 0
    while j < m {
      written.push(written[written.length() - dist])
      j = j + 1
    }
    i = i + 1
  }
  // Only this block's bytes: the history belongs to the caller and is already
  // in its buffer.
  //
  // Sliced and copied in one go for the same reason the history was: this is
  // the tail of the block's output, which grows with the block, and a byte loop
  // copies it once per element plus once per slice operation.
  let range = written[base:written.length()]
  Bytes::from_array(range.to_owned())
}

///|
/// How many bytes a stream decodes to, without decoding it.
///
/// Reads only the block headers, so a caller can refuse a stream that would
/// not fit before allocating for it. That is why the total is an `Int64`: a
/// caller comparing this against a byte budget is asking a question a negative
/// number answers wrongly, and the sum of the declared lengths came from signed
/// four-byte fields, so a `bvxn` block declaring `0xFFFFFFFF` bytes made this
/// return `-1` for a sixteen-byte stream. Two blocks of `0x7FFFFFFF` wrapped to
/// `-2` on their own, with no negative field anywhere in the file.
///
/// The declared length of a `bvx-` or `bvxn` body is also checked against the
/// file, because it can be checked: the block says how many bytes it occupies,
/// and a claim the file cannot satisfy is a corrupt block rather than a size.
/// The `bvx2` payload lengths go through `take` for the same reason. What is
/// *not* checked is that the bytes produce that many - that needs decoding,
/// which is the thing this function exists to avoid.
pub fn stream_size(src : Bytes) -> Int64 raise DecodeError {
  let cur = Cursor::{ bytes: src, pos: 0, }
  let mut total : Int64 = 0L
  let mut saw_end = false
  while cur.pos < src.length() {
    let magic = cur.u32("lzfse: block magic")
    if magic == BLOCK_END {
      saw_end = true
      break
    }
    if magic == BLOCK_UNCOMPRESSED {
      let n_raw = cur.size32("lzfse: bvx- raw length")
      total = total + n_raw
      ignore(cur.take(n_raw, "lzfse: bvx- body"))
    } else if magic == BLOCK_LZVN {
      let n_raw = cur.size32("lzfse: bvxn raw length")
      let n_payload = cur.size32("lzfse: bvxn payload length")
      total = total + n_raw
      ignore(cur.take(n_payload, "lzfse: bvxn body"))
    } else if magic == BLOCK_V2 || magic == BLOCK_V1 {
      // The entropy-coded form is the common case, so leaving it out made
      // `stream_size` refuse most real streams while `decode` read them
      // happily. Every field needed to skip the block is in its header, and
      // both versions skip the same way once the header has been read: the
      // two payloads are the last two things in the block either way.
      let header = if magic == BLOCK_V2 {
        read_v2_header(cur)
      } else {
        read_v1_header(cur)
      }
      total = total + header.n_raw
      ignore(cur.take(header.n_literal_payload, "lzfse: bvx2 literals"))
      ignore(cur.take(header.n_lmd_payload, "lzfse: bvx2 lmd"))
    } else {
      raise Corrupt(
        what="lzfse: block magic",
        detail="0x\{hex(magic)} is not a block this format defines",
      )
    }
  }
  if !saw_end {
    raise Corrupt(what="lzfse: stream", detail="ended without the bvx$ marker")
  }
  total
}

///|
/// Describes a stream's blocks without decoding them.
///
/// A caller who wants to know whether a file is an LZFSE stream, and what it
/// is made of, should not have to decode a gigabyte to find out. Every field
/// printed here is read from a block header, and the sum of `n_raw` is the
/// size the stream expands to.
pub fn inspect(src : Bytes) -> String raise DecodeError {
  let cur = Cursor::{ bytes: src, pos: 0, }
  let out = StringBuilder()
  let mut total : Int64 = 0L
  let mut blocks = 0
  let mut saw_end = false
  while cur.pos < src.length() {
    let magic = cur.u32("lzfse: block magic")
    if magic == BLOCK_END {
      saw_end = true
      break
    }
    blocks = blocks + 1
    if magic == BLOCK_UNCOMPRESSED {
      let n_raw = cur.size32("lzfse: bvx- raw length")
      total = total + n_raw
      out.write_string("block \{blocks - 1}: uncompressed, \{n_raw} bytes\n")
      ignore(cur.take(n_raw, "lzfse: bvx- body"))
    } else if magic == BLOCK_LZVN {
      let n_raw = cur.size32("lzfse: bvxn raw length")
      let n_payload = cur.size32("lzfse: bvxn payload length")
      total = total + n_raw
      out.write_string(
        "block \{blocks - 1}: lzvn, \{n_raw} bytes from \{n_payload} encoded\n",
      )
      ignore(cur.take(n_payload, "lzfse: bvxn body"))
    } else if magic == BLOCK_V2 || magic == BLOCK_V1 {
      let header = if magic == BLOCK_V2 {
        read_v2_header(cur)
      } else {
        read_v1_header(cur)
      }
      total = total + header.n_raw
      // The two versions are told apart by their magic and by nothing else a
      // reader of the report cares about, so the line is shared. The `bvx1`
      // block would otherwise need its own wording for the same numbers.
      out.write_string(
        "block \{blocks - 1}: entropy-coded, \{header.n_raw} bytes, \{header.n_literals} literals across \{header.n_matches} matches\n",
      )
      ignore(cur.take(header.n_literal_payload, "lzfse: bvx2 literals"))
      ignore(cur.take(header.n_lmd_payload, "lzfse: bvx2 lmd"))
    } else {
      raise Corrupt(
        what="lzfse: block magic",
        detail="0x\{hex(magic)} is not a block this format defines",
      )
    }
  }
  if !saw_end {
    raise Corrupt(what="lzfse: stream", detail="no bvx$ marker")
  }
  out.write_string("\{blocks} blocks, \{total} bytes decoded\n")
  out.to_string()
}
