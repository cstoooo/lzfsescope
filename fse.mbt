// Finite State Entropy: the coding layer LZFSE uses for literals and for the
// length/match/distance triples.
//
// FSE is a tANS coder. A symbol's frequency in the block decides how many
// states are assigned to it, those states are laid out in one table, and
// decoding a symbol both emits it and moves to the next state by reading a
// handful of bits. The tables are built from the frequency counts at the top of
// each `bvx1`/`bvx2` block, so the same code handles any distribution.
//
// Two directions are worth stating plainly because they are the source of
// nearly every mistake here:
//
//   * The bit stream is read from the *end* of the payload towards the start,
//     least-significant bits first. An encoder writes forwards and a decoder
//     runs it backwards.
//   * A decoded value is a base plus extra bits. Only the base goes through
//     FSE; the low bits of a length or distance are raw bits taken straight
//     from the same stream.
//
// Everything here is transcribed from Apple's published `lzfse_fse.h` and
// `lzfse_fse.c`. The tables are the format.

///|
/// The number of states in each table, from `lzfse_internal.h`.
///
/// A bigger table means a symbol can be coded more precisely, at the cost of a
/// bigger table. Literals get 1024 states because they are where most of the
/// entropy is; distances get 256 because most of them are short.
pub const L_STATES : Int32 = 64

///|
pub const M_STATES : Int32 = 64

///|
pub const D_STATES : Int32 = 256

///|
pub const LITERAL_STATES : Int32 = 1024

///|
/// One entry of the literal decoder table.
///
/// The reference implementation packs `k`, `symbol` and `delta` into one
/// 32-bit word in that byte order; the struct here keeps the same three fields
/// without the packing, because the packing is an optimisation and the field
/// values are the format.
pub(all) struct FseEntry {
  /// Bits to read for the next state.
  k : Int32
  /// The symbol this state emits.
  symbol : Int32
  /// Signed base for the next state.
  delta : Int32
}

///|
/// One entry of a value decoder table: the base goes through FSE, the extra
/// bits do not.
pub(all) struct FseValueEntry {
  /// Bits to read in total: the state bits plus the value bits.
  total_bits : Int32
  /// How many of those bits are the value's low bits.
  value_bits : Int32
  /// State base.
  delta : Int32
  /// Value base.
  vbase : Int32
}

///|
/// Builds the literal decoder table from a frequency count.
///
/// The layout rule: for a symbol with frequency `f`, the states it occupies
/// start at `sum_of_freq` and run for `f`. Each of those states is split into
/// two halves at `j0`; the first half reads `k` bits, the second reads `k - 1`.
/// `k` is chosen so that `nstates <= f << k < 2 * nstates`, which is what makes
/// the state space divide evenly.
///
/// `n_clz` is `count_leading_zeros(nstates)`. Working in terms of leading
/// zeros rather than `log2` avoids a special case for a table size that is not
/// a power of two, and every size here is a power of two anyway.
fn build_literal_table(
  nstates : Int32,
  freq : Array[Int32],
) -> Array[FseEntry] raise DecodeError {
  let out : Array[FseEntry] = []
  let n_clz = leading_zeros(nstates)
  let mut sum = 0
  for sym in 0..<freq.length() {
    let f = freq[sym]
    if f == 0 {
      continue
    }
    sum = sum + f
    if sum > nstates {
      raise Corrupt(
        what="fse: frequency table",
        detail="symbols up to \{sym} need \{sum} states, the table has \{nstates}",
      )
    }
    if f > nstates {
      raise Corrupt(
        what="fse: frequency table",
        detail="symbol \{sym} appears \{f} times, the table has \{nstates} states",
      )
    }
    let k = leading_zeros(f) - n_clz
    let j0 = ((2 * nstates) >> k) - f
    let mut j = 0
    while j < f {
      if j < j0 {
        out.push(FseEntry::{ k, symbol: sym, delta: ((f + j) << k) - nstates, })
      } else {
        out.push(FseEntry::{
          k: k - 1,
          symbol: sym,
          delta: (j - j0) << (k - 1),
        })
      }
      j = j + 1
    }
  }
  if out.length() != nstates {
    raise Corrupt(
      what="fse: frequency table",
      detail="describes \{out.length()} states, the table has \{nstates}",
    )
  }
  out
}

///|
/// Builds a value decoder table from a frequency count and the per-symbol
/// value bit counts and bases.
fn build_value_table(
  nstates : Int32,
  freq : Array[Int32],
  vbits : Array[Int32],
  vbase : Array[Int32],
) -> Array[FseValueEntry] raise DecodeError {
  let out : Array[FseValueEntry] = []
  let n_clz = leading_zeros(nstates)
  let mut sum = 0
  for sym in 0..<freq.length() {
    let f = freq[sym]
    if f == 0 {
      continue
    }
    sum = sum + f
    if sum > nstates {
      raise Corrupt(
        what="fse: frequency table",
        detail="symbols up to \{sym} need \{sum} states, the table has \{nstates}",
      )
    }
    if f > nstates {
      raise Corrupt(
        what="fse: frequency table",
        detail="symbol \{sym} appears \{f} times, the table has \{nstates} states",
      )
    }
    let k = leading_zeros(f) - n_clz
    let j0 = ((2 * nstates) >> k) - f
    let mut j = 0
    while j < f {
      if j < j0 {
        out.push(FseValueEntry::{
          total_bits: k + vbits[sym],
          value_bits: vbits[sym],
          delta: ((f + j) << k) - nstates,
          vbase: vbase[sym],
        })
      } else {
        out.push(FseValueEntry::{
          total_bits: k - 1 + vbits[sym],
          value_bits: vbits[sym],
          delta: (j - j0) << (k - 1),
          vbase: vbase[sym],
        })
      }
      j = j + 1
    }
  }
  if out.length() != nstates {
    raise Corrupt(
      what="fse: frequency table",
      detail="describes \{out.length()} states, the table has \{nstates}",
    )
  }
  out
}

///|
/// `count_leading_zeros` for the small table sizes this format uses.
///
/// Written out rather than taken from the standard library because the value is
/// used as a shift amount, and the identity that matters here is
/// `n_clz(f) + floor(log2(f)) == 31 - ...` for 32-bit inputs - the exact
/// inverse of what one might reach for first.
fn leading_zeros(v : Int32) -> Int32 raise DecodeError {
  if v <= 0 {
    raise BadValue(field="fse: leading zeros of", value=v.to_int64())
  }
  // Counted on a 32-bit word, which is the width the format's `clz` is
  // defined over. Doing it in `Int` does not work: on the wasm backend `Int`
  // is 32 bits and `0x8000_0000` is already negative, so a comparison against
  // it is false on the first pass and the function returns zero for every
  // input. Every `k` in the table then comes out zero and the stream stops
  // moving.
  let x : UInt32 = v.reinterpret_as_uint()
  let mut n = 0
  let mut cur = x
  while cur < 0x8000_0000U {
    cur = cur << 1
    n = n + 1
  }
  n
}

///|
/// The decoder's bit stream.
///
/// The payload is read from its end towards its start. `pos` is the next byte
/// to load, moving down; `accum` holds the bits already loaded, least
/// significant bit first.
pub(all) struct BitStream {
  bytes : Bytes
  /// Next byte to load, moving downwards.
  mut pos : Int32
  /// Bits loaded but not yet consumed, in the low end of the word.
  mut accum : UInt64
  /// How many of `accum`'s low bits are live.
  mut nbits : Int32
}

///|
/// Starts a stream that begins `nbits` bits before the end of `bytes`.
///
/// The reference implementation loads 8 bytes when the tail carries any bits
/// and 7 when it carries none, so that a zero-bit tail still has room for the
/// first `pull`. Both cases are present here.
fn BitStream::start(bytes : Bytes, trailing_bits : Int32) -> BitStream {
  let s = BitStream::{ bytes, pos: bytes.length(), accum: 0, nbits: 0, }
  // An empty payload is legal when the table asks for no bits from it: a block
  // whose literals are all one symbol has every `k` at zero, so nothing is
  // read. Starting with an empty accumulator describes that exactly, and
  // demanding seven bytes of it would reject a block Apple writes.
  if bytes.length() == 0 {
    return s
  }
  // Non-zero, not positive: the field is stored biased by seven, so a stream
  // that ends five bits short of a byte carries -5 here. Testing for `> 0`
  // sends that stream down the "no trailing bits" path and every subsequent
  // read is five bits out of step.
  if trailing_bits != 0 {
    // A payload shorter than the eight-byte load is legal: the reference
    // implementation reads it as the low bytes of the accumulator and lets
    // the rest be whatever precedes the payload in the file. Nothing in those
    // upper bits is ever consumed - they sit above the live `nbits` - so
    // zeroing them gives the same stream without reading outside the buffer.
    let n = if s.pos < 8 { s.pos } else { 8 }
    s.pos = s.pos - n
    // The live bits are the low `nbits`. With a negative `trailing_bits` the
    // encoder left the top of the word zero, and the reference implementation
    // rejects a stream where it did not; masking is the same check with the
    // same result, and keeps the state space of the type honest.
    // Both the mask and the live count are relative to how many bytes were
    // actually loaded, not to eight: a one-byte payload carrying seven bits
    // has seven live bits, and masking against sixty-four would claim bits
    // that are not there.
    s.nbits = trailing_bits + n * 8
    s.accum = load_u64_padded(bytes, s.pos) & mask_lsb(s.nbits)
  } else {
    // Seven bytes when the tail carries no bits, eight when it does. Both are
    // bounded by what the payload actually holds, for the same reason as
    // above.
    let n = if s.pos < 7 { s.pos } else { 7 }
    s.pos = s.pos - n
    s.nbits = trailing_bits + n * 8
    s.accum = load_u64_padded(bytes, s.pos) & mask_lsb(s.nbits)
  }
  s
}

///|
/// Tops the accumulator back up to at least 57 live bits.
///
/// The reference implementation moves by whole bytes and refuses to read past
/// the start of the payload, which is how a truncated payload is detected
/// rather than read as zeroes.
fn BitStream::flush(self : BitStream) -> Unit raise DecodeError {
  let nbits = (63 - self.nbits) & -8
  if nbits == 0 {
    return
  }
  let at = self.pos - (nbits >> 3)
  if at < 0 {
    // The reference implementation can read this refill from bytes before the
    // payload, which the encoder leaves there and the decoder never uses: the
    // bits that land in the accumulator from that far back are always shifted
    // out before they are consumed. Its check is against the start of the
    // whole file, so it does not trip. This decoder is handed the payload on
    // its own, so the same refill would be a genuine read before the buffer.
    // Taking what is there and zero-filling the rest gives the identical
    // accumulator without reading anything the payload does not contain.
    let available = self.pos
    if available < 0 {
      raise OutOfBounds(
        what="fse: bit stream refill",
        offset=at.to_int64(),
        size=(nbits >> 3).to_int64(),
        limit=self.bytes.length().to_int64(),
      )
    }
  }
  let incoming = load_u64_padded(self.bytes, at)
  self.accum = (self.accum << nbits) | (incoming & mask_lsb(nbits))
  self.nbits = self.nbits + nbits
  // Never below zero: a refill past the start of the payload contributes
  // zeroes, and letting `pos` run negative would make the next refill read
  // from a place that does not exist even as padding.
  self.pos = if at < 0 { 0 } else { at }
}

///|
/// Loads eight bytes, treating anything before the start of the payload as
/// zero.
///
/// `flush` has already checked that the byte range it needs is inside the
/// payload, but the eight-byte load can run one byte past the start of the
/// payload, where the reference implementation reads into the header it still
/// has in memory. Zeroing is the same value the encoder wrote there and does
/// not read out of the buffer.
fn load_u64_padded(bytes : Bytes, at : Int32) -> UInt64 {
  let mut v = 0UL
  let mut i = 0
  while i < 8 {
    let j = at + i
    if j >= 0 && j < bytes.length() {
      v = v | (bytes.at(j).to_int().to_uint64() << (8 * i))
    }
    i = i + 1
  }
  v
}

///|
/// The low `n` bits of an all-ones word.
fn mask_lsb(n : Int32) -> UInt64 {
  if n <= 0 {
    0UL
  } else if n >= 64 {
    0xFFFF_FFFF_FFFF_FFFFUL
  } else {
    (1UL << n) - 1UL
  }
}

///|
/// Takes the next `n` bits, which are the *highest* of the live ones.
///
/// The low `nbits` of `accum` are always the valid bits, so the next value
/// read is the one just above them. Taking from the low end instead reads
/// every field backwards, which produces a stream that looks structurally
/// valid and decodes to noise.
fn BitStream::pull(self : BitStream, n : Int32) -> UInt64 raise DecodeError {
  if n < 0 {
    raise BadValue(field="fse: bits to pull", value=n.to_int64())
  }
  if n > self.nbits {
    raise Corrupt(
      what="fse: bit stream",
      detail="needs \{n} bits, \{self.nbits} are live",
    )
  }
  self.nbits = self.nbits - n
  let v = self.accum >> self.nbits
  self.accum = self.accum & mask_lsb(self.nbits)
  v
}

///|
/// Decodes one literal symbol and advances the state.
fn literal_decode(
  state : Int32,
  table : Array[FseEntry],
  stream : BitStream,
) -> (Int32, Int32) raise DecodeError {
  if state < 0 || state >= table.length() {
    raise BadValue(field="fse: literal state", value=state.to_int64())
  }
  let e = table[state]
  let bits = stream.pull(e.k)
  let next = e.delta + bits.to_int()
  // The arithmetic should keep the state inside the table: `delta` is built
  // from the frequency counts so that `delta + bits` lands in
  // `[0, table.length())`. Masking with `& 0xFFFF` would also "work" here,
  // because every table is under 65536 states - but it would hide a corrupt
  // frequency table by wrapping the state back into range and carrying on,
  // which is exactly the bug that is hardest to find later.
  if next < 0 || next >= table.length() {
    raise Corrupt(
      what="fse: literal state",
      detail="\{next} is outside a table of \{table.length()}",
    )
  }
  (next, e.symbol)
}

///|
/// Decodes one value symbol and advances the state.
///
/// The value is the base plus the extra bits, which come from the same stream
/// directly rather than through the table.
fn value_decode(
  state : Int32,
  table : Array[FseValueEntry],
  stream : BitStream,
) -> (Int32, Int32) raise DecodeError {
  if state < 0 || state >= table.length() {
    raise BadValue(field="fse: value state", value=state.to_int64())
  }
  let e = table[state]
  let bits = stream.pull(e.total_bits)
  let next = e.delta + (bits >> e.value_bits).to_int()
  if next < 0 || next >= table.length() {
    raise Corrupt(
      what="fse: value state",
      detail="\{next} is outside a table of \{table.length()}",
    )
  }
  let value = e.vbase + (bits & mask_lsb(e.value_bits)).to_int()
  (next, value)
}

///|
/// The extra bits each L symbol carries, from `lzfse_internal.h`.
let l_extra_bits : Array[Int32] = [
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8,
]

///|
/// The base value each L symbol stands for.
let l_base_value : Array[Int32] = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
]

///|
/// The extra bits each M symbol carries.
let m_extra_bits : Array[Int32] = [
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11,
]

///|
/// The base value each M symbol stands for.
let m_base_value : Array[Int32] = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
]

///|
/// The extra bits each D symbol carries: every four symbols add one bit.
let d_extra_bits : Array[Int32] = [
  0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6,
  6, 7, 7, 7, 7, 8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12,
  12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
]

///|
/// The base value each D symbol stands for.
let d_base_value : Array[Int32] = [
  0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124,
  156, 188, 220, 252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788,
  2044, 2556, 3068, 3580, 4092, 5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380,
  20476, 24572, 28668, 32764, 40956, 49148, 57340, 65532, 81916, 98300, 114684, 131068,
  163836, 196604, 229372,
]

///|
/// The extra-bits table for L, M or D, chosen by name.
fn extra_bits(kind : String) -> Array[Int32] raise DecodeError {
  match kind {
    "l" => l_extra_bits
    "m" => m_extra_bits
    "d" => d_extra_bits
    _ => raise BadValue(field="fse: value kind", value=0L)
  }
}

///|
/// The base table for L, M or D.
fn base_value(kind : String) -> Array[Int32] raise DecodeError {
  match kind {
    "l" => l_base_value
    "m" => m_base_value
    "d" => d_base_value
    _ => raise BadValue(field="fse: value kind", value=0L)
  }
}
