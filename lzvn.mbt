// The LZVN instruction stream, as LZFSE's `bvxn` blocks use it.
//
// LZVN is the smaller of Apple's two compressors: a byte-oriented LZ77 with no
// entropy coding and a distance limited to what 16 bits hold. `libcompression`
// uses it for input too small or too incompressible for the FSE path, and
// LZFSE wraps it in a `bvxn` block. That block form is what this file decodes.
//
// The instruction set is transcribed from Apple's published implementation
// (`lzvn_decode_base.c` in the open-source `lzfse` project). Two details are
// easy to get wrong and are called out where they appear: a literal belongs
// to the *end* of the opcode that introduces it, and the "previous distance"
// opcodes reuse the distance set by an earlier one.
//
// There is a second, unrelated format that also calls itself LZVN:
// `libcompression`'s `COMPRESSION_LZVN` writes standalone `.lzvn` files whose
// body is not this instruction stream at all - under 256 bytes it is the raw
// input, and above it uses a block structure this file does not implement.
// That format has no published description. What is here is the encoding
// LZFSE actually uses, which is the one inside `.ipsw` and `.aar` files.

///|
/// Reads a little-endian 16-bit value.
fn lzvn_u16(bytes : Bytes, at : Int32) -> Int32 raise DecodeError {
  if at + 2 > bytes.length() {
    raise OutOfBounds(
      what="lzvn: 16-bit field",
      offset=at.to_int64(),
      size=2L,
      limit=bytes.length().to_int64(),
    )
  }
  bytes.at(at).to_int() | (bytes.at(at + 1).to_int() << 8)
}

///|
/// Reads one byte, reporting truncation rather than panicking.
fn lzvn_byte(bytes : Bytes, at : Int32) -> Int32 raise DecodeError {
  if at >= bytes.length() {
    raise OutOfBounds(
      what="lzvn: opcode byte",
      offset=at.to_int64(),
      size=1L,
      limit=bytes.length().to_int64(),
    )
  }
  bytes.at(at).to_int()
}

///|
/// The output buffer, grown as instructions are applied.
///
/// An array rather than a `Buffer` because a match reads back from what this
/// same match has already written: a run of one repeated byte is encoded as
/// distance 1 and a long length, and the copy has to see its own output.
priv struct LzvnOutput {
  bytes : Array[Byte]
}

///|
/// Appends one byte.
fn LzvnOutput::push(self : LzvnOutput, b : Int32) -> Unit {
  self.bytes.push(b.to_int64().to_byte())
}

///|
/// Copies `len` bytes from `dist` bytes back, byte at a time.
///
/// Byte at a time is the definition, not a simplification. With `dist < len`
/// the source window overlaps the destination, and the format says the copy
/// behaves as though it went in increasing address order; that is what makes
/// distance 1 splat the previous byte for the whole length.
fn LzvnOutput::copy_match(
  self : LzvnOutput,
  dist : Int32,
  len : Int32,
) -> Unit raise DecodeError {
  if dist == 0 {
    raise BadValue(field="lzvn: match distance", value=0L)
  }
  if dist > self.bytes.length() {
    raise Corrupt(
      what="lzvn: match distance",
      detail="\{dist} bytes back from position \{self.bytes.length()}, which is shorter than that",
    )
  }
  let mut i = 0
  while i < len {
    let b = self.bytes.at(self.bytes.length() - dist).to_int()
    self.bytes.push(b.to_int64().to_byte())
    i = i + 1
  }
}

///|
/// The opcode dispatch table, transcribed entry for entry from the jump table
/// in `lzvn_decode_base.c`.
///
/// This is a table and not a set of bit tests because the instruction set does
/// not divide along its own bit fields. The first sixty-four opcodes are the
/// small-distance form with `pre_d`, `nop` and `eos` inlaid at fixed places, so
/// no mask separates them cleanly. The obvious tests all over-accept, and
/// over-accepting is invisible until a stream happens to contain the byte:
///
///   * `(op & 7) == 6` takes `0xA6`, `0xAE`, `0xB6` and `0xBE`, which are
///     `med_d` opcodes. One of those in a shipped asset catalog was read as a
///     one-byte previous-distance opcode and the stream decoded to 3387 of its
///     3605 bytes before a match ran off the front of the buffer.
///   * `(op & 7) == 7` in the same position takes `0xA7`, `0xAF`, `0xB7` and
///     `0xBF`, the rest of the `med_d` range, as three-byte large-distance
///     opcodes.
///   * `op & 0x10` looks like it separates `pre_d` from `udef` in the groups
///     that hold both, and fails in `0x10`-`0x1F` and `0x30`-`0x3F`, where the
///     low half is `sml_d` and not undefined.
///
/// The undefined entries are real: `0x70`-`0x7F` and `0xD0`-`0xDF` are entire
/// groups the format leaves unused, and the encoder never emits them. The
/// reference decoder stops on them. Reaching one here means the stream was
/// already misparsed, so this decoder says so rather than falling through to a
/// guess.
let opcode_kind : Array[Int32] = [
  // 0x00
  0, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0, 0, 0, 0, 4, 1,
  // 0x10
   0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0, 0, 0, 10, 1,
  // 0x20
   0, 0, 0, 0, 0, 0, 10, 1, 0, 0, 0, 0, 0, 0, 10, 1,
  // 0x30
   0, 0, 0, 0, 0, 0, 10, 1, 0, 0, 0, 0, 0, 0, 10, 1,
  // 0x40
   0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 2, 1,
  // 0x50
   0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 2, 1,
  // 0x60
   0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 2, 1,
  // 0x70
   10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
  // 0x80
   0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 2, 1,
  // 0x90
   0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 2, 1,
  // 0xA0
   3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
  // 0xB0
   3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
  // 0xC0
   0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 2, 1,
  // 0xD0
   10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
  // 0xE0
   6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
  // 0xF0
   8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
]

///|
/// What `opcode_kind` means, in the order those codes were assigned.
const KIND_SML_D : Int32 = 0

///|
const KIND_LRG_D : Int32 = 1

///|
const KIND_PRE_D : Int32 = 2

///|
const KIND_MED_D : Int32 = 3

///|
const KIND_NOP : Int32 = 4

///|
const KIND_EOS : Int32 = 5

///|
const KIND_LRG_L : Int32 = 6

///|
const KIND_SML_L : Int32 = 7

///|
const KIND_LRG_M : Int32 = 8

///|
const KIND_SML_M : Int32 = 9

///|
const KIND_UNDEFINED : Int32 = 10

///|
/// Decodes one LZVN instruction stream that is declared to produce `n_raw`
/// bytes.
///
/// `n_raw` comes from the enclosing block header and is a contract: a stream
/// that produces a different number is malformed, and saying so is better than
/// returning a shorter answer the caller has no way to notice.
///
/// It is an `Int64` because the field is an unsigned 32-bit length. As an
/// `Int32` a declared `0xFFFFFFF0` arrived as `-16`, and this loop then never
/// entered - the output length starts at zero, zero is not less than minus
/// sixteen - so the mismatch below reported a stream that had decoded nothing
/// against a negative count. Read unsigned, the same claim is four billion, the
/// loop runs until the input is exhausted, and the mismatch says what actually
/// went wrong.
fn lzvn_decode(src : Bytes, n_raw : Int64) -> Bytes raise DecodeError {
  let out = LzvnOutput::{ bytes: [], }
  // The distance is state that most opcodes leave alone: `sml_m`, `lrg_m`,
  // `pre_d`, `sml_l` and `lrg_l` all reuse whatever the last distance-carrying
  // opcode set. Starting at zero means using one before any is set is caught
  // by `copy_match` rather than producing a plausible wrong answer.
  let mut dist = 0
  let mut ip = 0
  while ip < src.length() && out.bytes.length().to_int64() < n_raw {
    let step = lzvn_step(src, ip, out, dist)
    dist = step.1
    ip = ip + step.0
    if out.bytes.length().to_int64() > n_raw {
      raise OutputOverflow(written=out.bytes.length().to_int64(), limit=n_raw)
    }
  }
  if out.bytes.length().to_int64() != n_raw {
    raise Corrupt(
      what="lzvn: output length",
      detail="produced \{out.bytes.length()} bytes, the block declares \{n_raw}",
    )
  }
  Bytes::from_array(out.bytes)
}

///|
/// Applies one opcode, returning how many input bytes it consumed and the match
/// distance in effect afterwards.
fn lzvn_step(
  src : Bytes,
  ip : Int32,
  out : LzvnOutput,
  dist : Int32,
) -> (Int32, Int32) raise DecodeError {
  let op = src.at(ip).to_int()
  // (opcode length, literal length, match length, new distance or -1).
  // One tuple rather than four locals because MoonBit has no uninitialised
  // bindings, and a mutable four-tuple assigned in nine branches is worse.
  let shape : (Int32, Int32, Int32, Int32) = match opcode_kind[op] {
    KIND_SML_D =>
      // `LLMMMDDD DDDDDDDD LITERAL`, distance 0..2047.
      (
        2,
        (op >> 6) & 0x03,
        ((op >> 3) & 0x07) + 3,
        ((op & 0x07) << 8) | lzvn_byte(src, ip + 1),
      )
    KIND_LRG_D =>
      // `LLMMM111 DDDDDDDD DDDDDDDD LITERAL`: a full 16-bit distance, which
      // needs a match to be nowhere near the start of the output.
      (3, (op >> 6) & 0x03, ((op >> 3) & 0x07) + 3, lzvn_u16(src, ip + 1))
    KIND_PRE_D =>
      // `LLMMM110 LITERAL`: no distance field at all, and the opcode is one
      // byte. The distance carries over from an earlier opcode.
      (1, (op >> 6) & 0x03, ((op >> 3) & 0x07) + 3, -1)
    KIND_MED_D => {
      // `101LLMMM DDDDDDMM DDDDDDDD LITERAL`: two more length bits and six
      // more distance bits than the small form.
      let op23 = lzvn_u16(src, ip + 1)
      (
        3,
        (op >> 3) & 0x03,
        (((op & 0x07) << 2) | (op23 & 0x03)) + 3,
        (op23 >> 2) & 0x3FFF,
      )
    }
    KIND_LRG_L => (2, lzvn_byte(src, ip + 1) + 16, 0, -1)
    KIND_SML_L => (1, op & 0x0F, 0, -1)
    KIND_LRG_M => (2, 0, lzvn_byte(src, ip + 1) + 16, -1)
    KIND_SML_M => (1, 0, op & 0x0F, -1)
    KIND_NOP =>
      // Padding. Not a zero-length match: the encoder emits these to align a
      // stream and they consume one byte and produce nothing. Only two bytes
      // have this meaning, `0x0E` and `0x16`.
      (1, 0, 0, -1)
    KIND_EOS =>
      raise Corrupt(
        what="lzvn: end of stream",
        detail="reached the end-of-stream opcode at byte \{ip} with \{out.bytes.length()} bytes produced so far",
      )
    KIND_UNDEFINED =>
      raise Corrupt(
        what="lzvn: opcode",
        detail="0x\{hex(op)} at byte \{ip} is not a defined instruction",
      )
    _ =>
      raise Corrupt(
        what="lzvn: opcode",
        detail="0x\{hex(op)} at byte \{ip} has kind \{opcode_kind[op]}",
      )
  }
  let opc_len = shape.0
  let lit_len = shape.1
  let match_len = shape.2
  let new_dist = shape.3
  // The literal follows the whole opcode, distance field included. Reading it
  // from `ip + 1` instead of `ip + opc_len` decodes something that looks
  // plausible and is not the format.
  let lit_at = ip + opc_len
  if lit_at + lit_len > src.length() {
    raise OutOfBounds(
      what="lzvn: literal bytes",
      offset=lit_at.to_int64(),
      size=lit_len.to_int64(),
      limit=src.length().to_int64(),
    )
  }
  let mut i = 0
  while i < lit_len {
    out.push(src.at(lit_at + i).to_int())
    i = i + 1
  }
  let effective = if new_dist >= 0 { new_dist } else { dist }
  if match_len > 0 {
    out.copy_match(effective, match_len)
  }
  (lit_at + lit_len - ip, effective)
}
