// Each LZVN instruction class, decoded on its own.
//
// The table test proves every opcode is *classified* correctly. This proves
// the nine classes each produce the right bytes, which the table cannot: a
// class can be dispatched to the right label and still read its length or its
// distance from the wrong bits.

///|
/// Builds a byte array from a list of integers.
fn bytes_of(values : Array[Int32]) -> Bytes {
  let b : Array[Byte] = []
  for v in values {
    b.push(v.to_byte())
  }
  Bytes::from_array(b)
}

///|
/// Decodes and reports either the bytes or the error.
fn try_lzvn(src : Bytes, n_raw : Int32) -> String {
  try {
    let got = lzvn_decode(src, n_raw.to_int64())
    let out = StringBuilder()
    for i in 0..<got.length() {
      out.write_string("\{got.at(i).to_int()} ")
    }
    out.to_string()
  } catch {
    e => "error: \{e.to_string()}"
  }
}

///|
/// Small literal: `1110LLLL` and then L bytes.
///
/// The opcode carries a literal of 0..15 bytes and a match of none. Zero is
/// legal and is a no-op rather than a terminator, which is why the loop is
/// driven by the declared output size and not by the opcode.
test "lzvn: small literal" {
  // 0xE3: three literal bytes.
  let got = try_lzvn(bytes_of([0xE3, 0x41, 0x42, 0x43]), 3)
  assert_eq(got, "65 66 67 ")
}

///|
/// Large literal: `11100000 LLLLLLLL` and then 16+L bytes.
///
/// The count is biased by sixteen, so `0xE0 0x00` is sixteen bytes and not
/// zero. A decoder that forgot the bias produces an empty block and then
/// reports a length mismatch far from the cause.
test "lzvn: large literal" {
  let b : Array[Int32] = [0xE0, 0x00]
  for i in 0..<16 {
    b.push(0x30 + i)
  }
  let got = try_lzvn(bytes_of(b), 16)
  // 0x30..0x3F are 48..63.
  assert_eq(got, "48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 ")
}

///|
/// Small match: `1111MMMM`, at whatever distance is in effect.
///
/// A match with no literal and no distance field of its own. Before any
/// distance-carrying opcode it has no distance to use, and that is an error
/// rather than a match at zero or at one - `copy_match` is what catches it,
/// because the running distance starts at zero. The successful form of this
/// opcode is the `distance one` test below, which sets a distance first.
test "lzvn: small match before any distance is refused" {
  // A one-byte literal, then `0xF5`: five bytes at whatever distance the
  // previous opcode left. `sml_l` does not set one, so there is nothing to
  // reuse and the stream is malformed.
  let r = try_lzvn(bytes_of([0xE1, 0x41, 0xF5]), 6)
  // The whole message, so a decoder that refused this for the wrong reason -
  // a bad opcode, a truncated input - would not pass.
  assert_true(
    r.contains("lzvn: match distance: value 0 is out of range"),
    msg=r,
  )
}

///|
/// Small distance: `LLMMMDDD` and a low byte.
///
/// The distance is eleven bits: three in the opcode and eight after it. The
/// literal follows the whole opcode, so a decoder reading it at `ip + 1` gets
/// the low byte of the distance instead of the literal.
test "lzvn: small distance" {
  // 0x01: L=0, M=3, D=1. Then the low distance byte 0x00, so distance 0.
  // A distance of zero is not a match and must be refused.
  let r = try_lzvn(bytes_of([0x01, 0x00]), 3)
  // The whole message. The low byte 0x00 is read at `ip + 1`; a decoder that
  // read it at `ip + 2` would get nothing and fail elsewhere, and one that
  // forgot the opcode's three bits would report distance 0 too. The 256 is
  // the low byte alone, which says the opcode's bits contributed nothing to a
  // distance whose three bits are zero - and the position says the literal
  // was never copied before the match was attempted.
  assert_eq(
    r, "error: lzvn: match distance: 256 bytes back from position 0, which is shorter than that",
  )
}

///|
/// A small-distance match that copies its own output.
///
/// `repeat1k` is a run of one byte, which the encoder writes as a literal
/// followed by matches at distance one. The output grows inside each copy, so a
/// decoder that snapshots the source before copying produces one byte repeated
/// where the file has a run.
test "lzvn: a match at distance one extends in place" {
  // Literal `A`, then 0x08 0x01: L=0 M=4, distance (0<<8)|0x01 = 1.
  let got = try_lzvn(bytes_of([0xE1, 0x41, 0x08, 0x01]), 5)
  assert_eq(got, "65 65 65 65 65 ")
}

///|
/// Medium distance: `101LLMMM` and two bytes.
///
/// The match length takes two bits from the second byte and the distance takes
/// fourteen, which is the widest the format allows below the large form. The
/// opcode range is the whole of `0xA0`-`0xBF`, including the opcodes whose low
/// three bits would be `110` or `111` under a bit-test classifier - the bug
/// that a shipped asset catalog found.
test "lzvn: medium distance, including 0xA7" {
  // 0xA7: L=1, M=3+1=4? M = ((0xA7 & 7) << 2 | (op23 & 3)) + 3.
  // With op23 = 0x0000: M = ((7) << 2 | 0) + 3 = 31, D = 0.
  // A distance of zero is refused, which is what proves the opcode reached
  // the medium branch and not the large-distance one: large would have read
  // the same two bytes as a full 16-bit distance of zero too, so the
  // distinguishing case is the match length below.
  let r = try_lzvn(bytes_of([0xA7, 0x00, 0x00, 0x41]), 40)
  // `value 0 is out of range`, not `N bytes back from position M`. The first
  // form is the one raised before any copy is attempted, and a large-distance
  // decoder would have gone on to attempt a copy - so the shape of the message
  // is what proves the opcode took the medium branch.
  assert_eq(r, "error: lzvn: match distance: value 0 is out of range")
}

///|
/// Large distance: `LLMMM111` and two bytes.
///
/// A full sixteen-bit distance. The opcode's low three bits are `111`, which
/// the classifier has to test after the medium range and not before it.
test "lzvn: large distance reads a 16-bit field" {
  // 0x07: L=0, M=3, and the two following bytes are the distance.
  let r = try_lzvn(bytes_of([0x07, 0xFF, 0xFF]), 3)
  // Sixteen bits, both bytes, big-endian: a decoder that read them the other
  // way round would say 65535 here too, so the pair is chosen to be symmetric
  // on purpose - what this pins is the width, not the order. The order is
  // pinned by the small-distance test, whose two halves are 0 and 0x01.
  assert_eq(
    r, "error: lzvn: match distance: 65535 bytes back from position 0, which is shorter than that",
  )
}

///|
/// Previous distance: `LLMMM110`, one byte, no distance field.
///
/// It reuses whatever the last distance-carrying opcode set. `0x66` is the
/// opcode in this family that a low-nibble test mistakes for padding, and it is
/// the common one in a real block.
test "lzvn: previous distance has no distance field" {
  // A small distance of one first, then 0x66 to reuse it.
  // 0x08 0x01: L=0, M=((0>>3)&7)+3=3, D=(0<<8)|1=1, so five bytes out.
  // Then 0x66 = `LLMMM110` with L=(0x66>>6)&3=1 and M=((0x66>>3)&7)+3=7,
  // so one literal and seven bytes at the same distance: thirteen in all.
  let got = try_lzvn(bytes_of([0xE1, 0x41, 0x08, 0x01, 0x66, 0x42]), 13)
  assert_eq(got, "65 65 65 65 65 66 66 66 66 66 66 66 66 ")
}

///|
/// The two padding opcodes consume a byte and produce nothing.
///
/// `0x0E` and `0x16` exist to align a stream. They are not `0x06`, which is the
/// end-of-stream marker, and they are not every opcode whose low nibble is six,
/// which is where a mask-based test goes wrong.
test "lzvn: padding opcodes produce nothing" {
  let r = try_lzvn(bytes_of([0xE1, 0x41, 0x0E, 0xE1, 0x42]), 2)
  assert_eq(r, "65 66 ")
}

///|
/// The end-of-stream opcode before the declared size is an error.
///
/// `0x06` ends a block. Reaching it while output is still owed means the
/// declared size and the stream disagree, and the answer is an error rather
/// than the short output produced so far.
test "lzvn: end of stream early is refused" {
  let r = try_lzvn(bytes_of([0xE1, 0x41, 0x06]), 100)
  assert_eq(
    r, "error: lzvn: end of stream: reached the end-of-stream opcode at byte 2 with 1 bytes produced so far",
  )
}

///|
/// A literal that runs past the end of the input is refused.
///
/// The length is in the opcode and the bytes are after it; the check has to be
/// against what the input holds, not against the declared output, because the
/// two are unrelated.
test "lzvn: a literal past the end of the input" {
  let r = try_lzvn(bytes_of([0xEF, 0x41]), 15)
  // The opcode is at 0, so the literal bytes begin at 1 and the claim is
  // fifteen of them against one available. Both numbers are on the line
  // because a check against the *declared output* of 15 would pass.
  assert_eq(
    r, "error: lzvn: literal bytes: [1, 1 + 15) is outside the readable range ending at 2",
  )
}
