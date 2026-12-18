// The FSE layer, against values the format defines.

///|
/// `leading_zeros` counts the way the format's `clz` does.
///
/// Only the *difference* `clz(f) - clz(nstates)` reaches the tables, so a
/// version that is off by one for every input still produces correct tables
/// and passes every sample. The absolute value is pinned here because it is
/// what the name claims, and a reader coming to the function should not have
/// to work out whether an off-by-one is intended.
test "fse: leading_zeros matches the format's clz" {
  assert_eq(leading_zeros(0x4000_0000), 1)
  assert_eq(leading_zeros(0x1000_0000), 3)
  assert_eq(leading_zeros(1024), 21)
  assert_eq(leading_zeros(256), 23)
  assert_eq(leading_zeros(64), 25)
  assert_eq(leading_zeros(13), 28)
  assert_eq(leading_zeros(1), 31)
}

///|
/// A single-symbol table fills every state with that symbol.
///
/// The degenerate case, and the one where the FSE arithmetic has no room to be
/// subtly wrong: one symbol with frequency equal to the state count means `k`
/// is zero everywhere, so the state never moves and no bits are read at all.
/// A table builder that divided by a frequency of zero, or that left a state
/// unassigned when one symbol claimed them all, would fail here.
test "fse: a single symbol claims every state" {
  // A table that sums exactly to its state count, which is what the block
  // header requires and what `decode_frequency_tables` checks.
  let freq : Array[Int32] = [64]
  let table = build_literal_table(64, freq)
  assert_eq(table.length(), 64)
  // One symbol with every state: k is zero, so decoding reads no bits.
  for e in table {
    assert_eq(e.k, 0)
    assert_eq(e.symbol, 0)
  }
}

///|
/// The frequency code's two escape cases read a wider value than their prefix.
///
/// The code is a fixed lookup on the low five bits of the stream: most entries
/// carry a two-, three- or five-bit value, but low bits `7` and `15` escape to
/// an eight-bit and a fourteen-bit field read from just above. Those two cases
/// are how the literal table expresses a frequency of 263 or a state count, and
/// nothing before the first `bvx2` block reaches them - so nothing before the
/// first block would notice a version that read the escape from the wrong bit
/// or with the wrong bias.
///
/// Each word below is the smallest one whose low five bits select the case, and
/// the expected value is the one `lzfse_decode_v1_freq_value` returns.
test "fse: the frequency code's two escape cases" {
  /// Reads one value from a word, with no more bytes to refill from.
  fn read_from(accum : UInt32) -> Int32 raise {
    let r = FreqReader::{
      bytes: Bytes::from_array([]),
      pos: 0,
      accum,
      nbits: 32,
    }
    r.read_value()
  }

  // Low bits 0: two bits, value 0, nothing above it to confuse it.
  assert_eq(read_from(0x00000000U), 0)
  // Low bits 1: three bits, value 2.
  assert_eq(read_from(0x00000001U), 2)
  // Low bits 4: two bits, value 0 - the code is on the low bits, not the value
  // of the word, so the 4 in bit 2 must not leak into the answer.
  assert_eq(read_from(0x00000004U), 0)
  // Low bits 7: the eight-bit escape, biased by eight. The high nibble 0xF is
  // added to the bias, so 8 + 15 = 23.
  assert_eq(read_from(0xF7U), 23)
  // And with the nibble zero it is exactly the bias.
  assert_eq(read_from(0x07U), 8)
  // Low bits 15: the fourteen-bit escape, biased by twenty-four. Its payload
  // starts at bit 4 and is ten bits wide, so all ones there is the maximum.
  assert_eq(read_from(0x3FFFU), 24 + 0x3FF)
  assert_eq(read_from(0x0FU), 24)
}

///|
/// Every one of the thirty-two prefixes decodes to the value the reference table
/// gives it, and none of them is refused.
///
/// The `-1` entries in the reference's value column are exactly the four slots
/// whose width column says eight or fourteen, so the reader tests the width
/// first and the `-1` is never the answer. That makes the `value < 0` check in
/// `read_value` unreachable from any input - worth knowing before trusting it to
/// catch anything. It stays as a guard against the two tables being transcribed
/// out of step: if a `-1` ever moved to a slot with a small width, the check
/// would fire instead of a negative frequency entering a sum.
///
/// The expected numbers are `lzfse_decode_v1_freq_value`'s, prefix by prefix.
/// All thirty-two are listed rather than a sample, because the failure this
/// catches is one entry of a transcribed table being wrong, and a sample would
/// have to be lucky to include it. The earlier version of this test looped over
/// the prefixes and fed the same word every time, so it checked one prefix
/// thirty-two times and would have passed with the whole table shifted.
test "fse: all thirty-two frequency prefixes decode to their table value" {
  let want : Array[Int32] = [
    // The escape slots are 7, 15, 23 and 31: 8 + payload and 24 + payload, with
    // a payload of zero here, so 8 and 24.
    0, 2, 1, 4, 0, 3, 1, 8, 0, 2, 1, 5, 0, 3, 1, 24, 0, 2, 1, 6, 0, 3, 1, 9, 0, 2,
    1, 7, 0, 3, 1, 25,
  ]
  for prefix in 0..<32 {
    // The word is the prefix itself: its low five bits select the case and every
    // bit above them is zero, so an escape reads a payload of zero.
    let accum : UInt32 = prefix.reinterpret_as_uint()
    let r = FreqReader::{
      bytes: Bytes::from_array([]),
      pos: 0,
      accum,
      nbits: 32,
    }
    let got = Some(r.read_value()) catch { _ => None }
    match got {
      Some(v) =>
        if v != want[prefix] {
          fail(
            "prefix \{prefix} decoded to \{v}, the format says \{want[prefix]}",
          )
        }
      None =>
        fail("prefix \{prefix} was refused; the two tables have drifted apart")
    }
  }
}

///|
/// A frequency table that does not fill its state space is refused.
///
/// The counts come from the file, so a wrong one is an input error rather than
/// a programming mistake, and reporting it is better than building a table
/// with a hole in it.
test "reject: an fse table that does not fill its states" {
  let short : Array[Int32] = [8]
  let r = try {
    let _ = build_literal_table(64, short)
    "built a table anyway"
  } catch {
    e => e.to_string()
  }
  assert_true(r.contains("describes 8 states"), msg=r)
}
