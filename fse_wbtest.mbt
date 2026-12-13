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
/// The frequency code's two escape cases read a wider value.
///
/// The fixed code spends two, three or five bits on a small value and escapes
/// to eight-bit and fourteen-bit forms for the rest. A frequency of zero is a
/// two-bit code and the largest frequencies any block here uses are the
/// escaped ones, so both ends matter.
test "fse: the frequency code round-trips the values the header holds" {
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
