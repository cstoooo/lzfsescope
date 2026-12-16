// LZVN blocks taken out of files Apple shipped.

///|
/// Decodes a committed LZVN block and compares it with the plaintext Apple's
/// own decoder produced for it.
fn check_real(name : String) -> Unit raise {
  let body = read("internal/fixtures/\{name}.bin")
  let want = read("internal/fixtures/\{name}.raw")
  let got = lzvn_decode(body, want.length().to_int64()) catch {
    e => fail("\{name}: \{e.to_string()}")
  }
  if got.length() != want.length() {
    fail("\{name}: decoded \{got.length()} bytes, expected \{want.length()}")
  }
  let mut i = 0
  while i < want.length() {
    if got.at(i) != want.at(i) {
      fail("\{name}: byte \{i} of \{want.length()} differs")
    }
    i = i + 1
  }
}

///|
/// Two `bvxn` blocks from shipped asset catalogs decode to their declared
/// sizes.
///
/// The generated samples exercise the opcodes the encoder emits for input this
/// repository chose. These blocks are from files Apple shipped, and each one
/// contains something the samples did not reach. Both are committed rather
/// than generated, because the point is that nobody here wrote them.
///
/// `real_bvxn` failed first because the medium-distance mask was too wide,
/// taking `0x80`-`0x9F` as well as the medium-distance range.
///
/// `real_med_d` failed for the reason the opcode table now exists. Classifying
/// opcodes by their low bits made `0xA7` - a medium-distance opcode, since the
/// whole of `0xA0`-`0xBF` is - look like a three-byte large-distance opcode
/// with two extra bytes of literal attached. The stream resynchronised by
/// chance and then came apart on a match nine kilobytes back from a position
/// three thousand bytes in. One byte in 2441, and only in this file.
///
/// That is why the dispatch is a table copied from the reference decoder and
/// not a set of masks: a mask that is wrong by one byte is wrong on a stream
/// nobody has, and right on every stream that gets tested.
test "lzvn: blocks from shipped asset catalogs" {
  check_real("real_bvxn")
  check_real("real_med_d")
}
