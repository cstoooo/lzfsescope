// The opcode dispatch table, pinned against the reference decoder's.

///|
/// One character per opcode, in the notation the reference jump table uses:
/// `s` small distance, `l` large distance, `p` previous distance, `m` medium
/// distance, `n` nop, `e` end of stream, `L` large literal, `S` small literal,
/// `M` large match, `T` small match, `?` undefined.
///
/// Transcribed from the jump table in `lzvn_decode_base.c`, entry for entry, by
/// a script that reads that table - not by hand, and not from the decoder's
/// own switch statement, which lists the same opcodes in a different order and
/// is easier to miscount.
///
/// A separate transcription is the point. The implementation's table and this
/// one are both wrong in the same way only if the same person made the same
/// mistake twice in two different notations.
///
/// Four lines of sixty-four:
///
///   0x00  six small, end of stream, large distance, then six more small
///   0x40  the same shape with nop and previous-distance in the seventh slot
///   0x80  medium distance for the whole of 0xA0-0xBF, which is 32 entries
///   0xC0  literals and matches, where the two extra instructions are large
///
/// The pattern breaks wherever it likes. `0x30`-`0x3F` is undefined in the
/// seventh slot and so is `0x70`-`0x7F` and `0xD0`-`0xDF` entirely; `0x08`-
/// `0x0F` is a group of its own; `0x16` is a nop but `0x26` is not.
let reference_dispatch : String = "sssssselssssssnlssssssnlssssss?lssssss?lssssss?lssssss?lssssss?lssssssplssssssplssssssplssssssplssssssplsssssspl????????????????ssssssplssssssplssssssplssssssplmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmssssssplsssssspl????????????????LSSSSSSSSSSSSSSSMTTTTTTTTTTTTTTT"

///|
/// Every opcode maps to the instruction the reference decoder dispatches it to.
///
/// Checked by comparing two tables rather than by decoding anything, because
/// most of these opcodes the encoder never emits and no sample can reach. What
/// can be tested is that the table says what the format says, and that is the
/// property that failed: a classifier built from bit masks agreed with the
/// reference on 210 of 256 opcodes, and the stream that found the other 46 had
/// exactly one of them in it.
test "lzvn: the opcode table matches the reference dispatch" {
  let names : Array[String] = [
    "sml_d", "lrg_d", "pre_d", "med_d", "nop", "eos", "lrg_l", "sml_l", "lrg_m",
    "sml_m", "undefined",
  ]
  let letters : Array[String] = [
    "s", "l", "p", "m", "n", "e", "L", "S", "M", "T", "?",
  ]
  let want = reference_dispatch.to_array()
  assert_eq(want.length(), 256)
  for op in 0..<256 {
    let got = letters[opcode_kind[op]]
    let want_letter = want[op].to_string()
    if got != want_letter {
      fail(
        "opcode 0x\{hex(op)} is \{names[opcode_kind[op]]} here, the reference dispatches it as '\{want_letter}'",
      )
    }
  }
}

///|
/// The opcodes the format leaves undefined are refused rather than guessed at.
///
/// `0x70`-`0x7F` and `0xD0`-`0xDF` are entire unused groups. Reaching one means
/// the stream was already misparsed, and the previous implementation's habit of
/// letting them fall through to the small-distance form is how a misparse turns
/// into plausible output instead of an error.
test "reject: an undefined lzvn opcode" {
  let body : Array[Byte] = [0x70, 0xAA, 0xBB]
  let r = try {
    let _ = lzvn_decode(Bytes::from_array(body), 16L)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  // The whole message: the opcode, the byte it was found at, and that it is not
  // an instruction. `contains("0x70")` also passes if the decoder reported 0x70
  // as an offset rather than as the opcode it refused.
  assert_eq(r, "lzvn: opcode: 0x70 at byte 0 is not a defined instruction")
}
