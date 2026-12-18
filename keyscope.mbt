// Reading LZFSE, LZVN and Apple Archive streams.
//
// The formats are Apple's: LZFSE and LZVN are implemented in
// `libcompression` and documented in the `lzfse` and `lzvn` formats the
// open-source `lzfse` project describes; Apple Archive (`.aar`) is the
// container Apple ships `.ipsw` payloads and asset catalogs in. None of them
// had a MoonBit implementation when this was written.
//
// The three layers are separate on purpose. LZVN is a small LZ77 variant with
// fixed-size state; LZFSE is a block format that uses FSE for the literals and
// the length/distance pairs; AAR is a container that happens to use LZFSE for
// its payload. A bug in one is not a bug in the others, and the tests are
// organised so a failure says which layer.

///|
/// Anything that can go wrong reading one of these streams.
///
/// The variants name *what* failed rather than carrying one message: a caller
/// reading a stream it did not write needs to tell a truncated file from a
/// malformed one, and a test asserting "this input is refused" is only
/// meaningful if it can say why.
///
/// Every block type both formats define is implemented, so there is no
/// `Unsupported` variant. There was one while `bvx1` was unimplemented, and it
/// is gone rather than kept for a reader that might want to tell "legal but
/// unhandled" from "invalid": nothing now raises it, and a variant no code path
/// constructs is a claim about the library that is not true.
pub suberror DecodeError {
  /// A header or a checksum did not match what the format requires.
  BadMagic(magic~ : Int32)
  /// A field claims more bytes than the input holds.
  OutOfBounds(what~ : String, offset~ : Int64, size~ : Int64, limit~ : Int64)
  /// The stream is structurally valid but its content is not.
  Corrupt(what~ : String, detail~ : String)
  /// A length or distance outside the range the format allows.
  BadValue(field~ : String, value~ : Int64)
  /// The output would exceed the size the caller declared.
  OutputOverflow(written~ : Int64, limit~ : Int64)
}

///|
/// Renders an error for a human.
pub fn DecodeError::to_string(self : DecodeError) -> String {
  match self {
    BadMagic(magic~) =>
      "not an LZFSE, LZVN or Apple Archive stream: magic 0x\{hex(magic)}"
    OutOfBounds(what~, offset~, size~, limit~) =>
      "\{what}: [\{offset}, \{offset} + \{size}) is outside the readable range ending at \{limit}"
    Corrupt(what~, detail~) => "\{what}: \{detail}"
    BadValue(field~, value~) => "\{field}: value \{value} is out of range"
    OutputOverflow(written~, limit~) =>
      "output: \{written} bytes written against a limit of \{limit}"
  }
}

///|
/// Formats a 32-bit value as lower-case hex, no prefix.
///
/// Unsigned, always. These numbers are block magics, opcodes and bit patterns
/// read out of a file, and half of them have the top bit set: `bvx2` is
/// 0x32787662 and `0xFFFFFFFF` is a magic that appears in the specs. Writing
/// them as signed turns the second into `-1`, which is not a byte pattern
/// anybody recognises and hides the very thing the message exists to show.
///
/// The value arrives as an `Int`, which is 32 bits on wasm and 64 on native, so
/// the conversion goes through `UInt` rather than through a negation: `-v` on
/// the most negative `Int` overflows back to itself.
pub fn hex(v : Int32) -> String {
  let digits : Array[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let out = StringBuilder()
  let mut n = (v.reinterpret_as_uint() & 0xFFFF_FFFFU).to_uint64()
  if n == 0UL {
    out.write_char('0')
    return out.to_string()
  }
  let rev : Array[Char] = []
  while n > 0UL {
    rev.push(digits[(n % 16UL).to_int()])
    n = n / 16UL
  }
  for i in 0..<rev.length() {
    out.write_char(rev[rev.length() - 1 - i])
  }
  out.to_string()
}

///|
/// Renders the error the way `\{e}` does.
impl Show for DecodeError with fn output(self, logger) {
  logger.write_string(self.to_string())
}
