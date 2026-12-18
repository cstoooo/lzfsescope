// The public surface: `inspect`, `is_apple_archive`, `hex`, and the errors
// every function raises instead of returning something plausible.

///|
/// `inspect` reports one line per block and a total, for each block kind.
///
/// The exact text is asserted rather than a substring, because the numbers are
/// the point: a `bvx2` header carries the literal count and the match count,
/// and a reader that confused them would still print a line that looks right.
/// These fixtures cover the kinds that files contain - `bvx-`, `bvxn` and
/// `bvx2`, the last in a stream cut into several blocks. The fourth kind,
/// `bvx1`, cannot be found in a file at all; it is covered in `block_wbtest`,
/// where a `bvx2` block is converted into one.
test "lzfse: inspect describes each block kind" {
  let cases : Array[(String, String)] = [
    ("empty", "block 0: uncompressed, 0 bytes\n1 blocks, 0 bytes decoded\n"),
    (
      "lzvn_tail", "block 0: lzvn, 903 bytes from 23 encoded\n1 blocks, 903 bytes decoded\n",
    ),
    (
      "text10k", "block 0: entropy-coded, 10000 bytes, 240 literals across 189 matches\n1 blocks, 10000 bytes decoded\n",
    ),
    (
      "noise100k", "block 0: entropy-coded, 39785 bytes, 39784 literals across 127 matches\nblock 1: entropy-coded, 39691 bytes, 39680 literals across 127 matches\nblock 2: entropy-coded, 20524 bytes, 20520 literals across 66 matches\n3 blocks, 100000 bytes decoded\n",
    ),
  ]
  for pair in cases {
    let got = inspect(read("internal/fixtures/\{pair.0}.lzfse")) catch {
      e => fail("\{pair.0}: \{e.to_string()}")
    }
    if got != pair.1 {
      fail("\{pair.0}:\n--- got ---\n\{got}--- want ---\n\{pair.1}")
    }
  }
}

///|
/// `is_apple_archive` refuses the things that are not archives.
///
/// A decoder that answered `true` for everything would pass a test that only
/// checked the positive case, so the negative cases are the test: an LZFSE
/// stream is not an archive, four zero bytes are not an archive, and an empty
/// input is not one either.
test "aar: is_apple_archive says no to what is not an archive" {
  assert_false(is_apple_archive(Bytes::from_array([])))
  assert_false(is_apple_archive(b"AAAA"))
  assert_false(is_apple_archive(b"AA0"))
  assert_false(is_apple_archive(read("internal/fixtures/text10k.lzfse")))
  assert_false(is_apple_archive(read("internal/fixtures/real_bvxn.bin")))
  // Four zero bytes followed by nothing is not a block header, because a block
  // header declares a size and this one would have nothing to point at.
  let zeros : Array[Byte] = []
  for _ in 0..<16 {
    zeros.push(0)
  }
  assert_false(is_apple_archive(Bytes::from_array(zeros)))
}

///|
/// `hex` prints the digits a `DecodeError` message is read for.
///
/// The numbers appear in error text, which is where a reader looks to find out
/// where a file went wrong, so the width and the case matter to them: an
/// opcode shown as `0xA7` is what the reference implementation's source says,
/// and `167` is not.
test "hex: lower case, no padding, no prefix" {
  assert_eq(hex(0), "0")
  assert_eq(hex(1), "1")
  assert_eq(hex(15), "f")
  assert_eq(hex(16), "10")
  assert_eq(hex(0xA7), "a7")
  assert_eq(hex(0xFFFFFFFF), "ffffffff")
}

///|
/// A stream that is not a stream is refused by its first four bytes.
///
/// The error names the magic rather than saying "corrupt block further in",
/// because the caller most often has the wrong file entirely - a `.plist`, an
/// `.aar` - and the signature is what tells them which.
test "reject: a file that does not begin with a block magic" {
  let r = try {
    let _ = decode(b"not an lzfse stream at all")
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  // The whole message. `contains("magic")` and `contains("0x")` were two
  // assertions that together still passed for any error that mentioned either
  // word, and the value in particular was unchecked: every string here begins
  // `not `, so the magic is `0x20746f6e` and a decoder that read the bytes
  // big-endian would say `0x6e6f7420`. Only the full text pins that down.
  assert_eq(r, "not an LZFSE, LZVN or Apple Archive stream: magic 0x20746f6e")
}

///|
/// An empty input is refused rather than decoded to nothing.
///
/// A zero-byte file is the commonest way to get this wrong, and "decoded to
/// nothing" is indistinguishable from success at the call site.
test "reject: an empty stream" {
  let r = try {
    let _ = decode(Bytes::from_array([]))
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_eq(
    r, "lzfse: stream: [0, 0 + 4) is outside the readable range ending at 0",
  )
}

///|
/// A stream that stops before `bvx$` says so.
///
/// The end marker is what distinguishes a complete stream from one whose file
/// was truncated, and a decoder that treated end-of-input as end-of-stream
/// would return a short answer that looks fine.
test "reject: a stream with no end marker" {
  let full = read("internal/fixtures/text10k.lzfse")
  // Everything but the four bytes of `bvx$`.
  let cut = full[:full.length() - 4].to_owned()
  let r = try {
    let _ = decode(cut)
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_eq(
    r, "lzfse: stream: ended without the bvx$ marker, so the last block may be truncated",
  )
}

///|
/// A block whose magic is not one the format defines is refused by value.
///
/// `bvx1` is defined and unimplemented, which is a different answer; this is
/// the other case, a magic that is not in the format at all.
test "reject: an undefined block magic" {
  let r = try {
    let _ = decode(b"bvx@\x00\x00\x00\x00")
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  // Little-endian, so `bvx@` is 0x40787662 and not 0x62767840. The four bytes
  // are chosen to be asymmetric for exactly that reason.
  assert_eq(
    r, "lzfse: block magic: 0x40787662 is not a block this format defines",
  )
}

///|
/// A `bvx1` block that stops inside its own header is refused by offset.
///
/// `bvx1` is a legal block type - the same block as `bvx2` with the frequency
/// tables written out as integers instead of compressed - and this decoder now
/// reads it. So the error for a truncated one has to be the truncation, naming
/// where the reader ran out, and not a refusal to handle the block kind at all.
/// A decoder that still rejected `bvx1` outright would pass a test asserting
/// "some error", which is why this names the field and the range.
test "reject: a truncated bvx1 header" {
  // The magic and one four-byte field: the reader wants 786 bytes of header and
  // the file holds 8.
  let r = try {
    let _ = decode(b"bvx1\x00\x00\x00\x00")
    "decoded it anyway"
  } catch {
    e => e.to_string()
  }
  assert_eq(
    r, "lzfse: bvx1 payload length: [8, 8 + 1) is outside the readable range ending at 8",
  )
}

///|
/// Every error renders with the field or offset it is about.
///
/// The variants carry structured detail rather than a message, which is the
/// point only if the detail survives to the string a caller prints.
test "errors: each variant renders its detail" {
  // Every one of these is the whole string. `contains` was the wrong tool:
  // `contains("12")` on a bounds error passes whether the size or the limit
  // was rendered, `contains("20")` on an overflow passes for a limit of 2016,
  // and a bare digit matches the offset as readily as the field it was meant
  // to name. What the variants are for is that the detail survives intact, and
  // that is only asserted by comparing all of it.
  assert_eq(
    BadMagic(magic=0x2D787662).to_string(),
    "not an LZFSE, LZVN or Apple Archive stream: magic 0x2d787662",
  )
  assert_eq(
    OutOfBounds(what="aar: header", offset=0L, size=12L, limit=4L).to_string(),
    "aar: header: [0, 0 + 12) is outside the readable range ending at 4",
  )
  assert_eq(
    Corrupt(what="lzvn: opcode", detail="0x70 at byte 0").to_string(),
    "lzvn: opcode: 0x70 at byte 0",
  )
  assert_eq(
    BadValue(field="fse: literal state", value=-1L).to_string(),
    "fse: literal state: value -1 is out of range",
  )
  assert_eq(
    OutputOverflow(written=20L, limit=16L).to_string(),
    "output: 20 bytes written against a limit of 16",
  )
}
