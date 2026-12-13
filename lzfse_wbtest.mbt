// The block stream against the samples Apple's encoder wrote.

///|
/// Reads a sample file.
///
/// The error is handled here rather than propagated: `@fs` raises an
/// `IOError`, and a test that only ever declares `raise` has no error type to
/// name. Reporting a missing fixture as a failed assertion says the same thing
/// and keeps the signature out of the test.
fn read(path : String) -> Bytes raise {
  @fs.read_file_to_bytes(path)
}

///|
/// A named sample decodes to its committed plaintext.
fn check_sample(name : String) -> Unit raise {
  let got = decode(read("internal/fixtures/\{name}.lzfse")) catch {
    e => fail("\{name}: \{e.to_string()}")
  }
  let want = read("internal/fixtures/\{name}.raw")
  if got.length() != want.length() {
    fail(
      "\{name}: decoded \{got.length()} bytes, plaintext is \{want.length()}",
    )
  }
  let mut i = 0
  while i < want.length() {
    if got.at(i) != want.at(i) {
      fail(
        "\{name}: byte \{i} is 0x\{hex(got.at(i).to_int())}, plaintext has 0x\{hex(want.at(i).to_int())}",
      )
    }
    i = i + 1
  }
}

///|
/// Every sample decodes to the bytes Apple's decoder produces for it.
///
/// The samples cover the three block forms the encoder chooses between: raw
/// (`bvx-`) for incompressible input, LZVN (`bvxn`) for short input the
/// entropy coder does not suit, and entropy-coded (`bvx2`) for the rest.
/// `noise100k` and `text200k` are large enough to be split into several
/// blocks, which is the only way to reach a match distance that crosses a
/// block boundary.
test "lzfse: every sample decodes to its plaintext" {
  // `check_sample` raises; a test body may.
  check_sample("empty")
  check_sample("one")
  check_sample("repeat1k")
  check_sample("noise1k")
  check_sample("noise100k")
  check_sample("text10k")
  check_sample("text200k")
  check_sample("mixed")
  check_sample("lzvn_tail")
}
