# Changelog

## Unreleased

### Fixed

- **A block could name more work than a file contains.** `n_literals` and
  `n_matches` are loop bounds and both are twenty-bit fields, so a ten-kilobyte
  block could declare 1,048,575 literals - and the literal decoder walked the
  number the header named rather than the bytes the payload held. The work a
  file could demand was set by a field it chose, not by its size. Both are
  capped at the values the reference uses in `lzfse_check_block_header_v1`,
  40,000 and 10,000, in the one place both block versions pass through.

- **Decoding an n-block stream copied the decoded prefix n times, one byte at a
  time.** `decode_lmd` rebuilds its output array as the whole history on every
  call and copied its own output out the same way. Both are single blits now:
  2,431 ms down to 1,736 ms on a 4 MB, 120-block stream. Blitting the literal
  run and blitting non-overlapping matches were measured and were slower, and
  the comments say so where the byte loops are.

### Added

- **`bvx1` blocks, which were refused before.** The format defines four block
  kinds and this decoder read three of them, raising `Unsupported` for the
  fourth. That was the one gap between "decodes Apple's files" and "decodes the
  format", and it was the wrong side of the line: `bvx1` is a legal block that
  Apple's own decoder reads, and a format decoder that takes the position that
  no shipped file contains one is a decoder that has stopped reading the format.

  The block is `bvx2` with a different header. `bvx2` packs the counts and
  states into three 64-bit words and compresses the frequency tables; `bvx1`
  writes seven 32-bit fields, three bit counts, nine 16-bit states and four
  tables of sixteen-bit integers, which is 770 bytes of header and needs no
  table decoder. Everything after the header is the same, so the two readers
  produce one `LzfseBlock` and a single `decode_entropy_block` consumes it -
  which is also what the reference does, by converting a `bvx2` header into a
  `bvx1` one.

  Testing it needed a `bvx1` block, and no `lzfse`-produced file has one: the
  reference encoder builds the uncompressed header in memory and compresses it,
  so it only ever emits `bvx2`. The test converts real `bvx2` blocks into `bvx1`
  blocks - decompressing the tables and writing them out - and requires both to
  decode to identical bytes, and to the committed plaintext. Four mutations of
  the new header reader each fail it.

  `DecodeError::Unsupported` is gone with it. Nothing constructs it any more,
  and a variant no code path raises is a claim about the library that is not
  true.

### Verification

- 69 tests, native and wasm, `moon check --deny-warn` clean.
- Two tests were checking less than they claimed and now do: the frequency
  prefix test never used its loop variable, so it checked one of thirty-two
  prefixes thirty-two times, and the truncation test asserted that every prefix
  fails including the complete stream, which must succeed.
- 9 generated fixtures still match Apple's decoder byte for byte.
- Every `.car` on this machine, 1,140 files, 175,222 streams, compared with
  Apple's decoder: 0 differ, 0 it decodes and this refuses.

## 0.1.3

### Fixed

- **An archive block header with a negative size walked the file backwards.**
  `read_u32_be` accumulated into an `Int32` and masked the result with
  `0xFFFF_FFFF`, which in `Int32` is `-1` — the mask did nothing. Every size
  field in an Apple Archive header is an unsigned 32-bit number, so
  `0xFFFFFFF0` read back as `-16`, and `-16` satisfies both checks that guard
  the walk: it is not zero, so the empty-payload test misses it, and it is not
  greater than the bytes remaining, so the overrun test misses it too. `pos`
  then advanced by `-16` and landed behind where it started.

  On a forty-byte file that never terminates. It raises nothing, returns
  nothing, and allocates a block descriptor on each pass until the wasm heap is
  exhausted — a decode of a malformed file taking the whole runtime down rather
  than failing.

  The same function feeds the raw size, which no length check reads: a signed
  read there made `size < raw` false for a genuine compressed block, silently
  reclassifying it as stored and passing its stream through as literal bytes.

  `read_u32_be` returns `Int64` now. The overrun check that already existed
  catches the same input once the value is unsigned.

- **Three test assertions that could not fail.** `contains("outside") ||
  contains("outside the readable")` is a tautology, the second being a
  substring of the first. Two more compared bare digits — `contains("12")` on a
  bounds error matched whether the size or the limit was rendered.

### Verification

- 59 tests, native and wasm, `moon check --deny-warn` clean.
- 9 generated fixtures still match Apple's decoder byte for byte.
- 19387 streams sampled from shipped asset catalogs: 0 differ, 0 refused.
- 4 `.aar` files extract to trees identical to `aa extract`'s.

## 0.1.2

### Fixed

- **A block header claiming a two-gigabyte table was read past the end of the
  file.** `Cursor::take` compared `self.pos + n` against the buffer length in
  `Int32`. A `bvx2` header claiming `0x7FFFFFFF` bytes, read 140 bytes into a
  168-byte stream, sums to a negative number; a negative sum is not greater
  than the length, so the check passed. The error that surfaced blamed the
  frequency code, three functions away from the actual problem.

  The comparison is in `Int64` now, and the regression test asserts the
  message names the range rather than a downstream symptom.

## 0.1.1

### Fixed

- **A stored block whose payload began with `bvx2` was decoded as a stream.**
  `aar_index` decided whether a block was compressed by looking at its first
  four bytes. A stored block is a slice of the archive payload, and that
  payload contains file data, so a slice can begin with the magic by
  coincidence — one did, at offset 208 of a 300 kB stored block on the machine
  this was written against. An archive whose block boundary fell there failed
  to decode, with an error about a packed field, on a file that is valid.

  The decision now comes from the header: a marked block whose two sizes are
  equal is stored, and one whose payload is smaller than what it produces is a
  stream. Both halves are needed. `aa archive` writes the `pbze` marker on
  blocks whose data did not compress, so the marker alone would be wrong in the
  other direction.

  Two regression tests cover it, one for each wrong criterion.

### Verification

- 49 tests, native and wasm, `moon check --deny-warn` clean.
- Five `.aar` files still extract to trees identical to `aa extract`'s.

## 0.1.0

First release. Decodes the three block forms Apple's encoder writes into an
LZFSE stream, and reports the fourth rather than misreading it.

### Added

- `decode(Bytes) -> Bytes`: decodes a whole stream. `bvx-`, `bvxn` and `bvx2`
  blocks are decoded; `bvx1` raises `Unsupported`, because compressing its
  frequency tables is the one part of the format not yet implemented.
- `stream_size(Bytes) -> Int32`: the size the stream expands to, summed from
  the block headers without decoding anything.
- `inspect(Bytes) -> String`: one line per block, with the literal and match
  counts a `bvx2` header carries.
- `DecodeError`, with the byte offset and field name for every failure. The
  input is a file, so an error that says where the decoder stopped making
  sense is worth more than one that says "corrupt".
- LZVN: all 256 opcodes, dispatched through a table transcribed from the jump
  table in Apple's `lzvn_decode_base.c`.
- FSE: the literal and length/match/distance tables, the bit stream read
  backwards from the end of each payload, and the value codes for all three.
- `aar_index(Bytes) -> AarIndex`, `aar_decode(Bytes) -> Bytes`,
  `aar_inspect(Bytes) -> String` and `is_apple_archive(Bytes) -> Bool`: the
  Apple Archive block layer, so a `.aar` reads as far as its archive payload.
  The entry headers inside that payload are a separate format and are not
  parsed here.
- A command line, and a sweep tool that finds every stream in a file and
  decodes it.

### Fixed after the first release candidate

Four defects the original eleven tests passed over, found by writing the tests
for them:

- `stream_size` refused `bvx2` blocks — the commonest kind — while `decode`
  read them. Fixed.
- `hex` wrote `0xFFFFFFFF` as `-1`. Half the magics in these formats have the
  top bit set, so every error message that shows a byte pattern showed a
  number nobody recognises instead. Now unsigned, always.
- `literal_decode` and `value_decode` wrapped the next state with `& 0xFFFF`.
  With a correct table that is the identity, so no test could tell; with a
  corrupt one it would carry on with the wrong state. Both now check the bound
  and raise.
- Two tests had fixtures where a wrong offset and the right one gave the same
  answer, so they could not fail. Both replaced with fixtures where the two
  differ.

### Notes on four bugs worth recording

**The opcode table is a table.** The LZVN instruction set does not divide along
its own bit fields: the small-distance opcodes run in sixes with one of three
other instructions inlaid in the seventh slot, and the pattern changes at
`0x30`, `0x70` and `0xD0` for no reason the encoding explains. A classifier
built from masks agreed with the reference on 210 of 256 opcodes and disagreed
on the other 46. The disagreement is invisible until a stream contains one:
`0xA7` was read as a three-byte large-distance opcode instead of a
medium-distance one, the stream resynchronised by chance for 3387 bytes, and
then came apart on a match nine kilobytes back. One byte in 2441, in one file
out of 951 asset catalogs.

**`clz` is 32 bits, and `Int` is not.** `leading_zeros` was written as a shift
loop against `0x8000_0000` and returned zero for every input, because on the
wasm backend `Int` is 32 bits and that constant is already negative. Every `k`
in the FSE tables then came out zero and the stream stopped moving. The tables
are now built from a `UInt`, and one test pins the absolute value rather than
only the differences that reach the tables, because only the differences do.

**A summary that cannot go down is not a summary.** The sweep's counters were
written so that each stream could only add to one of them, and the two files
that failed to decode were counted in a total that never included them. The
inherited version of this lesson is in `keyscope`; this is the same mistake in
a different tool. It now counts nine categories whose sum is checked against
the number of files it opened.

**A block header is not a guess.** The Apple Archive block header is
big-endian, which nothing in the format's own name or the rest of this library
suggests: every LZFSE header is little-endian. Read the wrong way, a 4 MiB
payload becomes 70 TB and the first block runs off the end of the file. The
first working version of `aar.mbt` then got the header length wrong in a way
that happened to parse the small files and silently inserted sixteen bytes of
header into a 16 MiB model bundle, where `aa extract` reported a truncated
stream a megabyte in. Both were settled by writing files with `aa` at a known
block size and reading the headers back, not by reading the format's
documentation - there is not any.

### Verification

- 9 generated samples, byte-identical to Apple's decoder.
- 2 `bvxn` blocks taken out of shipped asset catalogs, byte-identical.
- The full opcode dispatch, compared entry by entry against a separate
  transcription of the reference's.
- 951 asset catalogs, 144076 streams: every one decodes to the same bytes
  Apple decodes it to, and Apple decodes none that this refuses.
- 5 `.aar` files, one of them a 1,524-file resource database: `aar_decode`
  followed by `aa extract` produces the same tree as `aa extract` on the
  original, file for file.
- The suite runs on native and on wasm; the fixtures are regenerated by a
  manual macOS job that fails if the committed bytes changed.