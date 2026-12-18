# lzfsescope

Decodes Apple's LZFSE compression format in pure MoonBit, with no Apple
framework and no C dependency.

```console
$ lzfsescope --inspect Assets.car.stream
block 0: entropy-coded, 10000 bytes, 240 literals across 189 matches
1 blocks, 10000 bytes decoded
```

LZFSE is the compressor Apple ships in `.ipsw` updates, in `.aar` Apple Archive
payloads, and inside the `.car` asset catalogs every app on an Apple platform
carries. Reading one of those files on a machine that is not an Apple platform
normally needs `libcompression`, which is part of an operating system rather
than a library anyone can link. This decodes the same streams from bytes, so it
runs anywhere MoonBit does.

## What this decodes

An LZFSE stream is a sequence of blocks. There are four kinds, the encoder
chooses between them per block, and a decoder has to read all four:

| magic  | what it holds                                       | status |
| ------ | --------------------------------------------------- | ------ |
| `bvx-` | bytes stored as they are                            | done   |
| `bvxn` | LZVN instructions                                   | done   |
| `bvx2` | FSE-coded, with the frequency tables themselves coded | done   |
| `bvx1` | FSE-coded, with the frequency tables written out raw  | done   |

`bvx1` and `bvx2` are the same block with two header layouts. `bvx2` packs the
counts and states into three 64-bit words and compresses the frequency tables;
`bvx1` writes the fields as plain integers, which costs 770 bytes of header but
needs no table decoder. Everything after the header - the two FSE payloads, the
states, the table construction - is identical, and the reference decoder
converts a `bvx2` header into a `bvx1` one so it can have a single code path.

The reference *encoder* never writes a `bvx1` block: it builds the uncompressed
header in memory and compresses it, which is what `bvx2` is. So no file
`lzfse` produces contains one, and the format's own escape hatch - blocks of a
few kilobytes, where the table encoding does not pay for itself - is unimplemented
in the encoder rather than in the decoder. The block is legal, Apple's decoder
reads it, and reading only the files Apple ships would not have found it. The
test for it converts real `bvx2` blocks into `bvx1` blocks and requires both to
decode to identical bytes.

## The Apple Archive container

`.aar` files put an archive payload - entry headers, file data - inside a
sequence of LZFSE-compressed blocks. `aar_decode` returns that payload, which is
what an entry reader parses; `aar_inspect` reports the block structure without
decoding anything.

The block header is sixteen bytes and **big-endian**, which is the one part of
these formats Apple wrote the other way round. A compressed block's `pbze`
marker supplies the header in place of the first reserved word, with the sizes
in the same order but twenty-four bytes further on. Neither is guessable from a
hex dump, and both were worked out against files `aa` wrote at a known block
size.

## What this does not decode

`libcompression` also offers `COMPRESSION_LZVN`, which writes standalone
`.lzvn` files. Those are **not** the LZVN instruction stream that appears in a
`bvxn` block. Under 256 bytes the file body is the input verbatim followed by a
six-byte end marker; above that it uses a block structure that has never been
published, and Apple's own open-source LZVN decoder cannot read the files.
This library does not read them either. What is here is the encoding LZFSE
actually uses, which is the one inside `.ipsw` and `.aar` files.

## Using it

```moonbit nocheck
///|
/// A whole stream.
pub fn plain(packed : Bytes) -> Bytes raise DecodeError {
  decode(packed)
}

///|
/// The archive payload inside a `.aar`.
pub fn payload(aar : Bytes) -> Bytes raise DecodeError {
  aar_decode(aar)
}

///|
/// The size the stream expands to, read from the block headers.
pub fn size(packed : Bytes) -> Int64 raise DecodeError {
  stream_size(packed)
}

///|
/// What the stream is made of, without decoding it.
pub fn report(packed : Bytes) -> String raise DecodeError {
  inspect(packed)
}
```

Every function raises `DecodeError` rather than returning something plausible
for input it cannot read. The error names the byte offset and the field, because
the input is a file rather than a caller's mistake: a corrupt stream should say
where it stopped making sense.

## How it is checked

Forty-seven tests, and six kinds of check behind them. Each kind has caught
something the others did not.

**Malformed input, refused.** Every truncation of five streams — a couple of
thousand prefixes in all — must raise rather than return a short answer, and so
must a block whose size lies, an opcode the format leaves undefined, a state
that falls outside its table, and a `.aar` whose headers stop short of the end
of the file. These are the tests that fail when a decoder reads past a buffer,
and they are the ones a fixture cannot provide, because Apple's encoder does
not write malformed files.

**Mutation.** Nineteen one-line changes to the decoder — a distance read from
the wrong offset, a table index off by one, a mask over the wrong end — with
the suite run after each. Seventeen were caught. The two that were not were
genuinely equivalent, and both were replaced with an explicit check rather
than left as a mask that happens to be the identity.

**Generated samples, byte for byte.** Nine inputs, from empty to 200 kB, are
compressed by Apple's own encoder, decoded here, and compared with the bytes
Apple's decoder produces. `internal/fixtures/make_fixtures.sh` regenerates them
and refuses to install anything unless two independent runs produce identical
bytes, because a sample seeded from something that varies between processes
would otherwise be committed unnoticed.

**Blocks taken from files Apple shipped.** Generated samples only contain the
opcodes the encoder chooses for input this repository thought of. Two committed
blocks come out of real asset catalogs, and both found a bug no sample could:
one because a mask was too wide, one because the opcode dispatch was built from
bit tests instead of from the format's own table.

**The opcode table and every instruction class.** The dispatch table in
`lzvn_decode_base.c` is 256 entries and does not divide along any of its own bit
fields. `lzvn_wbtest.mbt` compares this implementation's table against a
separate transcription of the reference's, one character per opcode, so that a
mistake has to be made twice in two notations to survive. `lzvn_ops_wbtest.mbt`
then decodes one instance of each of the nine instruction classes, because a
class can be dispatched to the right label and still read its length or its
distance from the wrong bits.

**A whole machine.** LZFSE streams are not files; they are payloads inside
other files. `tools/sweep` scans every asset catalog on a Mac for the block
magic, decodes each stream it finds, and `scripts/crosscheck.py` compares the
result with `compression_decode_buffer` on the same stream. The comparison is a
hash plus a length per stream. On the machine this was written on:

```
    951 asset catalogs
144076 streams decoded, 0 differing from Apple, 0 Apple decoded that we refused
```

**Archives, end to end.** `aar_decode` is compared with `aa extract` from
Apple's own `AppleArchive` framework: both are run on the same `.aar`, and the
two extracted trees are compared file by file. A block boundary that lands in
the wrong place moves every byte after it, so a tree that matches is a stronger
statement than a length that matches. Five `.aar` files are on the machine this
was written on, four of them Hugging Face model bundles and one a 1,524-file
resource database; all five produce identical trees.

**Differential fixtures in CI.** The fixtures are Apple's output, so they can
only be regenerated on a machine with `libcompression`; the manual macOS job
regenerates them and fails if the committed bytes changed. The push job runs the
same suite on native and on wasm, because the two backends do not agree on the
width of `Int` and a previous version of this decoder was wrong on one of them
without being wrong on the other.

## Command line

```
usage: lzfsescope [--inspect] [--archive] <file>

  --inspect   report the stream's blocks without decoding them
  --archive   read the file as an Apple Archive (.aar) rather than an
              LZFSE stream, and write its archive payload
  -h, --help  print this message

Writes the decoded bytes to <file>.out.
```

Built with `moon build cmd/main --target native --release`.

## Licence

Apache-2.0. The format is described by Apple's open-source
[lzfse](https://github.com/lzfse/lzfse) project, and the tables and state
layouts here are transcribed from it; that project is BSD-3-Clause. No code was
copied, but the format's constants are the format.