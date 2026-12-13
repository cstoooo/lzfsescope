# Working on lzfsescope

Notes for anyone — human or agent — making a change here.

## Layout

```
lzfse.mbt        block dispatch, bvx- and bvx2 blocks, the public API
lzvn.mbt         the bvxn instruction stream and its opcode table
fse.mbt          the entropy coder: tables, bit stream, value codes
aar.mbt          the Apple Archive block layer around an LZFSE payload
keyscope.mbt     DecodeError and hex()
cmd/main/        the command line
tools/sweep/     scans a file for streams and decodes them
scripts/         difftest.py, crosscheck.py - both need macOS
internal/fixtures/  Apple's own encoder output, and the scripts that remake it
```

## Checks to run before committing

```console
$ moon fmt
$ moon check --deny-warn
$ moon test
$ moon test --target wasm
```

Both targets, every time. The wasm backend makes `Int` 32 bits wide, and the
one bug in this repository that a native-only run would have missed was exactly
that. `moon check --deny-warn` is not optional: an unused import or an
`unused_error_type` is how a function that never needed to raise keeps a `raise`
in its signature for a year.

## Where the format is written down

Apple's open-source [lzfse](https://github.com/lzfse/lzfse) project, specifically:

- `src/lzfse_internal.h` — the block headers and the bit packing in `bvx2`
- `src/lzfse_fse.c`, `src/lzfse_fse.h` — the tables
- `src/lzvn_decode_base.c` — the LZVN instruction set, including its jump table
- `src/lzfse_decode_base.c` — how the blocks fit together

The bit packing in a `bvx2` header is not guessable from the stream: fields
straddle byte boundaries in an order the header file states and nothing else
does. Read it there before changing `decode_v2`.

## The two rules this repository has learned the hard way

**A mask that is right on every test is not the same as a mask that is right.**
Two separate bugs here came from classifying LZVN opcodes by their low bits.
The instruction set does not divide along its own bit fields, and an
over-accepting mask produces plausible output on every stream that does not
contain the byte it gets wrong. Dispatch through `opcode_kind` and add to the
table, never test bits.

**A summary that cannot go down is not a summary.** Any counter that only
increases will hide the failure it was meant to catch. Every tool here counts
every input in exactly one bucket, and the buckets are checked to sum to the
number of inputs read.

## Fixtures

`internal/fixtures/make_fixtures.sh` regenerates the generated samples; it
needs macOS with `libcompression`, refuses to install anything unless two runs
agree byte for byte, and is run by the manual macOS CI job.

`internal/fixtures/real_*.bin` are `bvxn` payloads cut out of shipped asset
catalogs, with `.raw` holding what Apple's decoder produced. They are committed
rather than generated because their value is that nobody here wrote them. Do
not regenerate them; add a new pair if a new one is needed, and say in the test
what it caught.

## Scope

In: `bvx-`, `bvxn`, `bvx2`, and the Apple Archive container (`aar.mbt`).

Out, deliberately:

- `bvx1` blocks. Implemented as `Unsupported` rather than wrongly. Nothing in
  951 asset catalogs reached one.
- The Apple Archive *entry* layer. `aar_decode` returns the archive payload;
  the `AA01` headers, field encoding and blob layout inside it are a second
  format that nothing here parses.

- `libcompression`'s standalone `.lzvn` file format. It is not the LZVN
  instruction stream; the body is undocumented, and Apple's own open-source
  decoder cannot read the files. See the note at the top of `lzvn.mbt`.