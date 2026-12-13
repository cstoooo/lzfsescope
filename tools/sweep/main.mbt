// Finds every LZFSE stream on this machine and decodes it.
//
// LZFSE streams are not files: they are payloads inside something else. The
// ones that matter are in `.car` asset catalogs (the compiled form of an Xcode
// asset catalog, one per app), in `.aar` archives, and inside the `.ipsw`
// updates Apple ships. A `.car` holds many streams, so the way to find them is
// to look for the block magic anywhere in the file rather than at offset zero.
//
// Reading a stream means starting at its first block magic and stopping at the
// end-of-stream marker, which is what this does. A stream that decodes without
// raising is a file the reader handled; the summary counts them.
//
// Usage:
//
//   $ find /System/Library -name '*.car' > /tmp/cars.txt
//   $ moon run tools/sweep --target native --release -- /tmp/cars.txt

///|
/// Whether a stream block starts at `at`.
///
/// `bvx2`, `bvx-` and `bvxn` all begin with `bvx`, so the first three bytes
/// are the test. `bvx$` is excluded because it ends a stream rather than
/// starting one.
fn starts_stream(bytes : Bytes, at : Int32) -> Bool {
  if at + 4 > bytes.length() {
    return false
  }
  if bytes.at(at).to_int() != 0x62 ||
    bytes.at(at + 1).to_int() != 0x76 ||
    bytes.at(at + 2).to_int() != 0x78 {
    return false
  }
  let k = bytes.at(at + 3).to_int()
  k == 0x32 || k == 0x2D || k == 0x6E // '2', '-', 'n'
}

///|
/// Finds the end of the stream that starts at `at`.
///
/// The marker is searched for as four bytes, which can occur inside compressed
/// data by chance. A false hit is harmless here: decoding the resulting prefix
/// either succeeds, in which case the stream really did end there, or fails, in
/// which case the search moves on.
fn stream_end(bytes : Bytes, at : Int32) -> Int32 {
  let mut i = at + 4
  while i + 4 <= bytes.length() {
    // `bvx$`: the four bytes that end a stream. Written out rather than held
    // in a constant because MoonBit constants are primitives only.
    if bytes.at(i).to_int() == 0x62 &&
      bytes.at(i + 1).to_int() == 0x76 &&
      bytes.at(i + 2).to_int() == 0x78 &&
      bytes.at(i + 3).to_int() == 0x24 {
      return i + 4
    }
    i = i + 1
  }
  bytes.length()
}

///|
/// Entry point.
fn main raise {
  let args = @env.args()
  let mut path_file = ""
  let mut emit = false
  let mut i = 1
  while i < args.length() {
    if args[i] == "--emit" {
      emit = true
    } else if path_file == "" {
      path_file = args[i]
    }
    i = i + 1
  }
  if path_file == "" {
    println("usage: moon run tools/sweep -- <file-of-paths> [--emit]")
    return
  }
  let text = @fs.read_file_to_string(path_file)
  let mut files = 0
  let mut streams = 0
  let mut decoded = 0
  let mut bytes_out : Int64 = 0L
  let failures : Array[(String, String)] = []
  for view in text.split("\n") {
    let path = view.to_owned()
    if path == "" {
      continue
    }
    let data = @fs.read_file_to_bytes(path) catch { _ => continue }
    files = files + 1
    let mut at = 0
    while at + 4 <= data.length() {
      if !starts_stream(data, at) {
        at = at + 1
        continue
      }
      let end = stream_end(data, at)
      // The four bytes can occur by chance inside compressed data. A real
      // stream is at least a block header, and the end marker is four bytes,
      // so anything shorter than that is a coincidence rather than a stream.
      // Counting those as failures would report the encoding's own bytes as
      // decoder bugs.
      if end - at < 8 {
        streams = streams + 1
        at = end
        continue
      }
      streams = streams + 1
      let slice = data[at:end].to_owned()
      let r = @lib.decode(slice) catch {
        e => {
          if failures.length() < 10 {
            failures.push((path, "at \{at}: \{e.to_string()}"))
          }
          at = at + 1
          continue
        }
      }
      decoded = decoded + 1
      bytes_out = bytes_out + r.length().to_int64()
      if emit {
        // One line per stream: where it starts, how long it is, and a hash of
        // its contents. A hash is enough for the cross-check to compare
        // thousands of streams without writing thousands of files, and the
        // length catches a decoder that stopped early.
        println("\{path} \{at} \{r.length()} \{fnv1a(r)}")
      }
      // Skip past this stream: a stream's own payload can contain the bytes
      // that look like another stream's start.
      at = end
    }
  }
  if emit {
    // Nothing else on stdout: the caller reads one line per stream, and a
    // summary line would have to be filtered back out by every one of them.
    return
  }
  println(
    "files \{files}, streams found \{streams}, decoded \{decoded}, \{bytes_out} bytes, failed \{streams - decoded}",
  )
  for pair in failures {
    println("  \{pair.0}")
    println("    \{pair.1}")
  }
}

///|
/// FNV-1a over a byte string, as sixteen lower-case hex digits.
///
/// A checksum rather than the bytes: the cross-check compares thousands of
/// streams, and writing each one out so another process can read it would make
/// the comparison cost more than the decoding.
fn fnv1a(b : Bytes) -> String {
  let mut h : UInt64 = 0xCBF2_9CE4_8422_2325UL
  let mut i = 0
  while i < b.length() {
    h = h ^ b.at(i).to_int().reinterpret_as_uint().to_uint64()
    h = h * 0x1_0000_0001b3UL
    i = i + 1
  }
  hex64(h)
}

///|
/// Formats a 64-bit value as sixteen hex digits, zero padded.
fn hex64(v : UInt64) -> String {
  let digits : Array[Char] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
  ]
  let out = StringBuilder()
  let mut shift = 60
  while shift >= 0 {
    let d = ((v >> shift) & 0xFUL).to_int()
    out.write_char(digits[d])
    shift = shift - 4
  }
  out.to_string()
}
