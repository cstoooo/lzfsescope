// A command line for reading an LZFSE stream.
//
// The library is the point; this exists so the decoder can be pointed at a
// file from a shell, which is how the differential test drives it and how a
// user checks an `.aar` payload without writing MoonBit.

///|
/// What the command line was asked to do.
struct Options {
  path : String
  inspect_only : Bool
  archive : Bool
  usage : Bool
}

///|
/// Parses the argument list.
fn parse_args(args : Array[String]) -> Options raise Error {
  let mut path = ""
  let mut inspect_only = false
  let mut archive = false
  let mut usage = false
  let mut i = 1
  while i < args.length() {
    let a = args[i]
    if a == "-h" || a == "--help" {
      usage = true
    } else if a == "--inspect" {
      inspect_only = true
    } else if a == "--archive" {
      archive = true
    } else if a.has_prefix("-") {
      raise Failure("unknown option: \{a}")
    } else if path == "" {
      path = a
    } else {
      raise Failure("two file names given: \{path} and \{a}")
    }
    i = i + 1
  }
  Options::{ path, inspect_only, archive, usage, }
}

///|
/// The banner.
fn usage() -> String {
  "usage: lzfsescope [--inspect] [--archive] <file>\n\n" +
  "  --inspect   report the stream's blocks without decoding them\n" +
  "  --archive   read the file as an Apple Archive (.aar) rather than an\n" +
  "              LZFSE stream, and write its archive payload\n" +
  "  -h, --help  print this message\n\n" +
  "Writes the decoded bytes to <file>.out."
}

///|
/// Entry point.
fn main {
  let opts = parse_args(@env.args()) catch {
    e => {
      eprintln("\{e}")
      eprintln(usage())
      @env.exit(2)
      return
    }
  }
  if opts.usage {
    println(usage())
    return
  }
  if opts.path == "" {
    eprintln(usage())
    @env.exit(2)
    return
  }
  let bytes = @fs.read_file_to_bytes(opts.path) catch {
    _ => {
      eprintln("cannot read " + opts.path)
      @env.exit(1)
      return
    }
  }
  if opts.archive && opts.inspect_only {
    let report = @lib.aar_inspect(bytes) catch {
      e => {
        eprintln("not an Apple Archive: \{e.to_string()}")
        @env.exit(1)
        return
      }
    }
    println(report)
    return
  }
  if opts.archive {
    let payload = @lib.aar_decode(bytes) catch {
      e => {
        eprintln("archive failed: \{e.to_string()}")
        @env.exit(1)
        return
      }
    }
    @fs.write_bytes_to_file(opts.path + ".out", payload) catch {
      _ => {
        eprintln("cannot write the decoded bytes beside " + opts.path)
        @env.exit(1)
      }
    }
    return
  }
  if opts.inspect_only {
    let report = @lib.inspect(bytes) catch {
      e => {
        eprintln("not an LZFSE stream: \{e.to_string()}")
        @env.exit(1)
        return
      }
    }
    println(report)
    return
  }
  let out = @lib.decode(bytes) catch {
    e => {
      eprintln("decode failed: \{e.to_string()}")
      @env.exit(1)
      return
    }
  }
  // Written as bytes, not as text: the output is binary and a newline would
  // corrupt it.
  @fs.write_bytes_to_file(opts.path + ".out", out) catch {
    _ => {
      eprintln("cannot write the decoded bytes beside " + opts.path)
      @env.exit(1)
    }
  }
}
