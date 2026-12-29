##! Print the lowercase hex SHA-256 digest of one file for the N6 drill.
##!
##! Runs under the packaged pinned XSH runtime (which provides `hash`). The
##! drill itself uses only the image's `/usr/bin/xsh` modules, so digests are
##! computed in a child.
##!
##! Usage: xsh digest.xsh <file_path>
##! Prints `<hex>` and exits 0; prints the error to stderr and exits 1.

use hash
use io

if args.len() != 1 {
  eprint "usage: digest.xsh <file_path>"
  exit 2
}
let path_text = args[0]
if path_text.is_empty() {
  eprint "usage: digest.xsh <file_path>"
  exit 2
}
let outcome = try {
  let digest = hash.sha256(fp"{path_text}")?
  digest.hex()
}
match outcome {
  Ok(hex_text) => {
    print f"{hex_text}"
    let _ = io.flush_stdout()
    exit 0
  }
  Err(problem) => {
    eprint f"digest: {problem.message}"
    let _ = io.flush_stderr()
    exit 1
  }
}
