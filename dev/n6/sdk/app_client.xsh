##! Rootless SDK lab app fixture: connect to a Unix stream socket, write a
##! deterministic marker-bearing payload, read the echo until EOF and report
##! byte, blocking and EOF counters.
##!
##! Usage: xsh dev/n6/sdk/app_client.xsh --socket PATH --bytes N --marker TEXT
##!   [--deadline-ms N] [--chunk N]

use bytes
use contracts.error as xerr
use io
use time
use unix

proc usage() {
  eprint "usage: xsh dev/n6/sdk/app_client.xsh --socket PATH --bytes N --marker TEXT [--deadline-ms N] [--chunk N]"
  exit 2
}

var socket_path = ""
var size_text = ""
var marker = ""
var deadline_text = "10000"
var chunk_text = "60000"
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--socket" {
    if arg_index + 1 >= args.len() { usage() }
    socket_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--bytes" {
    if arg_index + 1 >= args.len() { usage() }
    size_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--marker" {
    if arg_index + 1 >= args.len() { usage() }
    marker = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--deadline-ms" {
    if arg_index + 1 >= args.len() { usage() }
    deadline_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--chunk" {
    if arg_index + 1 >= args.len() { usage() }
    chunk_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if socket_path.is_empty() or size_text.is_empty() or marker.is_empty() { usage() }
let size = size_text.parse_int() ?? -1
let deadline_ms = deadline_text.parse_int() ?? -1
let chunk_size = chunk_text.parse_int() ?? -1
if size < 0 or deadline_ms < 1 or chunk_size < 1 { usage() }

proc build_payload(total: Int, mark: Str) -> Result[Bytes] {
  let mark_bytes = bytes.from_text(mark)
  let pattern = bytes.from_ints([(index * 37 + 11) % 256 for index in range(1024)])?
  var pieces: List[Bytes] = [mark_bytes]
  var have = mark_bytes.len()
  while have < total {
    pieces = [@pieces, pattern]
    have += pattern.len()
  }
  let all = bytes.concat(pieces)
  Ok(all.slice(0, total))
}

let payload = build_payload(size, marker)?

# Wait for the SDK's local socket to appear.
let start = time.monotonic()?
var present = false
var waiting = true
while waiting {
  let kind = match fp"{socket_path}".kind() {
    Ok(value) => value
    Err(_) => null
  }
  if kind != null { present = true; waiting = false } else {
    if (time.monotonic()? - start) / 1000000 >= 5000 { waiting = false } else {
      let _ = time.sleep(5ms)
    }
  }
}
if !present {
  eprint f"app-error reason=no-socket path={socket_path}"
  exit 1
}
let fd = match unix.connect_stream(fp"{socket_path}", 2s) {
  Ok(value) => value
  Err(problem) => {
    eprint f"app-error reason=connect detail={problem.message}"
    exit 1
  }
}

var wrote = 0
var blocked = 0
let write_start = time.monotonic()?
var writing = wrote < payload.len()
while writing {
  var piece_size = payload.len() - wrote
  if piece_size > chunk_size { piece_size = chunk_size }
  let piece = payload.slice(wrote, piece_size)
  match unix.write_fd(fd, piece) {
    Ok(moved) => {
      wrote += moved
      if wrote >= payload.len() { writing = false }
    }
    Err(_) => {
      blocked += 1
      let _ = unix.poll_fds(entries: [{events: ["writable"], fd: fd}], timeout: 50ms)?
      if (time.monotonic()? - write_start) / 1000000 >= deadline_ms {
        writing = false
      }
    }
  }
}

var chunks: List[Bytes] = []
var received = 0
var eof = false
let read_start = time.monotonic()?
while !eof {
  if (time.monotonic()? - read_start) / 1000000 >= deadline_ms { break }
  let ready = unix.poll_fds(entries: [{events: ["readable"], fd: fd}], timeout: 100ms)?
  if ready.is_empty() { continue }
  match unix.read_fd(fd, 16384) {
    Ok(chunk) => {
      if chunk.len() == 0 {
        eof = true
      } else {
        chunks = [@chunks, chunk]
        received += chunk.len()
      }
    }
    Err(_) => { eof = true }
  }
}
unix.close_fd(fd)
let echoed = bytes.concat(chunks)
let matched = received == payload.len() and echoed == payload
print f"app bytes={payload.len()} wrote={wrote} received={received} match={matched} blocked={blocked} eof={eof}"
