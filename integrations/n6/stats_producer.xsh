##! Stats-style telemetry producer (agent upload stand-in) for the
##! N6-F-UNIT-002 consumer fixture (lab-only).
##!
##! Reads the current agent config generation, builds one STB2-style batch
##! (integrations/n6/stats_wire.xsh), refuses a batch over the configured cap
##! before writing anything, and otherwise sends it framed over the SDK
##! named-service unix socket and validates the STA2 ack against the batch and
##! the config generation. `--raw-bytes N` sends a deliberately oversized
##! nonconforming backlog without an ack to measure bounded backpressure.
##!
##! Usage: xsh integrations/n6/stats_producer.xsh --socket PATH --config PATH
##!   --ledger PATH --marker TEXT (--seq N --samples N | --raw-bytes N)
##!   [--deadline-ms N]

use bytes
use contracts.error as xerr
use fs
use integrations.n6.stats_wire as wire
use io
use time
use unix

proc usage() {
  eprint "usage: xsh integrations/n6/stats_producer.xsh --socket PATH --config PATH --ledger PATH --marker TEXT (--seq N --samples N | --raw-bytes N) [--deadline-ms N]"
  exit 2
}

var socket_path = ""
var config_path = ""
var ledger_path = ""
var marker = ""
var seq_text = "0"
var samples_text = "0"
var raw_bytes_text = "0"
var deadline_text = "10000"
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--socket" {
    if arg_index + 1 >= args.len() { usage() }
    socket_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--config" {
    if arg_index + 1 >= args.len() { usage() }
    config_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--ledger" {
    if arg_index + 1 >= args.len() { usage() }
    ledger_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--marker" {
    if arg_index + 1 >= args.len() { usage() }
    marker = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--seq" {
    if arg_index + 1 >= args.len() { usage() }
    seq_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--samples" {
    if arg_index + 1 >= args.len() { usage() }
    samples_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--raw-bytes" {
    if arg_index + 1 >= args.len() { usage() }
    raw_bytes_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--deadline-ms" {
    if arg_index + 1 >= args.len() { usage() }
    deadline_text = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if socket_path.is_empty() or config_path.is_empty() or marker.is_empty() { usage() }
let seq = seq_text.parse_int() ?? -1
let samples_count = samples_text.parse_int() ?? -1
let raw_bytes = raw_bytes_text.parse_int() ?? -1
let deadline_ms = deadline_text.parse_int() ?? -1
let raw_mode = raw_bytes > 0
if deadline_ms < 1 or (raw_mode and raw_bytes < 1) or (!raw_mode and (seq < 1 or samples_count < 1)) { usage() }

proc append_ledger(line: Str) {
  if ledger_path.is_empty() { return }
  let existing = match fp"{ledger_path}".read_text() {
    Ok(value) => value
    Err(_) => ""
  }
  let _ = fp"{ledger_path}".write(existing + line + "\n", mode: 0o600)
}

let config_text = match fp"{config_path}".read_text() {
  Ok(value) => value
  Err(problem) => {
    eprint f"producer-error reason=config detail={problem.message}"
    exit 1
  }
}
let config = match wire.parse_config(config_text) {
  Ok(value) => value
  Err(problem) => {
    eprint f"producer-error reason=config detail={problem.message}"
    exit 1
  }
}

var upload = bytes.zero(0)?
var batch_opt: wire.Batch? = null
var raw_payload = bytes.zero(0)?
if raw_mode {
  let mark_bytes = bytes.from_text(marker)
  let pattern = bytes.from_ints([(index * 37 + 11) % 256 for index in range(1024)])?
  var pieces: List[Bytes] = [mark_bytes]
  var have = mark_bytes.len()
  while have < raw_bytes {
    pieces = [@pieces, pattern]
    have += pattern.len()
  }
  raw_payload = bytes.concat(pieces).slice(0, raw_bytes)
} else {
  # Host id from the configured host name, zero padded to 16 bytes.
  let host_text = bytes.from_text(config.host)
  var host_bytes: List[Int] = []
  for index in range(16) {
    if index < host_text.len() { host_bytes += [host_text.byte_at(index) ?? 0] } else { host_bytes += [0] }
  }
  let host_id = bytes.from_ints(host_bytes)?
  let made = wire.make_batch(config.generation, seq, host_id, bytes.from_text(marker), samples_count)
  if made is Err(_) {
    print f"stats-producer outcome=refused reason=encode generation={config.generation} seq={seq} samples={samples_count} sent=0"
    append_ledger(f"refused generation={config.generation} seq={seq} reason=encode")
    exit 0
  }
  let batch = match made {
    Ok(value) => value
    Err(_) => wire.Batch(generation: 0, seq: 0, host_id: host_id, tag: bytes.zero(0)?, samples: [])
  }
  let encoded_result = wire.encode_batch(batch)
  if encoded_result is Err(_) {
    print f"stats-producer outcome=refused reason=encode generation={config.generation} seq={seq} samples={samples_count} sent=0"
    append_ledger(f"refused generation={config.generation} seq={seq} reason=encode")
    exit 0
  }
  let encoded = match encoded_result { Ok(value) => value, Err(_) => bytes.zero(0)? }
  let cap_check = wire.batch_within_config(encoded, config)
  if cap_check is Err(_) {
    print f"stats-producer outcome=refused reason=cap generation={config.generation} seq={seq} samples={samples_count} bytes={encoded.len()} cap={config.max_batch_bytes} sent=0"
    append_ledger(f"refused generation={config.generation} seq={seq} reason=cap bytes={encoded.len()} cap={config.max_batch_bytes}")
    exit 0
  }
  batch_opt = batch
  upload = bytes.concat([bytes.pack_be(encoded.len(), 4)?, encoded])
}

# Wait for the SDK local socket to appear.
let socket_start = time.monotonic()?
var present = false
var waiting = true
while waiting {
  let kind = match fp"{socket_path}".kind() {
    Ok(value) => value
    Err(_) => null
  }
  if kind != null { present = true; waiting = false } else if (time.monotonic()? - socket_start) / 1000000 >= 5000 { waiting = false } else {
    let _ = time.sleep(10ms)
  }
}
if !present {
  eprint f"producer-error reason=no-socket path={socket_path}"
  exit 1
}
let fd = match unix.connect_stream(fp"{socket_path}", 2s) {
  Ok(value) => value
  Err(problem) => {
    eprint f"producer-error reason=connect detail={problem.message}"
    exit 1
  }
}

let payload = if raw_mode { raw_payload } else { upload }
var wrote = 0
var blocked = 0
let write_start = time.monotonic()?
var writing = wrote < payload.len()
while writing {
  var piece_size = payload.len() - wrote
  if piece_size > 60000 { piece_size = 60000 }
  let piece = payload.slice(wrote, piece_size)
  match unix.write_fd(fd, piece) {
    Ok(moved) => {
      wrote += moved
      if wrote >= payload.len() { writing = false }
    }
    Err(_) => {
      blocked += 1
      let _ = unix.poll_fds(entries: [{events: ["writable"], fd: fd}], timeout: 25ms)?
      if (time.monotonic()? - write_start) / 1000000 >= deadline_ms { writing = false }
    }
  }
}

if raw_mode {
  unix.close_fd(fd)
  let elapsed_ms = (time.monotonic()? - write_start) / 1000000
  print f"stats-producer mode=raw outcome=written generation={config.generation} bytes={wrote} blocked={blocked} elapsed_ms={elapsed_ms}"
  append_ledger(f"raw generation={config.generation} bytes={wrote} blocked={blocked}")
  exit 0
}

# Read the STA2 ack until the stream ends or the deadline passes.
var ack_chunks: List[Bytes] = []
var ack_len = 0
let read_start = time.monotonic()?
var reading = true
while reading and ack_len < wire.ACK_BYTES {
  if (time.monotonic()? - read_start) / 1000000 >= deadline_ms { break }
  let ready = unix.poll_fds(entries: [{events: ["readable"], fd: fd}], timeout: 100ms)?
  if ready.is_empty() { continue }
  match unix.read_fd(fd, 64) {
    Ok(chunk) => {
      if chunk.len() == 0 { reading = false } else {
        ack_chunks = [@ack_chunks, chunk]
        ack_len += chunk.len()
      }
    }
    Err(_) => { reading = false }
  }
}
unix.close_fd(fd)
let ack_raw = bytes.concat(ack_chunks)
let batch = batch_opt ?? wire.Batch(generation: 0, seq: 0, host_id: bytes.zero(16)?, tag: bytes.zero(0)?, samples: [])
if ack_raw.len() != wire.ACK_BYTES {
  print f"stats-producer outcome=ack_failed generation={config.generation} seq={seq} samples={samples_count} bytes_tx={wrote} bytes_rx={ack_raw.len()} blocked={blocked}"
  append_ledger(f"ack_failed generation={config.generation} seq={seq} bytes_rx={ack_raw.len()}")
  exit 1
}
let ack = match wire.decode_ack(ack_raw) {
  Ok(value) => value
  Err(problem) => {
    print f"stats-producer outcome=ack_failed reason=decode detail={problem.message} generation={config.generation} seq={seq} bytes_tx={wrote} bytes_rx={ack_raw.len()}"
    exit 1
  }
}
let matches = wire.ack_matches_upload(ack, batch) and ack.generation == config.generation
let elapsed_ms = (time.monotonic()? - write_start) / 1000000
if matches {
  print f"stats-producer outcome=ok generation={config.generation} seq={seq} samples={samples_count} bytes_tx={wrote} bytes_rx={ack_raw.len()} ack_generation={ack.generation} ack_seq={ack.seq} accepted={ack.accepted} duplicates={ack.duplicates} ack_matches=true blocked={blocked} elapsed_ms={elapsed_ms}"
  append_ledger(f"ok generation={config.generation} seq={seq} accepted={ack.accepted} bytes_tx={wrote}")
  exit 0
}
print f"stats-producer outcome=ack_mismatch generation={config.generation} seq={seq} samples={samples_count} bytes_tx={wrote} bytes_rx={ack_raw.len()} ack_generation={ack.generation} ack_seq={ack.seq} accepted={ack.accepted} ack_matches=false blocked={blocked} elapsed_ms={elapsed_ms}"
append_ledger(f"ack_mismatch generation={config.generation} seq={seq} ack_generation={ack.generation}")
exit 1
