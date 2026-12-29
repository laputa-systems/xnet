##! Laputa installed-generation activation record driver for the
##! N6-F-UNIT-002 consumer fixture (lab-only model of laputa-generation).
##!
##! Usage: xsh integrations/n6/laputa_generation.xsh --record PATH
##!   init GEN | status | activate GEN | boot GEN | confirm | rollback
##!
##! The record semantics live in integrations/n6/generation_record.xsh
##! (laputa docs/INSTALLER.md "Activation", guest/laputa-generation.xsh).
##! Every command prints one `laputa-generation ...` line with the resulting
##! running, current, fallback, pending, pending_kind and failure fields.

use integrations.n6.generation_record as gen
use io

proc usage() {
  eprint "usage: xsh integrations/n6/laputa_generation.xsh --record PATH init GEN | status | activate GEN | boot GEN | confirm | rollback"
  exit 2
}

var record_path = ""
var words: List[Str] = []
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--record" {
    if arg_index + 1 >= args.len() { usage() }
    record_path = args[arg_index + 1]
    arg_index += 2
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    words += [argument]
    arg_index += 1
  }
}
if record_path.is_empty() or words.len() == 0 { usage() }
let command = words[0]

proc print_record(command: Str, record: gen.GenerationRecord, changed: Bool) {
  let pending = record.pending ?? "-"
  let failure = record.failure ?? "-"
  print f"laputa-generation command={command} changed={changed} running={record.running} current={record.current} fallback={record.fallback} pending={pending} pending_kind={record.pending_kind} boot_attempts={record.boot_attempts} failure={failure}"
}

if command == "init" {
  if words.len() != 2 { usage() }
  let record = gen.initial(words[1])
  let _ = fp"{record_path}".write(gen.encode_record(record), mode: 0o600)?
  print_record(command, record, true)
  exit 0
}

let existing_text = match fp"{record_path}".read_text() {
  Ok(value) => value
  Err(problem) => {
    eprint f"laputa-generation-error reason=record detail={problem.message}"
    exit 1
  }
}
let parsed = match gen.parse_record(existing_text) {
  Ok(value) => value
  Err(problem) => {
    eprint f"laputa-generation-error reason=record detail={problem.message}"
    exit 1
  }
}
let record = match parsed {
  Ok(value) => value
  Err(_) => gen.initial("")
}
var changed = false
var next = record
if command == "status" {
  if words.len() != 1 { usage() }
} else if command == "activate" {
  if words.len() != 2 { usage() }
  let updated = match gen.activate(record, words[1]) {
    Ok(value) => value
    Err(problem) => {
      eprint f"laputa-generation-error reason=activate detail={problem.message}"
      exit 1
    }
  }
  next = updated
  changed = true
} else if command == "boot" {
  if words.len() != 2 { usage() }
  let updated = match gen.boot(record, words[1]) {
    Ok(value) => value
    Err(problem) => {
      eprint f"laputa-generation-error reason=boot detail={problem.message}"
      exit 1
    }
  }
  next = updated
  changed = true
} else if command == "confirm" {
  if words.len() != 1 { usage() }
  let updated = match gen.confirm(record) {
    Ok(value) => value
    Err(problem) => {
      eprint f"laputa-generation-error reason=confirm detail={problem.message}"
      exit 1
    }
  }
  next = updated
  changed = true
} else if command == "rollback" {
  if words.len() != 1 { usage() }
  let updated = match gen.rollback(record) {
    Ok(value) => value
    Err(problem) => {
      eprint f"laputa-generation-error reason=rollback detail={problem.message}"
      exit 1
    }
  }
  next = updated
  changed = true
} else {
  usage()
}
if changed {
  let _ = fp"{record_path}".write(gen.encode_record(next), mode: 0o600)?
}
print_record(command, next, changed)
