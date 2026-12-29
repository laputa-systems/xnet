##! Installed generation activation record for the N6-F-UNIT-002 Laputa
##! consumer fixture (lab-only model).
##!
##! Mirrors the rules in laputa docs/INSTALLER.md "Activation" and
##! guest/laputa-generation.xsh: an unconfirmed candidate boots once and the
##! next boot returns to the confirmed current generation; confirm makes the
##! running candidate current and keeps the old current as fallback; rollback
##! abandons a candidate, or stages the retained fallback for one boot that
##! itself needs confirm. Only confirmation changes current and fallback.

use contracts.error as xerr

## Activation record: the confirmed `current`, the retained `fallback`, an
## optional pending generation that the next boot starts once, and the
## generation observed running with how many boots it was started.
export type GenerationRecord = {
  running: Str,
  current: Str,
  fallback: Str,
  pending: Str?,
  pending_kind: Str,
  boot_attempts: Int,
  failure: Str?,
}

## Public fixture surface.
export proc initial(generation: Str) -> GenerationRecord {
  GenerationRecord(
    running: generation, current: generation, fallback: generation,
    pending: null, pending_kind: "none", boot_attempts: 0, failure: null,
  )
}

## Public fixture surface.
export proc activate(record: GenerationRecord, candidate: Str) -> Result[GenerationRecord, Error] {
  guard candidate.byte_len() >= 1 else { return Err(xerr.XnetError.Invalid("candidate generation is empty")) }
  guard candidate != record.current else {
    return Err(xerr.XnetError.Invalid("candidate is already the current generation"))
  }
  guard candidate != record.running else {
    return Err(xerr.XnetError.Invalid("candidate is already the running generation"))
  }
  Ok(GenerationRecord(
    running: record.running, current: record.current, fallback: record.fallback,
    pending: candidate, pending_kind: "activate", boot_attempts: 0, failure: null,
  ))
}

## The early boot hook: settles the record for the generation the firmware
## started. A pending candidate/rollback that starts gets its first boot; a
## confirmed generation started while something is pending means the pending
## generation was not confirmed and is dropped with the reason in `failure`.
export proc boot(record: GenerationRecord, starting: Str) -> Result[GenerationRecord, Error] {
  guard starting.byte_len() >= 1 else { return Err(xerr.XnetError.Invalid("starting generation is empty")) }
  if let pending = record.pending {
    if starting == pending and record.boot_attempts == 0 {
      return Ok(GenerationRecord(
        running: starting, current: record.current, fallback: record.fallback,
        pending: pending, pending_kind: record.pending_kind, boot_attempts: 1, failure: null,
      ))
    }
    return Ok(GenerationRecord(
      running: starting, current: record.current, fallback: record.fallback,
      pending: null, pending_kind: "none", boot_attempts: 0,
      failure: pending,
    ))
  }
  Ok(GenerationRecord(
    running: starting, current: record.current, fallback: record.fallback,
    pending: null, pending_kind: "none", boot_attempts: 0, failure: record.failure,
  ))
}

## Confirm keeps the running generation, makes it current, and keeps the
## previous current as fallback. Only a running pending generation (activate
## or rollback) can be confirmed.
export proc confirm(record: GenerationRecord) -> Result[GenerationRecord, Error] {
  guard record.pending != null else { return Err(xerr.XnetError.Invalid("no pending generation to confirm")) }
  let pending = record.pending ?? ""
  guard record.running == pending and record.boot_attempts >= 1 else {
    return Err(xerr.XnetError.Invalid("the pending generation is not running; nothing to confirm"))
  }
  Ok(GenerationRecord(
    running: record.running, current: record.running, fallback: record.current,
    pending: null, pending_kind: "none", boot_attempts: 0, failure: record.failure,
  ))
}

## Rollback abandons an unconfirmed candidate when one is pending; otherwise
## it stages the retained fallback to boot once, which needs confirm.
export proc rollback(record: GenerationRecord) -> Result[GenerationRecord, Error] {
  if record.pending != null {
    return Ok(GenerationRecord(
      running: record.running, current: record.current, fallback: record.fallback,
      pending: null, pending_kind: "none", boot_attempts: 0, failure: record.pending,
    ))
  }
  guard record.fallback != record.current else {
    return Err(xerr.XnetError.Invalid("no retained fallback generation to roll back to"))
  }
  Ok(GenerationRecord(
    running: record.running, current: record.current, fallback: record.fallback,
    pending: record.fallback, pending_kind: "rollback", boot_attempts: 0, failure: record.failure,
  ))
}

## Line-oriented record file for the lab harness (`laputa_generation.xsh`).
export proc encode_record(record: GenerationRecord) -> Str {
  let pending = record.pending ?? "-"
  let failure = record.failure ?? "-"
  f"running={record.running}\ncurrent={record.current}\nfallback={record.fallback}\npending={pending}\npending_kind={record.pending_kind}\nboot_attempts={record.boot_attempts}\nfailure={failure}\n"
}

## Public fixture surface.
export proc parse_record(text: Str) -> Result[GenerationRecord, Error] {
  var running = ""
  var current = ""
  var fallback = ""
  var pending_text = "-"
  var pending_kind = "none"
  var boot_attempts = 0
  var failure_text = "-"
  var seen = 0
  for line in text.split("\n") {
    let trimmed = line.trim()
    if trimmed.is_empty() { continue }
    let at = trimmed.find("=") ?? -1
    guard at > 0 else { return Err(xerr.XnetError.Invalid("record line is not key=value")) }
    let key = trimmed[0..at]
    let value = trimmed[at + 1..trimmed.byte_len()]
    if key == "running" { running = value; seen += 1 }     else if key == "current" { current = value; seen += 1 }     else if key == "fallback" { fallback = value; seen += 1 }     else if key == "pending" { pending_text = value; seen += 1 }     else if key == "pending_kind" { pending_kind = value; seen += 1 }     else if key == "boot_attempts" { boot_attempts = value.parse_int() ?? -1; seen += 1 }     else if key == "failure" { failure_text = value; seen += 1 }     else { return Err(xerr.XnetError.Invalid(f"unknown record key {key}")) }
  }
  guard seen == 7 and !running.is_empty() and !current.is_empty() and !fallback.is_empty() else {
    return Err(xerr.XnetError.Invalid("record is missing fields"))
  }
  guard boot_attempts >= 0 else { return Err(xerr.XnetError.Invalid("record boot_attempts is negative")) }
  Ok(GenerationRecord(
    running: running, current: current, fallback: fallback,
    pending: if pending_text == "-" { null } else { pending_text },
    pending_kind: pending_kind, boot_attempts: boot_attempts,
    failure: if failure_text == "-" { null } else { failure_text },
  ))
}
