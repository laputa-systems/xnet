##! Pure N4-B owner helpers: deterministic marker names, effect-key and digest
##! derivation, task input and owner report validation, the finish/advance
##! decision for an Advance turn, and secret scanning.
##!
##! The marker name is `marker-<session_id>-<operation>`; the marker content is
##! `<effect.key>|<session_id>|<operation>\n`, where `effect.key` is the xd
##! store effect key `<identity>/session-task#1.<digest>` for the root task's
##! first effect (`digest` is xd's SHA-256 hex of `<operation>\n<payload JSON>`).
##! The store supports one session per state directory: the root task name is
##! fixed and a second session is refused before a session record is created.

use bytes
use contracts.error as xerr
use hash
use json

## Scripted N4-B owner operation name.
export const OPERATION = "session.script"

## xd task kind registered by the N4-B owner.
export const KIND = "xnet.session"

## Task kind version.
export const VERSION = 1

## Root child and task name for the N4-B session task.
export const ROOT_NAME = "session-task"

## First effect number of the root task.
export const EFFECT_NUMBER = 1

## Most owner loop iterations before the owner fails closed.
export const MAX_ITERATIONS = 32

## Owner task input; ids and digests only, never secrets.
export type SessionInput = {
  session_id: Str,
  marker_name: Str,
  expected_digest: Str,
  operation: Str,
}

## Canonical request payload for the scripted owner effect.
export type RequestPayload = {session_id: Str, marker_name: Str}

## Value settled into xd for an applied marker effect.
export type AppliedValue = {digest: Str, key: Str}

## Value recorded in the completed task outcome: the applied finding's value.
export type FinishValue = {session_id: Str, applied: Any}

## Value recorded in a failed task outcome.
export type FailedFinishValue = {session_id: Str, reason: Str}

## Root task name conflict text without another session id.
export const ROOT_CONFLICT_MESSAGE = "store task session-task belongs to another session"

## Simplified wake class of an Advance view.
export enum WakeClass {
  Fresh,
  SettledApplied,
  SettledRejected,
  SettledNotApplied,
  SettledDoubt,
  Other,
}

## Simplified latest-effect class of an Advance view.
export enum EffectClass {
  Pending,
  Applied,
  Rejected,
  NotApplied,
  Doubt,
  Unknown,
  Missing,
}

## Decision for one Advance turn.
export enum Decision {
  Perform,
  Complete,
  Fail(Str),
  FailClosed(Str),
}

## One JSON line report written by the owner to `--out`.
export type Report = {
  generation: Int,
  submitted: Bool,
  status: Str,
  verdict: Str?,
  outcome: Any,
  marker_count: Int,
}

## Answer of the owner `init` helper: the store identity and generation.
export type StoreIdentity = {generation: Int, identity: Str}

pure safe_token(text: Str, limit: Int) -> Bool {
  text.byte_len() > 0 and text.byte_len() <= limit and rx"^[A-Za-z0-9][A-Za-z0-9._-]*$".matches(text)
}

## Whether a string names the canonical `sess-<16 hex>` session id.
export pure valid_session_id(session_id: Str) -> Bool {
  session_id.byte_len() <= 64 and rx"^sess-[0-9a-f]{16}$".matches(session_id)
}

## Whether a string is a lowercase 64-character SHA-256 hex digest.
export pure valid_hex64(text: Str) -> Bool {
  text.byte_len() == 64 and rx"^[0-9a-f]{64}$".matches(text)
}

## Whether a string is an xd store identity (32 lowercase hex characters).
export pure valid_identity(identity: Str) -> Bool {
  identity.byte_len() == 32 and rx"^[0-9a-f]{32}$".matches(identity)
}

## Deterministic marker file name for a session and operation.
export pure marker_name_for(session_id: Str, operation: Str) -> Result[Str, Error] {
  guard valid_session_id(session_id) else {
    return Err(xerr_invalid(f"invalid session id {session_id}"))
  }
  guard safe_token(operation, 32) else {
    return Err(xerr_invalid(f"invalid operation {operation}"))
  }
  let name = f"marker-{session_id}-{operation}"
  guard name.byte_len() <= 64 else {
    return Err(xerr_invalid("marker name exceeds 64 bytes"))
  }
  Ok(name)
}

## Marker content written by the owner: `<effect.key>|<session_id>|<operation>\n`.
export pure marker_content(effect_key: Str, session_id: Str, operation: Str) -> Str {
  f"{effect_key}|{session_id}|{operation}\n"
}

## SHA-256 hex digest of UTF-8 text.
export pure sha256_hex(text: Str) -> Result[Str, Error] {
  Ok(hash.sha256(bytes.from_text(text)).hex())
}

## Expected digest of the marker content for one effect key, session and operation.
export pure expected_marker_digest(
  effect_key: Str,
  session_id: Str,
  operation: Str,
) -> Result[Str, Error] {
  sha256_hex(marker_content(effect_key, session_id, operation))
}

## Canonical JSON text of the owner effect payload.
export pure payload_json(session_id: Str, marker_name: Str) -> Result[Str, Error] {
  Ok(json.encode(RequestPayload(session_id:, marker_name:))?)
}

## xd effect key of the root task's first effect for an identity and session.
export pure first_effect_key(
  identity: Str,
  session_id: Str,
  marker_name: Str,
  operation: Str,
) -> Result[Str, Error] {
  guard valid_identity(identity) else {
    return Err(xerr_invalid(f"invalid store identity {identity}"))
  }
  guard valid_session_id(session_id) else {
    return Err(xerr_invalid(f"invalid session id {session_id}"))
  }
  guard safe_token(operation, 32) else {
    return Err(xerr_invalid(f"invalid operation {operation}"))
  }
  let wanted_name = match marker_name_for(session_id, operation) {
    Ok(value) => value
    Err(_) => { return Err(xerr_invalid("invalid marker name")) }
  }
  if marker_name != wanted_name {
    return Err(xerr_invalid("marker name does not match the session and operation"))
  }
  let payload = payload_json(session_id, marker_name)?
  let digest = hash.sha256(bytes.from_text(f"{operation}\n{payload}")).hex()
  Ok(f"{identity}/{ROOT_NAME}#{EFFECT_NUMBER}.{digest}")
}

## Full expected marker digest derived from a store identity and session.
export pure expected_digest_for(
  identity: Str,
  session_id: Str,
  operation: Str,
) -> Result[Str, Error] {
  let marker_name = marker_name_for(session_id, operation)?
  let key = first_effect_key(identity, session_id, marker_name, operation)?
  expected_marker_digest(key, session_id, operation)
}

## Decides what an Advance turn does from its wake and latest effect class.
## A fresh wake with no effects is the null-checkpoint Perform step; Applied
## completes, Rejected and NotApplied finish Failed, Doubt and every unclear or
## missing effect fail closed rather than committing Completed.
export pure finish_for(wake: WakeClass, effects: List[EffectClass]) -> Decision {
  let latest = if effects.is_empty() { Missing } else { effects[effects.len() - 1] }
  match wake {
    SettledApplied => match latest {
      Applied => Complete
      Rejected => Fail("effect rejected")
      NotApplied => Fail("effect not applied")
      Doubt => FailClosed("effect outcome in doubt")
      Unknown => FailClosed("effect outcome unknown")
      Pending => FailClosed("effect pending")
      Missing => FailClosed("effect missing")
    }
    SettledRejected => Fail("effect rejected")
    SettledNotApplied => Fail("effect not applied")
    SettledDoubt => FailClosed("effect outcome in doubt")
    Fresh => match latest {
      Missing => Perform
      Applied => Complete
      Rejected => Fail("effect rejected")
      NotApplied => Fail("effect not applied")
      Doubt => FailClosed("effect outcome in doubt")
      Unknown => FailClosed("effect outcome unknown")
      Pending => FailClosed("effect pending")
    }
    Other => match latest {
      Missing => Perform
      Applied => Complete
      Rejected => Fail("effect rejected")
      NotApplied => Fail("effect not applied")
      Doubt => FailClosed("effect outcome in doubt")
      Unknown => FailClosed("effect outcome unknown")
      Pending => FailClosed("effect pending")
    }
  }
}

## Parses and validates a task input value.
export pure parse_input(value: Any) -> Result[SessionInput, Error] {
  let input = match value.require(SessionInput) {
    Ok(found) => found
    Err(_) => { return Err(xerr_invalid("task input is not a session input")) }
  }
  guard valid_session_id(input.session_id) else {
    return Err(xerr_invalid("task input has an invalid session id"))
  }
  guard safe_token(input.operation, 32) else {
    return Err(xerr_invalid("task input has an invalid operation"))
  }
  guard valid_hex64(input.expected_digest) else {
    return Err(xerr_invalid("task input has an invalid expected digest"))
  }
  let wanted = marker_name_for(input.session_id, input.operation)?
  if input.marker_name != wanted {
    return Err(xerr_invalid("task input marker name does not match the session"))
  }
  Ok(input)
}

## Parses and validates one owner report JSON line.
export pure parse_report(text: Str) -> Result[Report, Error] {
  let decoded = match json.decode(text) {
    Ok(value) => value
    Err(failure) => { return Err(xerr_invalid(f"report JSON is invalid: {failure.message}")) }
  }
  let report = match decoded.require(Report) {
    Ok(value) => value
    Err(_) => { return Err(xerr_invalid("report does not have the owner report shape")) }
  }
  if report.generation < 0 {
    return Err(xerr_invalid("report generation is negative"))
  }
  if report.status != "done" and report.status != "idle" {
    return Err(xerr_invalid(f"report status {report.status} is invalid"))
  }
  if report.marker_count < 0 {
    return Err(xerr_invalid("report marker count is negative"))
  }
  if let verdict = report.verdict {
    if verdict != "completed" and verdict != "failed" and verdict != "cancelled" and verdict != "faulted" {
      return Err(xerr_invalid(f"report verdict {verdict} is invalid"))
    }
  }
  Ok(report)
}

## Encodes one report as a single JSON line.
export pure report_line(report: Report) -> Result[Str, Error] {
  Ok(json.encode(report)? + "\n")
}

## Parses the store identity JSON line of `owner.xsh init`.
export pure parse_store_identity(text: Str) -> Result[StoreIdentity, Error] {
  let decoded = match json.decode(text) {
    Ok(value) => value
    Err(failure) => { return Err(xerr_invalid(f"identity JSON is invalid: {failure.message}")) }
  }
  let found = match decoded.require(StoreIdentity) {
    Ok(value) => value
    Err(_) => { return Err(xerr_invalid("identity output has the wrong shape")) }
  }
  guard valid_identity(found.identity) else {
    return Err(xerr_invalid("store identity is invalid"))
  }
  if found.generation < 0 {
    return Err(xerr_invalid("store generation is negative"))
  }
  Ok(found)
}

## Whether any non-empty secret string appears in the scanned text.
export pure contains_secret(text: Str, secrets: List[Str]) -> Bool {
  for secret in secrets {
    if !secret.is_empty() and secret in text { return true }
  }
  false
}

## Number of non-empty secret strings that appear in the scanned text.
export pure secret_hit_count(text: Str, secrets: List[Str]) -> Int {
  var hits = 0
  for secret in secrets {
    if !secret.is_empty() and secret in text { hits += 1 }
  }
  hits
}

pure xerr_invalid(message: Str) -> Error {
  xerr.XnetError.Invalid(message:)
}
