##! N4-B real usr admission wrapper: argv construction, bounded child run and
##! exit-code mapping for the pinned `agent-admit` script.
##!
##! N4-B never reimplements budgeting: it builds `agent-admit --class
##! qualification --name xnet-n4b-<session> --memory-max SIZE [--pids-max N]
##! [--wait D] [--ready FILE] -- COMMAND...`, runs it as one bounded child
##! through `process.capture`, and maps exit 0 to `Admitted`, exits 2, 69, 75
##! and 78 to `Refused`, and every other exit (including a signal) to `Failed`.
##! Refusals become `admission refused: <code> <text>` (wire Error 9 through
##! `session.SessionError.Admission`); other failures map to wire Error 11.
##! Exit attribution uses the `--ready` file written just before the command
##! starts: a nonzero exit 70 with a ready file is the owner crash injection;
##! exit 70 without one is an admission wrapper failure.

use bytes
use contracts.error as xerr
use process
use session as sess

## Most bytes captured from each child stream.
export const MAX_OUTPUT_BYTES = 65536

## Exit codes `agent-admit` uses for refusals: 2 usage/setup, 69 never fits,
## 75 budget/disk full, 78 declared limits unenforced or unreadable.
export const REFUSAL_CODES = [2, 69, 75, 78]

## Typed admission outcome for one wrapper invocation.
export enum AdmissionOutcome {
  Admitted(Int),
  Refused(Int),
  Failed(Int),
}

## Attribution of one wrapper invocation from its outcome and ready marker.
export enum Attribution {
  AdmissionRefused(Int),
  WrapperFailure(Int),
  AdmittedSuccess(Int),
  OwnerCrash(Int),
  OwnerExit(Int),
}

## One captured admission wrapper run.
export type AdmitRun = {
  outcome: AdmissionOutcome,
  exit: Int,
  stdout: Str,
  stderr: Str,
}

## Builds the complete `agent-admit` argv including the script path.
export pure argv(
  admit_script: Str,
  class: Str,
  name: Str,
  memory_max: Str,
  pids_max: Str?,
  wait_value: Str?,
  ready: Str?,
  command: List[Str],
) -> List[Str] {
  var out: List[Str] = [admit_script, "--class", class, "--name", name, "--memory-max", memory_max]
  if let value = pids_max {
    if !value.is_empty() { out = [@out, "--pids-max", value] }
  }
  if let value = wait_value {
    if !value.is_empty() { out = [@out, "--wait", value] }
  }
  if let value = ready {
    if !value.is_empty() { out = [@out, "--ready", value] }
  }
  out = [@out, "--", @command]
  out
}

## Classifies one child exit status into the typed admission outcome.
export pure classify_exit(exit: Int, exited: Bool) -> AdmissionOutcome {
  if !exited { return Failed(exit) }
  if exit == 0 { return Admitted(exit) }
  if exit in REFUSAL_CODES { return Refused(exit) }
  Failed(exit)
}

## Attributes a wrapper run to refusal, wrapper failure, admitted success,
## owner crash injection (70 after the ready marker) or owner failure.
export pure attribute_run(outcome: AdmissionOutcome, command_started: Bool) -> Attribution {
  match outcome {
    Refused(code) => if command_started { OwnerExit(code) } else { AdmissionRefused(code) }
    Failed(code) => {
      if command_started {
        if code == 70 { OwnerCrash(code) } else { OwnerExit(code) }
      } else {
        WrapperFailure(code)
      }
    }
    Admitted(code) => if command_started { AdmittedSuccess(code) } else { WrapperFailure(code) }
  }
}

## Refusal text shared by the wire error and startup diagnostics.
export pure admission_refused_text(code: Int, detail: Str) -> Str {
  let trimmed = detail.trim()
  if trimmed.is_empty() { f"admission refused: {code}" } else { f"admission refused: {code} {trimmed}" }
}

## Wrapper-failure text without a reconcile claim.
export pure wrapper_failure_text(code: Int, detail: Str) -> Str {
  let trimmed = detail.trim()
  if trimmed.is_empty() { f"admission wrapper failed ({code})" } else { f"admission wrapper failed ({code}): {trimmed}" }
}

## Diagnostic text from the wrapper run: trimmed stderr, else trimmed stdout.
export pure stderr_detail(result: AdmitRun) -> Str {
  let err = result.stderr.trim()
  if !err.is_empty() { return err }
  result.stdout.trim()
}

## Maps an admission outcome and diagnostic text to the host error family.
export pure map_to_error(outcome: AdmissionOutcome, text: Str) -> Error {
  let detail = text.trim()
  match outcome {
    Refused(code) => sess.SessionError.Admission(message: admission_refused_text(code, detail))
    Failed(code) => xerr.XnetError.Denied(reason: wrapper_failure_text(code, detail))
    Admitted(code) => xerr.XnetError.Invalid(message: f"admission succeeded with exit {code}"),
  }
}

## Runs the admission wrapper synchronously with bounded stdout and stderr.
export proc run_admit(
  argv: List[Str],
  overlay_env: Map[Str, Bytes] = {},
  max_output: Int = MAX_OUTPUT_BYTES,
) -> Result[AdmitRun, Error] {
  if argv.is_empty() { return Err(xerr.XnetError.Invalid(message: "admission argv is empty")) }
  let command = process.command_argv(argv[0], argv, env: overlay_env)
  let captured = match process.capture(command, max_output: max_output) {
    Ok(value) => value
    Err(failure) => {
      return Err(xerr.XnetError.Denied(reason: f"admission wrapper failed to run: {failure.message}"), cause: failure)
    }
  }
  let exited = captured.status.exited()
  let exit = if exited {
    captured.status.exit_code() ?? -1
  } else {
    captured.status.shell_code() ?? -1
  }
  let outcome = classify_exit(exit, exited)
  let stdout = captured.stdout.utf8() ?? ""
  let stderr = captured.stderr.utf8() ?? ""
  Ok(AdmitRun(outcome:, exit:, stdout:, stderr:))
}

## Human text of an error from the admission or host error families.
export pure error_text(failure: Error) -> Str {
  match failure {
    sess.SessionError.Admission { message } => message
    sess.SessionError.Unauthenticated { message } => message
    sess.SessionError.Forbidden { message } => message
    sess.SessionError.Expired { message } => message
    sess.SessionError.Revoked { message } => message
    sess.SessionError.Malformed { message } => message
    sess.SessionError.NotFound { message } => message
    sess.SessionError.Bounds { message } => message
    sess.SessionError.Conflict { message } => message
    sess.SessionError.Doubt { message } => message
    xerr.XnetError.Invalid { message } => message
    xerr.XnetError.Unsupported { message } => message
    xerr.XnetError.Denied { reason } => reason
    xerr.XnetError.Bounds { limit, received } => f"bound {limit} exceeded with {received}"
    xerr.XnetError.Stale { generation, current } => f"stale generation {generation}, current {current}"
    xerr.XnetError.Expired { deadline_ms, now_ms } => f"expired at {deadline_ms} before {now_ms}"
    else => failure.message
  }
}
