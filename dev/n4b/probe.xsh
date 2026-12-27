##! Read-only receipt probes for the N4-B qualification harness.
##!
##! Reads a saved `xd.xsh show` JSON document, a host session record, an owner
##! report or a client state file and prints compact `key=value` facts for the
##! harness assertions. It never writes to a store and never prints secret
##! values.

use bytes
use hash
use json

proc usage() {
  eprint "usage: xsh probe.xsh checkpoint SHOW_JSON_FILE"
  eprint "       xsh probe.xsh session SESSION_RECORD_FILE"
  eprint "       xsh probe.xsh report REPORT_FILE"
  eprint "       xsh probe.xsh token CLIENT_STATE_FILE"
  exit 2
}

proc checkpoint_command(file_text: Str) -> Result[Unit, Error] {
  let path = fp"{file_text}"
  let shown = json.decode(path.read_text()?)?
  guard json.get(shown, ["task"], null) != null else { fail "show output has no task" }
  let task_id = json.get(shown, ["task", "id"], "").require(Str)?
  let task_phase = json.get(shown, ["task", "phase"], "").require(Str)?
  let verdict_raw = json.get(shown, ["task", "verdict"], null)
  let verdict = if verdict_raw is Str { verdict_raw.require(Str)? } else { "null" }
  print f"task_id={task_id} task_phase={task_phase} task_verdict={verdict}"
  let cp = json.get(shown, ["task", "checkpoint"], null)
  if cp is Str {
    let cp_text = cp.require(Str)?
    let cp_map = json.decode(cp_text)?.require(Map[Any])?
    let keys = [f"{k}" for k in cp_map.keys()]
    let keys_joined = keys.join(",")
    let digest = hash.sha256(bytes.from_text(cp_text)).hex()
    print f"checkpoint_present=1 checkpoint_bytes={cp_text.byte_len()} checkpoint_digest={digest} checkpoint_key_count={keys.len()} checkpoint_keys={keys_joined}"
    let session_value = json.get(cp_map, ["session_id"], "").require(Str)?
    let marker_value = json.get(cp_map, ["marker_name"], "").require(Str)?
    let expected_value = json.get(cp_map, ["expected_digest"], "").require(Str)?
    let stage_text = json.get(cp_map, ["stage"], "").require(Str)?
    let operation_text = json.get(cp_map, ["operation"], "").require(Str)?
    let session_len = session_value.byte_len()
    let marker_len = marker_value.byte_len()
    let expected_len = expected_value.byte_len()
    let stage_len = stage_text.byte_len()
    let operation_len = operation_text.byte_len()
    print f"checkpoint_fields_lengths=session_id:{session_len},marker_name:{marker_len},expected_digest:{expected_len},stage:{stage_len},operation:{operation_len}"
    print f"checkpoint_stage={stage_text} checkpoint_operation={operation_text}"
  } else {
    print "checkpoint_present=0 checkpoint_bytes=0 checkpoint_key_count=0 checkpoint_keys="
  }
  let effects = json.get(shown, ["effects"], []).require(List[Any])?
  var states: List[Str] = []
  var operations: List[Str] = []
  var numbers: List[Str] = []
  var attempts: List[Str] = []
  for effect in effects {
    states = [@states, json.get(effect, ["state"], "").require(Str)?]
    operations = [@operations, json.get(effect, ["operation"], "").require(Str)?]
    let number_value = json.get(effect, ["number"], 0).require(Int)?
    numbers = [@numbers, f"{number_value}"]
    let attempt_value = json.get(effect, ["attempt"], 0).require(Int)?
    attempts = [@attempts, f"{attempt_value}"]
  }
  let states_joined = states.join(",")
  let operations_joined = operations.join(",")
  let numbers_joined = numbers.join(",")
  let attempts_joined = attempts.join(",")
  print f"effect_count={effects.len()} effect_numbers={numbers_joined} effect_states={states_joined} effect_attempts={attempts_joined} effect_operations={operations_joined}"
  Ok(())
}

proc session_command(file_text: Str) -> Result[Unit, Error] {
  let path = fp"{file_text}"
  let decoded = json.decode(path.read_text()?)?
  let record = decoded.require(Map[Any])?
  let expected = [
    "id", "device", "ops", "issued_ms", "expires_ms", "phase", "xd_store", "marker_dir",
    "marker_name", "expected_digest", "operation", "admitted",
  ]
  let keys = [f"{k}" for k in record.keys()]
  var unknown: List[Str] = []
  for key in keys {
    if !(key in expected) { unknown = [@unknown, key] }
  }
  var missing: List[Str] = []
  for key in expected {
    if !(key in keys) { missing = [@missing, key] }
  }
  var ledger: List[Str] = []
  for key in keys {
    if "ledger" in key or "effect" in key or "continuation" in key or "token" in key or "ticket" in key or "seed" in key {
      ledger = [@ledger, key]
    }
  }
  let exact = if unknown.is_empty() and missing.is_empty() { 1 } else { 0 }
  let ledger_absent = if ledger.is_empty() { 1 } else { 0 }
  let keys_joined = keys.join(",")
  let unknown_joined = unknown.join(",")
  let missing_joined = missing.join(",")
  let ledger_joined = ledger.join(",")
  print f"session_keys={keys_joined}"
  print f"session_key_count={keys.len()} session_expected_count={expected.len()} session_keys_exact={exact} session_unknown_keys={unknown_joined} session_missing_keys={missing_joined} session_ledger_keys={ledger_joined} session_ledger_absent={ledger_absent}"
  let id_text = json.get(record, ["id"], "").require(Str)?
  let phase_text = json.get(record, ["phase"], "").require(Str)?
  let marker_text = json.get(record, ["marker_name"], "").require(Str)?
  let expected_digest_text = json.get(record, ["expected_digest"], "").require(Str)?
  let store_text = json.get(record, ["xd_store"], "").require(Str)?
  let marker_dir_text = json.get(record, ["marker_dir"], "").require(Str)?
  let operation_text = json.get(record, ["operation"], "").require(Str)?
  let admitted_text = json.encode(json.get(record, ["admitted"], null)) ?? "null"
  print f"session_id={id_text} session_phase={phase_text} session_marker_name={marker_text} session_operation={operation_text} session_admitted={admitted_text}"
  print f"session_expected_digest_len={expected_digest_text.byte_len()} session_xd_store={store_text} session_marker_dir={marker_dir_text}"
  Ok(())
}

proc report_command(file_text: Str) -> Result[Unit, Error] {
  let path = fp"{file_text}"
  let decoded = json.decode(path.read_text()?)?
  let report = decoded.require(Map[Any])?
  let generation = json.get(report, ["generation"], 0).require(Int)?
  let submitted_raw = json.get(report, ["submitted"], false)
  let submitted = if submitted_raw is Bool { f"{submitted_raw.require(Bool)?}" } else { "unknown" }
  let status_text = json.get(report, ["status"], "").require(Str)?
  let verdict_raw = json.get(report, ["verdict"], null)
  let verdict = if verdict_raw is Str { verdict_raw.require(Str)? } else { "null" }
  let markers = json.get(report, ["marker_count"], -1).require(Int)?
  let outcome_present = if json.get(report, ["outcome"], null) == null { 0 } else { 1 }
  let keys = [f"{k}" for k in report.keys()]
  let keys_joined = keys.join(",")
  print f"report_generation={generation} report_submitted={submitted} report_status={status_text} report_verdict={verdict} report_marker_count={markers} report_outcome_present={outcome_present} report_keys={keys_joined}"
  Ok(())
}

proc token_command(file_text: Str) -> Result[Unit, Error] {
  let path = fp"{file_text}"
  let decoded = json.decode(path.read_text()?)?
  let record = decoded.require(Map[Any])?
  let token = json.get(record, ["token_b64"], null)
  if token is Str {
    let token_text = token.require(Str)?
    print $token_text
    return Ok(())
  }
  fail "client state has no token_b64"
}

var command = ""
var target = ""
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--help" or argument == "-h" { usage() }
  if command.is_empty() {
    command = argument
  } else if target.is_empty() {
    target = argument
  } else {
    usage()
  }
  arg_index += 1
}
if command.is_empty() or target.is_empty() { usage() }

let outcome = match command {
  "checkpoint" => checkpoint_command(target)
  "session" => session_command(target)
  "report" => report_command(target)
  "token" => token_command(target)
  else => {
    usage()
    Ok(())
  }
}
match outcome {
  Ok(_) => ()
  Err(failure) => {
    eprint f"probe {command} failed: {failure.message}"
    exit 1
  }
}
