##! N5-E-FUZZ-001 deterministic fuzz campaign and durable-store corruption
##! corpus.
##!
##! Runs every decoder group from `tests/model/fuzz.xsh` over a fixed seed list
##! and round count, printing one campaign summary line plus a per-decoder
##! breakdown, and feeds deterministic garbage, truncated and bit-flipped
##! inputs to the durable store loaders (registry sqlite, ticket-state.json,
##! continuation.json, owner report.json, N4-B session record, ticket and token
##! blobs) under the test temp directory. Budget defaults are small so a default
##! `xsht test` run stays fast; `XNET_FUZZ_SEEDS` (comma-separated positive
##! integers) and `XNET_FUZZ_ROUNDS` (positive integer) raise it for the long
##! receipt campaign. All inputs live under the test temp directory; no real
##! state directory is touched.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use env
use fuzz as fz
use integrations.n4.continuation as cont
use integrations.n4.pairing as pairing
use integrations.n4b.host_model as hm
use integrations.n4b.owner_parse as op
use json
use sqlite
use store.registry as reg

const DEFAULT_SEEDS = "20261227,20261228"
const DEFAULT_ROUNDS = "16"
const SESSION_ID = "sess-0123456789abcdef"
const STORE_IDENTITY = "0123456789abcdef0123456789abcdef"
const ZEROS64 = "0000000000000000000000000000000000000000000000000000000000000000"

type CorpusEntry = {name: Str, accepted: Bool}
type CorpusState = {entries: List[CorpusEntry], ok: Int, refused: Int, digest: Int}
type IntegrityRow = {integrity_check: Str}

proc parse_seeds(raw: Str) -> Result[List[Int], Error] {
  var seeds: List[Int] = []
  for part in raw.split(",") {
    let trimmed = part.trim()
    guard let value = trimmed.parse_int() else {
      return Err(xerr.XnetError.Invalid(f"XNET_FUZZ_SEEDS entry {part} is not an integer"))
    }
    if value < 1 or value > 2147483646 {
      return Err(xerr.XnetError.Bounds(limit: 2147483646, received: value))
    }
    seeds += [value]
  }
  if seeds.is_empty() or seeds.len() > 128 {
    return Err(xerr.XnetError.Invalid("XNET_FUZZ_SEEDS needs 1 to 128 comma-separated seeds"))
  }
  Ok(seeds)
}

proc parse_rounds(raw: Str) -> Result[Int, Error] {
  let trimmed = raw.trim()
  guard let value = trimmed.parse_int() else {
    return Err(xerr.XnetError.Invalid(f"XNET_FUZZ_ROUNDS {raw} is not an integer"))
  }
  if value < 1 or value > 100000 {
    return Err(xerr.XnetError.Bounds(limit: 100000, received: value))
  }
  Ok(value)
}

proc corpus_start() -> CorpusState {
  CorpusState(entries: [], ok: 0, refused: 0, digest: 1)
}

proc corpus_record(state: CorpusState, name: Str, expected: Bool, outcome: Result[Unit, Error]) -> CorpusState {
  let accepted = match outcome {
    Ok(_) => true
    Err(_) => false
  }
  assert accepted == expected, f"corpus case {name} accepted={accepted} expected={expected}"
  let position = state.entries.len()
  let digest = (state.digest * 131 + position * 97 + (if accepted { 1 } else { 7 })) % 2147483647
  CorpusState(
    entries: state.entries + [CorpusEntry(name:, accepted:)],
    ok: if accepted { state.ok + 1 } else { state.ok },
    refused: if accepted { state.refused } else { state.refused + 1 },
    digest:,
  )
}

proc probe_registry(target: Path) -> Result[Unit, Error] {
  let db = reg.open(target)?
  defer { let _ = db.close() }
  let rows = sqlite.rows(db, "PRAGMA integrity_check")?.require(List[IntegrityRow])?
  if rows.len() != 1 or rows[0].integrity_check != "ok" {
    return Err(xerr.XnetError.Invalid("registry integrity check did not report ok"))
  }
  Ok(())
}

proc make_valid_registry(target: Path) -> Result[Unit, Error] {
  let _ = target.remove()
  let db = reg.open(target)?
  defer { let _ = db.close() }
  let invitation = ctl.Invitation(
    id: "inv-1",
    issued_ms: 1000,
    expires_ms: 5000,
    used_by: null,
    controller: ctl.TrustAnchor(
      controller: "ctrl",
      ca_sha256: bytes.zero(32)?,
      endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: id.V4),
    ),
    nonce: bytes.from_ints([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]) ?? bytes.zero(0)?,
  )
  let _ = reg.create_invitation(db, invitation)?
  Ok(())
}

proc probe_ticket_state(dir: Path) -> Result[Unit, Error] {
  let state = pairing.load_state(dir)?
  assert state.version == 1
  assert state.high_water_ms >= 0
  Ok(())
}

proc probe_continuation(dir: Path) -> Result[Unit, Error] {
  let state = cont.load_state(dir)?
  assert state.version == cont.STATE_VERSION
  assert state.next_seq >= 0
  Ok(())
}

proc probe_report(target: Path) -> Result[Unit, Error] {
  let text = target.read_text()?
  let report = op.parse_report(text)?
  assert report.generation >= 0
  Ok(())
}

proc probe_session_record(target: Path) -> Result[Unit, Error] {
  let text = target.read_text()?
  let record = hm.parse_session_record(text)?
  assert record.id == SESSION_ID
  Ok(())
}

proc probe_ticket_file(target: Path) -> Result[Unit, Error] {
  let raw = target.read_bytes()?
  let ticket = pairing.decode_ticket(raw)?
  assert ticket.ticket_id == "pair-0123456789abcdef"
  Ok(())
}

proc probe_token_file(target: Path) -> Result[Unit, Error] {
  let raw = target.read_bytes()?
  let token = pairing.decode_token(raw)?
  assert token.session_id == SESSION_ID
  Ok(())
}

proc fresh_dir(root: Path, name: Str) -> Result[Path, Error] {
  let target = root / name
  let _ = target.remove()
  target.mkdir(parents: true)?
  Ok(target)
}

proc write_text(target: Path, text: Str) -> Result[Unit, Error] {
  target.parent().mkdir(parents: true)?
  target.write(text)?
  Ok(())
}

proc continuation_json(state: cont.ContinuationState) -> Result[Str, Error] {
  Ok(json.encode(state)?)
}

proc valid_continuation_task() -> cont.Task {
  cont.Task(
    id: "task-a",
    kind: "probe",
    phase: .Ready,
    input_sha256: ZEROS64,
    steps_completed: 0,
    effects: [cont.TaskEffect(key: "effect-1", replay: .Once, input_sha256: ZEROS64)],
  )
}

proc run_corpus(root: Path) -> Result[CorpusState, Error] {
  root.mkdir(parents: true)?
  var state = corpus_start()

  # Registry sqlite: a valid database, garbage bytes, a short truncation and a
  # bit-flipped schema page copy.
  let good_db = root / "registry-good.db"
  make_valid_registry(good_db)?
  state = corpus_record(state, "registry-valid", true, probe_registry(good_db))
  let db_bytes = good_db.read_bytes()?
  let garbage_db = root / "registry-garbage.db"
  garbage_db.write("this is not a sqlite database\n")?
  state = corpus_record(state, "registry-garbage", false, probe_registry(garbage_db))
  let truncated_db = root / "registry-truncated.db"
  let cut = if db_bytes.len() > 96 { 96 } else { db_bytes.len() / 2 }
  truncated_db.write(db_bytes.slice(0, cut))? 
  state = corpus_record(state, "registry-truncated", false, probe_registry(truncated_db))
  let flipped_db = root / "registry-flipped.db"
  let flip_at = if db_bytes.len() > 164 { 100 } else { 0 }
  let patch = bytes.from_ints([255 for _ in range(64)]) ?? bytes.zero(0)?
  let flipped = bytes.with_bytes(db_bytes, offset: flip_at, patch: patch) ?? db_bytes
  flipped_db.write(flipped)?
  state = corpus_record(state, "registry-flipped", false, probe_registry(flipped_db))

  # Host ticket state JSON.
  let ticket_valid = fresh_dir(root, "ticket-valid")?
  (ticket_valid / "ticket-state.json").write(json.encode(pairing.empty_state())?)?
  state = corpus_record(state, "ticket-state-valid", true, probe_ticket_state(ticket_valid))
  let ticket_garbage = fresh_dir(root, "ticket-garbage")?
  (ticket_garbage / "ticket-state.json").write("not json\n")?
  state = corpus_record(state, "ticket-state-garbage", false, probe_ticket_state(ticket_garbage))
  let ticket_truncated = fresh_dir(root, "ticket-truncated")?
  (ticket_truncated / "ticket-state.json").write("{\"version\":1,\"high_water_ms\":0,\"cons")?
  state = corpus_record(state, "ticket-state-truncated", false, probe_ticket_state(ticket_truncated))
  let ticket_shape = fresh_dir(root, "ticket-shape")?
  (ticket_shape / "ticket-state.json").write("{}")?
  state = corpus_record(state, "ticket-state-wrong-shape", false, probe_ticket_state(ticket_shape))
  let ticket_version = fresh_dir(root, "ticket-version")?
  (ticket_version / "ticket-state.json").write(
    "{\"consumed_tickets\":{},\"high_water_ms\":0,\"last_session_ms\":{},\"last_ticket_ms\":{},\"revoked_sessions\":{},\"revoked_tickets\":{},\"version\":2}",
  )?
  state = corpus_record(state, "ticket-state-wrong-version", false, probe_ticket_state(ticket_version))
  let ticket_record = fresh_dir(root, "ticket-record")?
  (ticket_record / "ticket-state.json").write(
    "{\"consumed_tickets\":{\"pair-zzzzzzzzzzzzzzzz\":{\"ticket_id\":\"pair-zzzzzzzzzzzzzzzz\",\"subject\":\"alpha\",\"consumed_ms\":1,\"expires_ms\":2}},\"high_water_ms\":0,\"last_session_ms\":{},\"last_ticket_ms\":{},\"revoked_sessions\":{},\"revoked_tickets\":{},\"version\":1}",
  )?
  state = corpus_record(state, "ticket-state-bad-record", false, probe_ticket_state(ticket_record))

  # Continuation state JSON.
  let cont_empty = fresh_dir(root, "continuation-empty")?
  (cont_empty / "continuation.json").write(json.encode(cont.empty_state())?)?
  state = corpus_record(state, "continuation-empty", true, probe_continuation(cont_empty))
  let task = valid_continuation_task()
  let cont_valid = fresh_dir(root, "continuation-valid")?
  let valid_state = cont.ContinuationState(version: 1, tasks: [task], effects: {}, next_seq: 0)
  (cont_valid / "continuation.json").write(continuation_json(valid_state)?)?
  state = corpus_record(state, "continuation-valid", true, probe_continuation(cont_valid))
  let cont_garbage = fresh_dir(root, "continuation-garbage")?
  (cont_garbage / "continuation.json").write("not json\n")?
  state = corpus_record(state, "continuation-garbage", false, probe_continuation(cont_garbage))
  let cont_truncated = fresh_dir(root, "continuation-truncated")?
  (cont_truncated / "continuation.json").write("{\"version\":1,\"tasks\":[")?
  state = corpus_record(state, "continuation-truncated", false, probe_continuation(cont_truncated))
  let cont_version = fresh_dir(root, "continuation-version")?
  (cont_version / "continuation.json").write(
    "{\"effects\":{},\"next_seq\":0,\"tasks\":[],\"version\":2}",
  )?
  state = corpus_record(state, "continuation-wrong-version", false, probe_continuation(cont_version))
  let cont_duplicate = fresh_dir(root, "continuation-duplicate")?
  let duplicate_state = cont.ContinuationState(version: 1, tasks: [task, task], effects: {}, next_seq: 0)
  (cont_duplicate / "continuation.json").write(continuation_json(duplicate_state)?)?
  state = corpus_record(state, "continuation-duplicate-task", false, probe_continuation(cont_duplicate))
  let cont_negative = fresh_dir(root, "continuation-negative")?
  let negative_state = cont.ContinuationState(version: 1, tasks: [], effects: {}, next_seq: -1)
  (cont_negative / "continuation.json").write(continuation_json(negative_state)?)?
  state = corpus_record(state, "continuation-negative-seq", false, probe_continuation(cont_negative))
  let cont_bad_hash = fresh_dir(root, "continuation-hash")?
  let bad_task = cont.Task(
    id: "task-a",
    kind: "probe",
    phase: .Ready,
    input_sha256: "zz",
    steps_completed: 0,
    effects: [cont.TaskEffect(key: "effect-1", replay: .Once, input_sha256: ZEROS64)],
  )
  let bad_hash_state = cont.ContinuationState(version: 1, tasks: [bad_task], effects: {}, next_seq: 0)
  (cont_bad_hash / "continuation.json").write(continuation_json(bad_hash_state)?)?
  state = corpus_record(state, "continuation-bad-hash", false, probe_continuation(cont_bad_hash))

  # Owner report.json file.
  let idle_report = op.Report(
    generation: 2, submitted: false, status: "idle", verdict: null, outcome: null, marker_count: 0,
  )
  let report_valid_state = root / "report-valid"
  let report_valid = hm.report_path(report_valid_state, SESSION_ID)
  let _ = write_text(report_valid, op.report_line(idle_report)?)?
  state = corpus_record(state, "report-valid", true, probe_report(report_valid))
  let report_garbage_state = root / "report-garbage"
  let report_garbage = hm.report_path(report_garbage_state, SESSION_ID)
  let _ = write_text(report_garbage, "not json\n")?
  state = corpus_record(state, "report-garbage", false, probe_report(report_garbage))
  let report_truncated_state = root / "report-truncated"
  let report_truncated = hm.report_path(report_truncated_state, SESSION_ID)
  let _ = write_text(report_truncated, "{\"generation\":3")?
  state = corpus_record(state, "report-truncated", false, probe_report(report_truncated))
  let report_status_state = root / "report-status"
  let report_status = hm.report_path(report_status_state, SESSION_ID)
  let _ = write_text(
    report_status,
    "{\"generation\":1,\"submitted\":false,\"status\":\"weird\",\"verdict\":null,\"outcome\":null,\"marker_count\":0}",
  )?
  state = corpus_record(state, "report-wrong-status", false, probe_report(report_status))
  let report_verdict_state = root / "report-verdict"
  let report_verdict = hm.report_path(report_verdict_state, SESSION_ID)
  let _ = write_text(
    report_verdict,
    "{\"generation\":1,\"submitted\":false,\"status\":\"done\",\"verdict\":\"bogus\",\"outcome\":null,\"marker_count\":0}",
  )?
  state = corpus_record(state, "report-bad-verdict", false, probe_report(report_verdict))
  let report_count_state = root / "report-count"
  let report_count = hm.report_path(report_count_state, SESSION_ID)
  let _ = write_text(
    report_count,
    "{\"generation\":1,\"submitted\":false,\"status\":\"done\",\"verdict\":\"completed\",\"outcome\":null,\"marker_count\":-1}",
  )?
  state = corpus_record(state, "report-negative-count", false, probe_report(report_count))

  # N4-B durable session record JSON.
  let record_state = root / "record-valid"
  let expected_digest = op.expected_digest_for(STORE_IDENTITY, SESSION_ID, op.OPERATION)?
  let record = hm.make_session_record(SESSION_ID, "alpha", [1, 2, 3, 4, 5, 6, 7, 8], 1000, 300000, record_state, expected_digest, true)?
  let record_line = hm.session_record_line(record)?
  let record_target = hm.session_record_path(record_state, SESSION_ID)
  let _ = write_text(record_target, record_line)?
  state = corpus_record(state, "session-record-valid", true, probe_session_record(record_target))
  let record_garbage_state = root / "record-garbage"
  let record_garbage = hm.session_record_path(record_garbage_state, SESSION_ID)
  let _ = write_text(record_garbage, "not json\n")?
  state = corpus_record(state, "session-record-garbage", false, probe_session_record(record_garbage))
  let record_truncated_state = root / "record-truncated"
  let record_truncated = hm.session_record_path(record_truncated_state, SESSION_ID)
  let half = record_line.byte_len() / 2
  let _ = write_text(record_truncated, record_line[0..half])?
  state = corpus_record(state, "session-record-truncated", false, probe_session_record(record_truncated))
  let record_phase_state = root / "record-phase"
  let record_phase = hm.session_record_path(record_phase_state, SESSION_ID)
  let bad_phase_line = record_line.replace("\"phase\":\"ready\"", with: "\"phase\":\"weird\"")
  let _ = write_text(record_phase, bad_phase_line)?
  state = corpus_record(state, "session-record-bad-phase", false, probe_session_record(record_phase))

  # Pairing ticket and session token blobs written as files.
  let ticket_file = root / "ticket.bin"
  ticket_file.write(fz.seed_ticket()?)?
  state = corpus_record(state, "ticket-file-valid", true, probe_ticket_file(ticket_file))
  let ticket_garbage_file = root / "ticket-garbage.bin"
  ticket_garbage_file.write("garbage-ticket")?
  state = corpus_record(state, "ticket-file-garbage", false, probe_ticket_file(ticket_garbage_file))
  let ticket_truncated_file = root / "ticket-truncated.bin"
  let ticket_raw = fz.seed_ticket()?
  ticket_truncated_file.write(ticket_raw.slice(0, ticket_raw.len() - 1))?
  state = corpus_record(state, "ticket-file-truncated", false, probe_ticket_file(ticket_truncated_file))
  let token_file = root / "token.bin"
  token_file.write(fz.seed_token()?)?
  state = corpus_record(state, "token-file-valid", true, probe_token_file(token_file))
  let token_bad_file = root / "token-bad.bin"
  let token_raw = fz.seed_token()?
  let bad_token = bytes.with_bytes(token_raw, offset: 0, patch: bytes.from_ints([9])?) ?? token_raw
  token_bad_file.write(bad_token)?
  state = corpus_record(state, "token-file-bad-version", false, probe_token_file(token_bad_file))

  Ok(state)
}

test fuzz_campaign_summary {
  let seeds = parse_seeds(env.get_or("XNET_FUZZ_SEEDS", DEFAULT_SEEDS)?)?
  let rounds = parse_rounds(env.get_or("XNET_FUZZ_ROUNDS", DEFAULT_ROUNDS)?)?
  let report = fz.run_campaign_report(seeds, rounds)
  var ok = 0
  var refused = 0
  for code in range(fz.group_count()) {
    let stat = report.decoders[code]
    assert stat.name == fz.group_name_of(code)
    assert stat.ok + stat.refused == seeds.len() * rounds * fz.group_calls_of(code)
    ok += stat.ok
    refused += stat.refused
    print f"fuzz-decoder name={stat.name} ok={stat.ok} refused={stat.refused} digest={stat.digest}"
  }
  print f"fuzz-campaign seeds={seeds.len()} rounds={rounds} ok={report.ok} refused={report.refused} digest={report.digest}"
  assert ok == report.ok and refused == report.refused
  assert report.ok > 0 and report.refused > 0
  assert report.refused >= seeds.len() * rounds
}

test corruption_corpus_refuses_corrupt_store_inputs { |ctx| {
  let first = run_corpus(fp"{ctx.temp_root}/corpus-a")?
  let second = run_corpus(fp"{ctx.temp_root}/corpus-b")?
  assert first.digest == second.digest and first.ok == second.ok and first.refused == second.refused
  assert first.refused >= 25
  assert first.ok >= 6
  print f"fuzz-corruption cases={first.entries.len()} ok={first.ok} refused={first.refused} digest={first.digest}"
  for entry in first.entries {
    let label = if entry.accepted { "accepted" } else { "refused" }
    print f"fuzz-corruption-case name={entry.name} result={label}"
  }
}}
