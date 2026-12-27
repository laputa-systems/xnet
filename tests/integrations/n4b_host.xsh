##! N4-B host model pure tests: phase codes, state layout paths, session record
##! validation and JSON round trip, report-to-phase mapping and secret absence.

use integrations.n4b.host_model as hm
use integrations.n4b.owner_parse as op

proc identity() -> Str { "0123456789abcdef0123456789abcdef" }

proc session() -> Str { "sess-0123456789abcdef" }

proc expected() -> Result[Str, Error] {
  op.expected_digest_for(identity(), session(), op.OPERATION)
}

proc sample_record() -> Result[hm.SessionRecord, Error] {
  hm.make_session_record(
    session(), "alpha", [1, 2, 3, 5, 14, 15], 1000, 400000, p"/scratch/state", expected()?, false,
  )
}

test phase_codes_and_text {
  assert hm.phase_code(.Ready) == 1
  assert hm.phase_code(.Running) == 2
  assert hm.phase_code(.Done) == 4
  assert hm.phase_of(1) == .Ready
  assert hm.phase_of(2) == .Running
  assert hm.phase_of(4) == .Done
  assert hm.phase_of(3) == null
  assert hm.phase_of(0) == null
  assert hm.phase_text(.Ready) == "ready"
  assert hm.phase_text(.Running) == "running"
  assert hm.phase_text(.Done) == "done"
}

test state_layout_paths {
  let state = p"/scratch/state"
  assert hm.xd_store_path(state).display() == "/scratch/state/n4b/xd/fleet.sqlite"
  assert hm.xd_state_home(state).display() == "/scratch/state/n4b/xd"
  assert hm.store_identity_path(state).display() == "/scratch/state/n4b/xd/store-identity.json"
  assert hm.pairing_state_dir(state).display() == "/scratch/state/n4b/pairing"
  assert hm.tmp_dir(state).display() == "/scratch/state/n4b/tmp"
  assert hm.init_ready_path(state).display() == "/scratch/state/n4b/host/init.ready"
  assert hm.sessions_dir(state).display() == "/scratch/state/n4b/sessions"
  assert hm.session_record_path(state, session()).display() ==
    "/scratch/state/n4b/sessions/sess-0123456789abcdef.json"
  assert hm.host_session_dir(state, session()).display() ==
    "/scratch/state/n4b/host/sess-0123456789abcdef"
  assert hm.marker_dir_path(state, session()).display() ==
    "/scratch/state/n4b/host/sess-0123456789abcdef/markers"
  assert hm.ready_path(state, session()).display() ==
    "/scratch/state/n4b/host/sess-0123456789abcdef/admit.ready"
  assert hm.report_path(state, session()).display() ==
    "/scratch/state/n4b/host/sess-0123456789abcdef/report.json"
}

test session_record_make_validate_and_roundtrip {
  let record = sample_record()?
  assert record.id == session()
  assert record.device == "alpha"
  assert record.ops == [1, 2, 3, 5, 14, 15]
  assert record.issued_ms == 1000 and record.expires_ms == 400000
  assert record.phase == .Ready
  assert record.xd_store == "/scratch/state/n4b/xd/fleet.sqlite"
  assert record.marker_dir == "/scratch/state/n4b/host/sess-0123456789abcdef/markers"
  assert record.marker_name == "marker-sess-0123456789abcdef-session.script"
  assert record.expected_digest == expected()?
  assert record.operation == "session.script"
  assert !record.admitted
  assert hm.validate_session_record(record)? == record

  let line = hm.session_record_line(record)?
  assert line.ends_with("\n")
  assert "\"phase\":\"ready\"" in line
  assert "\"admitted\":false" in line
  assert !("token" in line)
  assert !("continuation" in line)
  assert !op.contains_secret(line, ["ed_seed", "ticket", "pair-", "seed="])
  let parsed = hm.parse_session_record(line)?
  assert parsed == record
}

test session_record_refusals {
  let base = sample_record()?
  var bad = base
  bad.id = "sess-BAD"
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.device = "BAD"
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.ops = []
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.ops = [17]
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.issued_ms = -1
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.expires_ms = 1000
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.operation = "other.op"
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.marker_name = "marker-wrong"
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.expected_digest = "00"
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.xd_store = ""
  assert hm.validate_session_record(bad) is Err(_)
  bad = base
  bad.marker_dir = ""
  assert hm.validate_session_record(bad) is Err(_)

  assert hm.parse_session_record("not json") is Err(_)
  assert hm.parse_session_record("{}") is Err(_)
  let line = hm.session_record_line(base)?
  assert hm.parse_session_record(line.replace("\"phase\":\"ready\"", with: "\"phase\":\"weird\"")) is Err(_)
  assert hm.parse_session_record(line.replace("\"admitted\":false", with: "\"admitted\":\"no\"")) is Err(_)
  assert hm.parse_session_record(line.replace("\"device\":\"alpha\"", with: "\"device\":\"BAD\"")) is Err(_)
}

test report_to_phase_mapping {
  let done = op.Report(
    generation: 2, submitted: true, status: "done", verdict: "completed",
    outcome: {session_id: session(), applied: {digest: expected()?}}, marker_count: 1,
  )
  assert hm.report_completed(done)
  assert hm.phase_after_report(done) == .Done
  assert hm.done_report_refusal(done) == null
  let failed = op.Report(
    generation: 2, submitted: true, status: "done", verdict: "failed",
    outcome: {session_id: session(), reason: "effect rejected"}, marker_count: 0,
  )
  assert !hm.report_completed(failed)
  assert hm.phase_after_report(failed) == .Done
  assert hm.done_report_refusal(failed) == "owner did not complete: status=done verdict=failed"
  let cancelled = op.Report(
    generation: 2, submitted: true, status: "done", verdict: "cancelled",
    outcome: {session_id: session()}, marker_count: 0,
  )
  assert !hm.report_completed(cancelled)
  assert hm.phase_after_report(cancelled) == .Done
  assert hm.done_report_refusal(cancelled) == "owner did not complete: status=done verdict=cancelled"
  let faulted = op.Report(
    generation: 2, submitted: false, status: "done", verdict: "faulted",
    outcome: {reason: "refused"}, marker_count: 0,
  )
  assert !hm.report_completed(faulted)
  assert hm.done_report_refusal(faulted) == "owner did not complete: status=done verdict=faulted"
  let idle = op.Report(
    generation: 2, submitted: false, status: "idle", verdict: null, outcome: null, marker_count: 1,
  )
  assert !hm.report_completed(idle)
  assert hm.phase_after_report(idle) == .Running
  assert hm.done_report_refusal(idle) == "owner did not complete: status=idle verdict=null"
}

test one_session_conflict_message {
  assert hm.session_exists([]) == false
  let record = sample_record()?
  assert hm.session_exists([record])
  assert hm.SESSION_CONFLICT_MESSAGE == "state already has a session"
  assert !("sess-" in hm.SESSION_CONFLICT_MESSAGE)
  assert !(session() in hm.SESSION_CONFLICT_MESSAGE)
  assert !("session-task" in hm.SESSION_CONFLICT_MESSAGE)
}
