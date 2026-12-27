##! Pure N4-B owner helper tests: marker naming, effect-key and digest
##! derivation, task input/report/identity validation, and secret scanning.

use integrations.n4b.owner_parse as op
use json

proc identity() -> Str { "0123456789abcdef0123456789abcdef" }

proc session() -> Str { "sess-0123456789abcdef" }

proc marker_name() -> Str { "marker-sess-0123456789abcdef-session.script" }

proc expected_key() -> Str {
  "0123456789abcdef0123456789abcdef/session-task#1.61e53e13fb528d3e67fb2e5c860bcf4ba8f96405c0b05417acc6aeb46bbcd2df"
}

test marker_names_and_contents {
  assert op.OPERATION == "session.script"
  assert op.KIND == "xnet.session"
  assert op.VERSION == 1
  assert op.ROOT_NAME == "session-task"
  assert op.EFFECT_NUMBER == 1
  assert op.MAX_ITERATIONS == 32
  assert op.marker_name_for(session(), op.OPERATION)? == marker_name()
  assert op.marker_name_for("sess-0123456789abcdef", "session.script")? == marker_name()
  assert op.marker_name_for("sess-BAD", op.OPERATION) is Err(_)
  assert op.marker_name_for(session(), "bad operation") is Err(_)
  assert op.valid_session_id(session())
  assert !op.valid_session_id("sess-0123456789abcde")
  assert !op.valid_session_id("sess-0123456789ABCDEF")
  assert op.valid_hex64("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
  assert !op.valid_hex64("0123456789abcdef")
  assert op.valid_identity(identity())
  assert !op.valid_identity("0123456789abcdef")
  let definition = "identity/session-task#1.digest"
  assert op.marker_content(definition, session(), op.OPERATION) ==
    "identity/session-task#1.digest|sess-0123456789abcdef|session.script\n"
}

test payload_and_effect_key {
  assert op.payload_json(session(), marker_name())? ==
    "{\"marker_name\":\"marker-sess-0123456789abcdef-session.script\",\"session_id\":\"sess-0123456789abcdef\"}"
  let payload = op.payload_json(session(), marker_name())?
  assert op.sha256_hex(payload)? == op.sha256_hex(payload)?
  let key = op.first_effect_key(identity(), session(), marker_name(), op.OPERATION)?
  assert key == expected_key()
  assert op.first_effect_key("bad", session(), marker_name(), op.OPERATION) is Err(_)
  assert op.first_effect_key(identity(), session(), "marker-wrong", op.OPERATION) is Err(_)
  assert op.expected_digest_for(identity(), session(), op.OPERATION)? ==
    op.expected_marker_digest(key, session(), op.OPERATION)?
  assert op.expected_digest_for(identity(), session(), op.OPERATION)? ==
    "d32d74494fcb2e850f0bd4357777097d709cea461d0c5923903dcd5a0bb76448"
}

test input_validation {
  let draft = op.SessionInput(
    session_id: session(),
    marker_name: marker_name(),
    expected_digest: "00",
    operation: op.OPERATION,
  )
  assert op.parse_input(draft) is Err(_)
  let good = op.SessionInput(
    session_id: session(),
    marker_name: marker_name(),
    expected_digest: op.expected_digest_for(identity(), session(), op.OPERATION)?,
    operation: op.OPERATION,
  )
  assert op.parse_input(good)? == good
  let wrong_name = op.SessionInput(
    session_id: session(),
    marker_name: "marker-other",
    expected_digest: good.expected_digest,
    operation: op.OPERATION,
  )
  assert op.parse_input(wrong_name) is Err(_)
  let wrong_session = op.SessionInput(
    session_id: "sess-BAD",
    marker_name: marker_name(),
    expected_digest: good.expected_digest,
    operation: op.OPERATION,
  )
  assert op.parse_input(wrong_session) is Err(_)
  assert op.parse_input(json.decode("{\"session_id\":\"sess-0123456789abcdef\"}")?) is Err(_)
}

test report_parsing {
  let report = op.Report(
    generation: 3,
    submitted: true,
    status: "done",
    verdict: "completed",
    outcome: {session_id: session(), marker_digest: "abc"},
    marker_count: 1,
  )
  let line = op.report_line(report)?
  assert line.ends_with("\n")
  let parsed = op.parse_report(line)?
  assert parsed == report
  let idle = op.Report(
    generation: 2, submitted: false, status: "idle", verdict: null, outcome: null, marker_count: 0,
  )
  assert op.parse_report(op.report_line(idle)?)? == idle
  assert op.parse_report("not json") is Err(_)
  assert op.parse_report("{}") is Err(_)
  assert op.parse_report(
    "{\"generation\":1,\"submitted\":false,\"status\":\"weird\",\"verdict\":null,\"outcome\":null,\"marker_count\":0}",
  ) is Err(_)
  assert op.parse_report(
    "{\"generation\":1,\"submitted\":false,\"status\":\"done\",\"verdict\":\"bogus\",\"outcome\":null,\"marker_count\":0}",
  ) is Err(_)
  assert op.parse_report(
    "{\"generation\":1,\"submitted\":false,\"status\":\"done\",\"verdict\":\"completed\",\"outcome\":null,\"marker_count\":-1}",
  ) is Err(_)
}

test finish_decisions {
  assert op.finish_for(op.Fresh, []) is op.Perform
  assert op.finish_for(op.Other, []) is op.Perform
  assert op.finish_for(op.SettledApplied, [op.Applied]) is op.Complete
  assert op.finish_for(op.SettledApplied, [op.Pending, op.Applied]) is op.Complete
  assert op.finish_for(op.Fresh, [op.Applied]) is op.Complete
  assert op.finish_for(op.SettledRejected, [op.Rejected]) is op.Fail("effect rejected")
  assert op.finish_for(op.SettledApplied, [op.Rejected]) is op.Fail("effect rejected")
  assert op.finish_for(op.Other, [op.Rejected]) is op.Fail("effect rejected")
  assert op.finish_for(op.SettledNotApplied, [op.NotApplied]) is op.Fail("effect not applied")
  assert op.finish_for(op.SettledApplied, [op.NotApplied]) is op.Fail("effect not applied")
  assert op.finish_for(op.Other, [op.NotApplied]) is op.Fail("effect not applied")
  assert op.finish_for(op.SettledDoubt, [op.Doubt]) is op.FailClosed("effect outcome in doubt")
  assert op.finish_for(op.SettledApplied, [op.Doubt]) is op.FailClosed("effect outcome in doubt")
  assert op.finish_for(op.SettledApplied, [op.Unknown]) is op.FailClosed("effect outcome unknown")
  assert op.finish_for(op.SettledApplied, [op.Pending]) is op.FailClosed("effect pending")
  assert op.finish_for(op.SettledApplied, []) is op.FailClosed("effect missing")
  assert op.finish_for(op.Fresh, []) is op.Perform
  assert !("sess-" in op.ROOT_CONFLICT_MESSAGE)
  assert "session-task" in op.ROOT_CONFLICT_MESSAGE
  let value = op.FinishValue(session_id: session(), applied: {resolved: "by-operator"})
  assert "" != (json.encode(value)? )
  let failed = op.FailedFinishValue(session_id: session(), reason: "effect rejected")
  assert failed.reason == "effect rejected"
}

test store_identity_and_secrets {
  let identity_line = "{\"generation\":4,\"identity\":\"0123456789abcdef0123456789abcdef\"}"
  let parsed = op.parse_store_identity(identity_line)?
  assert parsed.generation == 4
  assert parsed.identity == identity()
  assert op.parse_store_identity("{\"generation\":1,\"identity\":\"bad\"}") is Err(_)
  assert op.parse_store_identity("{}") is Err(_)
  let text = "{\"marker\":\"marker-sess-0123456789abcdef-session.script\"}"
  assert op.contains_secret(text, ["sess-0123456789abcdef", "absent"])
  assert !op.contains_secret(text, ["absent", ""])
  assert op.secret_hit_count(text, ["sess-0123456789abcdef", "0123456789abcdef", ""]) == 2
}
