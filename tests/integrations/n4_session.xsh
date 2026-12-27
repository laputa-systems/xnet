##! Session state machine tests: lifecycle, files, terminal, continuation and framing.

use bytes
use integrations.n4.admission as adm
use contracts.identity as id
use fs
use hash
use integrations.n4.continuation as cont
use integrations.n4.framing as strm
use integrations.n4.pairing as pairing
use integrations.n4.session as sess
use n4_fixtures as fixtures
use net

proc session_id_for(index: Int) -> Str {
  let digits = "0123456789abcdef"
  var value = index
  var hex = ""
  for _ in range(16) {
    let digit = value % 16
    hex = digits[digit..digit + 1] + hex
    value = value / 16
  }
  "sess-" + hex
}

proc make_token(session_id: Str, device: Str) -> Result[pairing.SessionToken, Error] {
  fixtures.make_token(session_id, device, [1, 2, 3, 4, 5, 6, 7, 8], 1000, 300000)
}

proc create_session(
  state_dir: Path,
  session_id: Str,
  device: Str,
  now_ms: Int = 1000,
) -> Result[sess.SessionFile, Error] {
  let token = make_token(session_id, device)?
  let token_bytes = pairing.encode_token(token)?
  sess.create_session(state_dir, token, token_bytes, now_ms, sess.SESSION_COMMAND)
}

proc require_lease(sfile: sess.SessionFile) -> Result[adm.ExecLease, Error] {
  if let lease = sfile.lease { return Ok(lease) }
  Err(cont.ContinuationError.Malformed(message: "missing lease"))
}

proc require_action(step: cont.NextStep) -> Result[cont.Action, Error] {
  if let action = step.action { return Ok(action) }
  Err(cont.ContinuationError.Malformed(message: "missing action"))
}

proc count_entries(path: Path) -> Result[Int, Error] {
  var count = 0
  for entry in fs.children(path, ordered: true)? {
    let _ = entry
    count += 1
  }
  Ok(count)
}

proc load_sfile(state_dir: Path, session_id: Str) -> Result[sess.SessionFile, Error] {
  if let loaded = sess.load_session_file(state_dir, session_id)? { return Ok(loaded) }
  Err(cont.ContinuationError.Malformed(message: f"missing session {session_id}"))
}

proc make_state_dir(root: Path, name: Str) -> Result[Path, Error] {
  let dir = root / name
  dir.mkdir()?
  dir.chmod(0o700)
  Ok(dir)
}

proc attach_code(state_dir: Path, sfile: sess.SessionFile, now_ms: Int) -> Int {
  match sess.session_attach(state_dir, sfile, now_ms) {
    Ok(_) => 0
    Err(failure) => sess.session_error_code(failure)
  }
}

proc file_get_error_code(result: Result[strm.FileGetResponse, Error]) -> Int {
  match result {
    Ok(_) => 0
    Err(failure) => sess.session_error_code(failure)
  }
}

proc file_put_error_code(result: Result[strm.FilePutResponse, Error]) -> Int {
  match result {
    Ok(_) => 0
    Err(failure) => sess.session_error_code(failure)
  }
}

proc file_list_error_code(result: Result[List[strm.FileEntry], Error]) -> Int {
  match result {
    Ok(_) => 0
    Err(failure) => sess.session_error_code(failure)
  }
}

proc task_by_id(tasks: List[cont.Task], task_id: Str) -> Result[cont.Task, Error] {
  for task in tasks {
    if task.id == task_id { return Ok(task) }
  }
  Err(cont.ContinuationError.Malformed(message: f"missing task {task_id}"))
}

test session_create_list_and_bounds { |ctx| {
  let state_dir = make_state_dir(ctx.temp_root, "state")?
  let session_id = session_id_for(1)
  let sfile = create_session(state_dir, session_id, "client-a")?
  assert sfile.session.id == session_id
  assert sfile.session.device == "client-a"
  assert sfile.session.ops == [1, 2, 3, 4, 5, 6, 7, 8]
  assert sfile.session.phase == .Ready
  assert sfile.session.command == "script"
  assert sfile.session.created_ms == 1000 and sfile.session.expires_ms == 300000
  assert sfile.session.task_id == f"task-{session_id}"
  assert sfile.session.seq == 0
  assert sfile.terminal.term == f"term-{session_id}"
  let record_path = sess.session_record_path(state_dir, session_id)
  assert record_path.kind()? == "file"
  assert record_path.metadata()?.mode % 4096 == 384
  let workdir = sess.session_workdir(state_dir, session_id)
  assert workdir.kind()? == "dir"
  assert workdir.metadata()?.mode % 4096 == 448
  assert workdir.display() == sfile.session.workdir
  let loaded = sess.load_session_file(state_dir, session_id)? ?? sfile
  assert loaded.session.id == session_id
  assert sess.list_sessions(state_dir, "client-a")?.len() == 1
  assert sess.list_sessions(state_dir, "client-b")?.len() == 0
  let duplicate = create_session(state_dir, session_id, "client-a")
  match duplicate {
    Ok(_) => assert false
    Err(failure) => assert sess.session_error_code(failure) == 8
  }
  let second = create_session(state_dir, session_id_for(2), "client-a")?
  assert second.session.id != session_id
  let listed = sess.list_sessions(state_dir, "client-a")?
  assert listed.len() == 2
  assert listed[0].id < listed[1].id
  var index = 3
  while index <= 8 {
    let _ = create_session(state_dir, session_id_for(index), "client-a")?
    index += 1
  }
  assert sess.list_sessions(state_dir, "client-a")?.len() == sess.MAX_SESSIONS_PER_DEVICE
  match create_session(state_dir, session_id_for(9), "client-a") {
    Ok(_) => assert false
    Err(failure) => assert sess.session_error_code(failure) == 7
  }
  assert create_session(state_dir, session_id_for(10), "client-b") is Ok(_)
}}

test session_host_wide_bound { |ctx| {
  let state_dir = make_state_dir(ctx.temp_root, "state")?
  var device_index = 0
  while device_index < 4 {
    var slot = 0
    while slot < 8 {
      let id_number = device_index * 8 + slot
      let state = create_session(state_dir, session_id_for(id_number), f"device-{device_index}")
      let _ = state?
      slot += 1
    }
    device_index += 1
  }
  assert sess.load_all_sessions(state_dir)?.len() == sess.MAX_SESSIONS_TOTAL
  match create_session(state_dir, session_id_for(100), "device-5") {
    Ok(_) => assert false
    Err(failure) => assert sess.session_error_code(failure) == 7
  }
}}

test attach_detach_resume_and_task_once { |ctx| {
  let state_dir = make_state_dir(ctx.temp_root, "state")?
  let session_id = session_id_for(1)
  let created = create_session(state_dir, session_id, "client-a")?
  let attached = sess.session_attach(state_dir, created, 1000)?
  assert attached.session.phase == .Running
  assert attached.session.seq == 1
  let lease = require_lease(attached)?
  assert lease.session_id == session_id
  assert lease.expires_ms <= attached.session.expires_ms
  assert lease.memory_bytes == sess.DEFAULT_SESSION_MEMORY_BYTES
  assert lease.pids == sess.DEFAULT_SESSION_PIDS
  let workdir = fp"{attached.session.workdir}"
  let markers = fs.children(workdir, ordered: true)?
  var marker_count = 0
  for entry in markers {
    if entry.name.starts_with("marker-") { marker_count += 1 }
  }
  assert marker_count == 1
  let store = cont.open(state_dir)?
  let task = task_by_id(store.state.tasks, attached.session.task_id)?
  assert task.phase == .Done
  assert task.steps_completed == 1
  let key = sess.session_effect_key(session_id)
  let status = store.state.effects.get(key)?
  assert status.state == .Applied and status.attempts == 1
  let marker_sha = cont.marker_sha256(workdir, key)?
  assert marker_sha != null
  assert status.result_sha256 == marker_sha
  let reattached = sess.session_attach(state_dir, attached, 1100)?
  assert reattached.session.phase == .Running
  assert count_entries(workdir)? == marker_count
  assert cont.open(state_dir)?.state.effects.get(key)?.attempts == 1
  let detached = sess.session_detach(state_dir, reattached)?
  assert detached.session.phase == .Detached
  assert sess.load_session_file(state_dir, session_id)? != null
  let resumed = sess.session_resume(state_dir, detached, 1200)?
  assert resumed.file.session.phase == .Running
  assert resumed.pending.len() == 0
  assert count_entries(workdir)? == marker_count
  sess.queue_pending(state_dir, session_id, bytes.from_text("pending-one"))?
  sess.queue_pending(state_dir, session_id, bytes.from_text("pending-two"))?
  let resumed_again = sess.session_resume(
    state_dir, load_sfile(state_dir, session_id)?, 1300,
  )?
  assert resumed_again.pending.len() == 2
  assert resumed_again.pending[0].payload == bytes.from_text("pending-one")
  assert resumed_again.pending[1].payload == bytes.from_text("pending-two")
  assert resumed_again.pending[0].seq < resumed_again.pending[1].seq
  let cleared = sess.clear_pending(state_dir, resumed_again.file)?
  assert cleared.pending.len() == 0
  var pending_index = 0
  while pending_index < 32 {
    sess.queue_pending(state_dir, session_id, bytes.from_text("x"))?
    pending_index += 1
  }
  match sess.queue_pending(state_dir, session_id, bytes.from_text("overflow")) {
    Ok(_) => assert false
    Err(failure) => assert sess.session_error_code(failure) == 7
  }
  var ended = sess.load_session_file(state_dir, session_id)? ?? created
  ended.session.phase = .Ended
  sess.save_session_file(state_dir, ended)?
  assert attach_code(state_dir, ended, 1400) == 8
  match sess.session_detach(state_dir, ended) {
    Ok(_) => assert false
    Err(failure) => assert sess.session_error_code(failure) == 8
  }
  match sess.session_resume(state_dir, ended, 1400) {
    Ok(_) => assert false
    Err(failure) => assert sess.session_error_code(failure) == 8
  }
}}

test continuation_doubt_recovery_in_session { |ctx| {
  let state_dir = make_state_dir(ctx.temp_root, "state")?
  let session_id = session_id_for(1)
  let created = create_session(state_dir, session_id, "client-a")?
  let sha = sess.session_task_sha256(session_id)?
  let key = sess.session_effect_key(session_id)
  var store = cont.open(state_dir)?
  store = cont.submit(store, cont.Task(
    id: created.session.task_id, kind: "session", phase: .Ready,
    input_sha256: sha, steps_completed: 0,
    effects: [cont.TaskEffect(key:, replay: .Once, input_sha256: sha)],
  ))?
  let step = cont.next_step(store)?
  let action = require_action(step)?
  let marker_sha = cont.scripted_task(
    fp"{created.session.workdir}", action.effect_key, sess.session_task_payload(session_id),
  )?
  let recovered = sess.session_attach(state_dir, created, 1100)?
  assert recovered.session.phase == .Running
  assert cont.marker_sha256(fp"{created.session.workdir}", key)? == marker_sha
  let after = cont.open(state_dir)?
  let task = task_by_id(after.state.tasks, created.session.task_id)?
  assert task.phase == .Done
  let status = after.state.effects.get(key)?
  assert status.state == .Applied and status.result_sha256 == marker_sha and status.attempts == 1
  var markers = 0
  for entry in fs.children(fp"{created.session.workdir}", ordered: true)? {
    if entry.name.starts_with("marker-") { markers += 1 }
  }
  assert markers == 1

  let second_id = session_id_for(2)
  let second = create_session(state_dir, second_id, "client-a")?
  let second_sha = sess.session_task_sha256(second_id)?
  let second_key = sess.session_effect_key(second_id)
  var second_store = cont.open(state_dir)?
  second_store = cont.submit(second_store, cont.Task(
    id: second.session.task_id, kind: "session", phase: .Ready,
    input_sha256: second_sha, steps_completed: 0,
    effects: [cont.TaskEffect(key: second_key, replay: .Once, input_sha256: second_sha)],
  ))?
  let pending_step = cont.next_step(second_store)?
  assert pending_step.action != null
  let second_recovered = sess.session_attach(state_dir, second, 1200)?
  assert second_recovered.session.phase == .Running
  let second_marker = cont.marker_sha256(fp"{second.session.workdir}", second_key)?
  assert second_marker != null
  let second_after = cont.open(state_dir)?
  let second_status = second_after.state.effects.get(second_key)?
  assert second_status.state == .Applied and second_status.attempts == 2
  var second_markers = 0
  for entry in fs.children(fp"{second.session.workdir}", ordered: true)? {
    if entry.name.starts_with("marker-") { second_markers += 1 }
  }
  assert second_markers == 1
  let _ = sha
}}

test file_operations_and_path_jail { |ctx| {
  let state_dir = make_state_dir(ctx.temp_root, "state")?
  let session_id = session_id_for(1)
  let created = create_session(state_dir, session_id, "client-a")?
  let workdir = fp"{created.session.workdir}"
  assert sess.path_safe("hello.txt")
  assert sess.path_safe("dir/sub/notes.txt")
  assert sess.path_safe("a-b_c.d")
  assert !sess.path_safe("")
  assert !sess.path_safe("/absolute")
  assert !sess.path_safe("../escape")
  assert !sess.path_safe("dir/../escape")
  assert !sess.path_safe("dir//empty")
  assert !sess.path_safe("dir/")
  assert !sess.path_safe(".")
  assert !sess.path_safe("..")
  assert !sess.path_safe("a".repeat(strm.MAX_PATH_BYTES + 1)?)
  let data = bytes.from_text("hello file\n")
  let expected = sess.sha256_bytes(data)?
  let put = sess.file_put(workdir, "hello.txt", expected, data)?
  assert put.sha256 == expected
  assert (workdir / "hello.txt").metadata()?.mode % 4096 == 384
  let got = sess.file_get(workdir, "hello.txt")?
  assert got.data == data and got.sha256 == expected
  let nested = bytes.from_text("nested data")
  let nested_sha = sess.sha256_bytes(nested)?
  let _ = sess.file_put(workdir, "dir/sub/inner.txt", nested_sha, nested)?
  assert sess.file_get(workdir, "dir/sub/inner.txt")?.data == nested
  let listed = sess.file_list(workdir, "")?
  assert listed.len() == 1 and listed[0].name == "hello.txt"
  assert listed[0].size == data.len()
  let nested_list = sess.file_list(workdir, "dir/sub")?
  assert nested_list.len() == 1 and nested_list[0].name == "inner.txt"
  assert file_list_error_code(sess.file_list(workdir, "missing")) == 6
  assert file_list_error_code(sess.file_list(workdir, "hello.txt")) == 6
  assert file_get_error_code(sess.file_get(workdir, "../escape")) == 5
  assert file_get_error_code(sess.file_get(workdir, "/etc/passwd")) == 5
  assert file_get_error_code(sess.file_get(workdir, "missing.txt")) == 6
  assert file_get_error_code(sess.file_get(workdir, "dir")) == 5
  assert file_put_error_code(sess.file_put(workdir, "bad.txt", bytes.zero(32)?, data)) == 8
  assert file_put_error_code(sess.file_put(workdir, "bad.txt", bytes.zero(31)?, data)) == 7
  let link = workdir / "link.txt"
  link.symlink(to: workdir / "hello.txt")?
  assert file_get_error_code(sess.file_get(workdir, "link.txt")) == 5
  assert file_put_error_code(sess.file_put(workdir, "link.txt", expected, data)) == 5
  assert sess.file_list(workdir, "")?.len() == 1
  let big = bytes.zero(strm.MAX_DATA_BYTES + 1)?
  assert file_put_error_code(sess.file_put(workdir, "big.bin", sess.sha256_bytes(big)?, big)) == 7
  let oversized = workdir / "oversized.bin"
  oversized.write(big)?
  assert file_get_error_code(sess.file_get(workdir, "oversized.bin")) == 7
  let max_data = bytes.from_text("bounded")
  let max_sha = sess.sha256_bytes(max_data)?
  assert sess.file_put(workdir, "dir/overwrite.txt", max_sha, bytes.from_text("old")) is Err(_)
  let _ = sess.file_put(workdir, "dir/overwrite.txt", max_sha, max_data)?
  let replaced = bytes.from_text("new")
  let replaced_sha = sess.sha256_bytes(replaced)?
  let _ = sess.file_put(workdir, "dir/overwrite.txt", replaced_sha, replaced)?
  assert sess.file_get(workdir, "dir/overwrite.txt")?.data == replaced
  var temp_leftovers = 0
  for entry in fs.children(workdir / "dir", ordered: true)? {
    if entry.name.starts_with(".") { temp_leftovers += 1 }
  }
  assert temp_leftovers == 0
}}

test terminal_emulator_behavior { |ctx| {
  let state_dir = make_state_dir(ctx.temp_root, "state")?
  let session_id = session_id_for(1)
  let created = create_session(state_dir, session_id, "client-a")?
  let term = created.terminal.term
  assert term == f"term-{session_id}"
  let partial = sess.terminal_input_state(created, term, bytes.from_text("hel"))?
  assert partial.acked_seq == 1 and partial.run_task == false
  assert partial.file.terminal.output.len() == 0
  assert partial.file.terminal.line_buffer == "hel"
  let lines = sess.terminal_input_state(partial.file, term, bytes.from_text("lo\nwo"))?
  assert lines.acked_seq == 2 and lines.run_task == false
  assert lines.file.terminal.output.len() == 1
  assert lines.file.terminal.line_buffer == "wo"
  let second = sess.terminal_input_state(lines.file, term, bytes.from_text("rld\n"))?
  assert second.acked_seq == 3
  assert second.file.terminal.output.len() == 2
  assert second.file.terminal.line_buffer == ""
  let output = sess.terminal_output_state(second.file, term, 0)?
  assert output.chunks.len() == 2 and output.next_seq == 2
  let text = bytes.concat(output.chunks).utf8()?
  assert text == "OUT: hello\nOUT: world\n"
  let after_one = sess.terminal_output_state(second.file, term, 1)?
  assert after_one.chunks.len() == 1 and after_one.next_seq == 2
  assert after_one.chunks[0] == bytes.from_text("OUT: world\n")
  let after_all = sess.terminal_output_state(second.file, term, 2)?
  assert after_all.chunks.len() == 0 and after_all.next_seq == 2
  let crlf = sess.terminal_input_state(second.file, term, bytes.from_text("crlf\r\n"))?
  let crlf_output = sess.terminal_output_state(crlf.file, term, 2)?
  assert crlf_output.chunks[0] == bytes.from_text("OUT: crlf\n")
  let script = sess.terminal_input_state(crlf.file, term, bytes.from_text("script\n"))?
  assert script.run_task == true and script.acked_seq == 5
  let normal = sess.terminal_input_state(script.file, term, bytes.from_text("normal\n"))?
  assert normal.run_task == false
  assert sess.terminal_input_state(normal.file, "term-other", bytes.from_text("x")) is Err(_)
  assert sess.terminal_input_state(normal.file, term, bytes.from_ints([255])?) is Err(_)
  assert sess.terminal_input_state(normal.file, term, bytes.zero(strm.MAX_TERMINAL_INPUT_BYTES + 1)?) is Err(_)
  let resized = sess.terminal_resize_state(normal.file, term, 40, 100)?
  assert resized.terminal.rows == 40 and resized.terminal.cols == 100
  assert sess.terminal_resize_state(normal.file, term, 0, 100) is Err(_)
  assert sess.terminal_resize_state(normal.file, term, 24, 0) is Err(_)
  assert sess.terminal_resize_state(normal.file, "term-other", 24, 80) is Err(_)
  let buffer_full = sess.terminal_input_state(
    resized, term, bytes.from_text("a".repeat(strm.MAX_TERMINAL_INPUT_BYTES)?),
  )?
  assert buffer_full.file.terminal.line_buffer.byte_len() == strm.MAX_TERMINAL_INPUT_BYTES
  assert sess.terminal_input_state(buffer_full.file, term, bytes.from_text("b")) is Err(_)

  var history_file = created
  var index = 0
  while index < 260 {
    let step = sess.terminal_input_state(history_file, term, bytes.from_text("x\n"))?
    history_file = step.file
    index += 1
  }
  assert history_file.terminal.last_seq == 260
  assert history_file.terminal.output.len() == sess.MAX_TERMINAL_HISTORY_CHUNKS
  assert history_file.terminal.output[0].seq > 1

  var big_line = "a".repeat(3000)?
  var wide = created
  var line_index = 0
  while line_index < 3 {
    let step = sess.terminal_input_state(wide, term, bytes.from_text(big_line + "\n"))?
    wide = step.file
    line_index += 1
  }
  let bounded = sess.terminal_output_state(wide, term, 0)?
  assert bounded.chunks.len() == 2
  assert bounded.next_seq == 2
  let rest = sess.terminal_output_state(wide, term, bounded.next_seq)?
  assert rest.chunks.len() == 1 and rest.next_seq == 3
  let _ = state_dir
  let _ = big_line
}}

test client_state_and_record_validation { |ctx| {
  let state_dir = make_state_dir(ctx.temp_root, "state")?
  let token = fixtures.token()?
  let token_bytes = fixtures.token_bytes()?
  let state = sess.ClientState(
    device: "client-a", session_id: fixtures.session_id(),
    token_b64: token_bytes.base64(), ticket_id: fixtures.ticket_id(),
  )
  assert sess.load_client_state(state_dir)? == null
  sess.save_client_state(state_dir, state)?
  let path = state_dir / "client-state.json"
  assert path.metadata()?.mode % 4096 == 384
  let loaded = sess.load_client_state(state_dir)?
  assert loaded != null
  assert loaded.device == "client-a" and loaded.session_id == fixtures.session_id()
  assert loaded.token_b64 == token_bytes.base64()
  let bad_state = sess.ClientState(
    device: "client-a", session_id: session_id_for(9),
    token_b64: token_bytes.base64(), ticket_id: fixtures.ticket_id(),
  )
  assert sess.save_client_state(state_dir, bad_state) is Err(_)
  path.write("{broken")?
  assert sess.load_client_state(state_dir) is Err(_)

  let created = sess.new_session_file(
    fixtures.session_id(), "client-a", token.ops, sess.SESSION_COMMAND,
    "/tmp/work", 1000, 300000, token_bytes,
  )
  assert sess.validate_session_file(created) is Ok(_)
  let wrong_token = sess.new_session_file(
    session_id_for(1), "client-a", token.ops, sess.SESSION_COMMAND,
    "/tmp/work", 1000, 300000, token_bytes,
  )
  assert sess.validate_session_file(wrong_token) is Err(_)
  let wrong_ops = sess.new_session_file(
    fixtures.session_id(), "client-a", [1, 2], sess.SESSION_COMMAND,
    "/tmp/work", 1000, 300000, token_bytes,
  )
  assert sess.validate_session_file(wrong_ops) is Err(_)
  let wrong_expiry = sess.new_session_file(
    fixtures.session_id(), "client-a", token.ops, sess.SESSION_COMMAND,
    "/tmp/work", 1000, 400000, token_bytes,
  )
  assert sess.validate_session_file(wrong_expiry) is Err(_)
  var bad_terminal = created
  bad_terminal.terminal.term = "term-other"
  assert sess.validate_session_file(bad_terminal) is Err(_)
  var bad_seq = created
  bad_seq.terminal.output = [sess.TerminalChunk(seq: 5, data_b64: bytes.from_text("x").base64())]
  bad_seq.terminal.last_seq = 1
  assert sess.validate_session_file(bad_seq) is Err(_)
  var bad_lease = created
  bad_lease.lease = adm.ExecLease(
    lease_id: "lease-x", session_id: session_id_for(2), class: .Agent, name: "x",
    memory_bytes: 1, pids: 1, admitted_ms: 1000, expires_ms: 300000,
  )
  assert sess.validate_session_file(bad_lease) is Err(_)
}}

test tcp_loopback_framing {
  let ping_payload = strm.encode_ping(strm.PingPayload(nonce: bytes.zero(32)?))?
  let frame = strm.encode_frame(.Ping, 9, ping_payload)?
  let wire = sess.encode_tcp_frame(frame)?
  assert sess.tcp_frame_length(wire.slice(0, 4))? == frame.len()
  assert sess.encode_tcp_frame(bytes.zero(strm.HEADER_BYTES - 1)?) is Err(_)
  assert sess.encode_tcp_frame(bytes.zero(strm.MAX_FRAME_BYTES + 1)?) is Err(_)
  assert sess.tcp_frame_length(bytes.zero(3)?) is Err(_)
  assert sess.tcp_frame_length(bytes.pack_be(0, 4)?) is Err(_)
  assert sess.tcp_frame_length(bytes.pack_be(strm.MAX_FRAME_BYTES + 1, 4)?) is Err(_)

  let listener = net.listen("127.0.0.1", 0)?
  defer { let _ = listener.close() }
  let client = net.connect("127.0.0.1", listener.port, timeout: 2s)?
  defer { let _ = client.close() }
  let server = listener.accept(timeout: 2s)?
  defer { let _ = server.close() }
  sess.send_tcp_frame(client, frame, 2s)?
  let received = sess.recv_tcp_frame(server, 2s)?
  assert received == frame
  sess.send_tcp_frame(server, frame, 2s)?
  assert sess.recv_tcp_frame(client, 2s)? == frame
  let oversized = bytes.pack_be(strm.MAX_FRAME_BYTES + 1, 4)?
  let _ = server.send(oversized, timeout: 2s)?
  match sess.recv_tcp_frame(client, 2s) {
    Ok(_) => assert false
    Err(failure) => assert sess.session_error_code(failure) == 7
  }
  server.close()?
  match sess.recv_tcp_frame(client, 200ms) {
    Ok(_) => assert false
    Err(_) => assert true
  }
}
