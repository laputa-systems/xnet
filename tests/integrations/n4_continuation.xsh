##! Durable continuation store tests: recovery, settle, dedupe and bounds.

use bytes
use fs
use hash
use integrations.n4.continuation as cont

proc sha_hex(letter: Str) -> Result[Str, Error] {
  Ok(letter.repeat(64)?)
}

proc single_task(
  id: Str,
  kind: Str,
  effect_key: Str,
  replay: cont.Replay,
  input_sha256: Str,
) -> cont.Task {
  cont.Task(
    id:, kind:, phase: .Ready, input_sha256:, steps_completed: 0,
    effects: [cont.TaskEffect(key: effect_key, replay:, input_sha256:)],
  )
}

proc submit_code(state: cont.ContinuationState, task: cont.Task) -> Int {
  match cont.submit_task(state, task) {
    Ok(_) => 0
    Err(failure) => cont.continuation_error_code(failure)
  }
}

proc require_action(step: cont.NextStep) -> Result[cont.Action, Error] {
  if let action = step.action { return Ok(action) }
  Err(cont.ContinuationError.Malformed(message: "expected action"))
}

proc next_code(store: cont.Continuation) -> Int {
  match cont.next_step(store) {
    Ok(_) => 0
    Err(failure) => cont.continuation_error_code(failure)
  }
}

proc settle_code(store: cont.Continuation, key: Str, outcome: cont.EffectState) -> Int {
  match cont.settle(store, key, outcome) {
    Ok(_) => 0
    Err(failure) => cont.continuation_error_code(failure)
  }
}

test pure_state_validation_and_submit {
  let state = cont.empty_state()
  assert cont.validate_state(state) is Ok(_)
  assert cont.recover_state(state) is Ok(_)
  let sha = sha_hex("a")?
  let task = single_task("task-1", "session", "effect-1", .Once, sha)
  let submitted = cont.submit_task(state, task)?
  assert submitted.tasks.len() == 1
  assert submitted.tasks[0].phase == .Ready
  assert submitted.next_seq == 1
  assert submit_code(submitted, task) == 8
  assert submit_code(state, cont.Task(
    id: "task-1", kind: "session", phase: .Performing, input_sha256: sha, steps_completed: 0,
    effects: [cont.TaskEffect(key: "effect-1", replay: .Once, input_sha256: sha)],
  )) == 8
  assert submit_code(state, cont.Task(
    id: "task-2", kind: "session", phase: .Ready, input_sha256: sha, steps_completed: 0,
    effects: [],
  )) == 7
  assert submit_code(state, cont.Task(
    id: "BAD", kind: "session", phase: .Ready, input_sha256: sha, steps_completed: 0,
    effects: [cont.TaskEffect(key: "effect-1", replay: .Once, input_sha256: sha)],
  )) == 5
  assert submit_code(state, cont.Task(
    id: "task-2", kind: "session", phase: .Ready, input_sha256: "short", steps_completed: 0,
    effects: [cont.TaskEffect(key: "effect-1", replay: .Once, input_sha256: sha)],
  )) == 5
  assert submit_code(state, cont.Task(
    id: "task-2", kind: "session", phase: .Ready, input_sha256: sha, steps_completed: 0,
    effects: [
      cont.TaskEffect(key: "effect-1", replay: .Once, input_sha256: sha),
      cont.TaskEffect(key: "effect-1", replay: .Once, input_sha256: sha),
    ],
  )) == 8
  let long_key = "k".repeat(129)?
  assert submit_code(state, cont.Task(
    id: "task-2", kind: "session", phase: .Ready, input_sha256: sha, steps_completed: 0,
    effects: [cont.TaskEffect(key: long_key, replay: .Once, input_sha256: sha)],
  )) == 5
  var many_effects: List[cont.TaskEffect] = []
  for index in range(33) {
    many_effects += [cont.TaskEffect(key: f"effect-{index}", replay: .Once, input_sha256: sha)]
  }
  assert submit_code(state, cont.Task(
    id: "task-many", kind: "session", phase: .Ready, input_sha256: sha, steps_completed: 0,
    effects: many_effects,
  )) == 7
  let wrong_version = cont.ContinuationState(
    version: 2, tasks: [], effects: {}, next_seq: 0,
  )
  assert cont.validate_state(wrong_version) is Err(_)
  assert cont.validate_state(cont.ContinuationState(
    version: 1, tasks: [], effects: {}, next_seq: -1,
  )) is Err(_)

  var full_tasks = cont.empty_state()
  var index = 0
  while index < cont.MAX_TASKS {
    let next_task = single_task(f"task-{index}", "session", f"effect-{index}", .Once, sha)
    full_tasks = cont.submit_task(full_tasks, next_task)?
    index += 1
  }
  assert full_tasks.tasks.len() == cont.MAX_TASKS
  assert submit_code(full_tasks, single_task("task-overflow", "session", "effect-x", .Once, sha)) == 7

  var effects: Map[cont.EffectStatus] = {}
  var effect_index = 0
  while effect_index < cont.MAX_EFFECTS + 1 {
    effects[f"effect-{effect_index}"] = cont.EffectStatus(
      state: .Doubt, attempts: 1, replay: .Once, result_sha256: "", input_sha256: sha,
    )
    effect_index += 1
  }
  assert cont.validate_state(cont.ContinuationState(
    version: 1, tasks: [], effects:, next_seq: 0,
  )) is Err(_)
}

test durable_crash_recovery_and_settle { |ctx| {
  let dir = fp"{ctx.temp_root}/state"
  dir.mkdir()?
  let sha_a = sha_hex("a")?
  let sha_b = sha_hex("b")?
  let opened = cont.open(dir)?
  assert opened.state.tasks.len() == 0
  let task = single_task("task-1", "session", "effect-1", .Once, sha_a)
  var store = cont.submit(opened, task)?
  let state_file = dir / "continuation.json"
  assert state_file.kind()? == "file"
  assert state_file.metadata()?.mode % 4096 == 384
  let first = cont.next_step(store)?
  let action = require_action(first)?
  store = first.store
  assert action.task_id == "task-1" and action.task_kind == "session"
  assert action.effect_index == 0 and action.effect_key == "effect-1"
  assert action.replay == .Once and action.input_sha256 == sha_a
  let pending = store.state.effects.get("effect-1")?
  assert pending.state == .Pending and pending.attempts == 1
  assert pending.result_sha256 == cont.expected_marker_sha256("effect-1", sha_a)?
  assert next_code(store) == 10
  let reopened = cont.open(dir)?
  assert reopened.state.effects.get("effect-1")?.state == .Doubt
  assert next_code(reopened) == 10
  let settled = cont.settle(reopened, "effect-1", .Applied, sha_b)?
  let applied = settled.state.effects.get("effect-1")?
  assert applied.state == .Applied and applied.result_sha256 == sha_b and applied.attempts == 1
  let committed = cont.commit(settled, action)?
  assert committed.state.tasks[0].phase == .Done
  assert committed.state.tasks[0].steps_completed == 1
  let after = cont.next_step(committed)?
  assert after.action == null
  let reloaded = cont.open(dir)?
  assert reloaded.state.tasks[0].phase == .Done
  assert reloaded.state.effects.get("effect-1")?.state == .Applied
  assert cont.next_step(reloaded)?.action == null
  assert settle_code(reloaded, "missing", .Applied) == 5
  assert settle_code(reloaded, "effect-1", .Pending) == 5
  assert settle_code(reloaded, "effect-1", .Applied) == 8
  assert settle_code(reloaded, "effect-1", .Rejected) == 8
  assert settle_code(reloaded, "effect-1", .NotApplied) == 8
  assert settle_code(reloaded, "effect-1", .Doubt) == 8
}}

test outcomes_retry_reject_and_doubt { |ctx| {
  let sha_a = sha_hex("a")?
  let sha_b = sha_hex("b")?
  let retry_dir = fp"{ctx.temp_root}/retry"
  retry_dir.mkdir()?
  var store = cont.open(retry_dir)?
  store = cont.submit(store, single_task("task-1", "session", "effect-1", .Once, sha_a))?
  let first = cont.next_step(store)?
  let action = require_action(first)?
  store = first.store
  assert store.state.effects.get("effect-1")?.attempts == 1
  store = cont.settle(store, "effect-1", .NotApplied, "")?
  assert store.state.effects.get("effect-1")?.state == .NotApplied
  let second = cont.next_step(store)?
  let action2 = require_action(second)?
  store = second.store
  assert action2.effect_key == "effect-1"
  assert store.state.effects.get("effect-1")?.state == .Pending
  assert store.state.effects.get("effect-1")?.attempts == 2
  store = cont.settle(store, "effect-1", .Rejected, "")?
  assert store.state.effects.get("effect-1")?.state == .Rejected
  assert next_code(store) == 8
  let _ = action

  let doubt_dir = fp"{ctx.temp_root}/doubt"
  doubt_dir.mkdir()?
  var doubt_store = cont.open(doubt_dir)?
  doubt_store = cont.submit(
    doubt_store, single_task("task-1", "session", "effect-1", .Once, sha_a),
  )?
  let first_doubt = cont.next_step(doubt_store)?
  let doubt_action = require_action(first_doubt)?
  doubt_store = first_doubt.store
  doubt_store = cont.settle(doubt_store, "effect-1", .Doubt, "")?
  assert doubt_store.state.effects.get("effect-1")?.state == .Doubt
  assert next_code(doubt_store) == 10
  doubt_store = cont.settle(doubt_store, "effect-1", .Applied, sha_b)?
  let resolved = cont.next_step(doubt_store)?
  assert resolved.action == null
  assert resolved.store.state.tasks[0].phase == .Done
  let committed = cont.commit(doubt_store, doubt_action)?
  assert committed.state.tasks[0].phase == .Done
  let _ = committed
}}

test replay_kinds_keyed_once_and_repeatable { |ctx| {
  let dir = fp"{ctx.temp_root}/dedupe"
  dir.mkdir()?
  let sha_a = sha_hex("a")?
  let sha_b = sha_hex("b")?
  var store = cont.open(dir)?
  store = cont.submit(store, single_task("task-1", "session", "shared", .Keyed, sha_a))?
  let step = cont.next_step(store)?
  let action = require_action(step)?
  store = step.store
  store = cont.settle(store, "shared", .Applied, sha_b)?
  store = cont.commit(store, action)?
  assert store.state.tasks[0].phase == .Done

  var same_input = cont.submit_task(
    store.state, single_task("task-2", "session", "shared", .Keyed, sha_a),
  )?
  store = cont.Continuation(dir: dir, state: same_input)
  let skipped = cont.next_step(store)?
  assert skipped.action == null
  store = skipped.store
  assert store.state.tasks[1].phase == .Done
  assert store.state.effects.get("shared")?.attempts == 1
  let conflict = cont.submit(
    cont.Continuation(dir: dir, state: store.state),
    single_task("task-4", "session", "shared", .Keyed, sha_b),
  )
  match conflict {
    Ok(_) => assert false
    Err(failure) => assert cont.continuation_error_code(failure) == 8
  }
  let once_input = cont.submit_task(
    store.state, single_task("task-5", "session", "shared", .Once, sha_a),
  )?
  let once_store = cont.Continuation(dir: dir, state: once_input)
  let once_next = cont.next_step(once_store)?
  assert once_next.action == null
  let once_conflict = cont.submit_task(
    once_store.state, single_task("task-6", "session", "shared", .Once, sha_b),
  )
  assert once_conflict is Err(_)
  var repeat_state = cont.submit_task(
    once_store.state, single_task("task-7", "session", "repeat", .Repeatable, sha_a),
  )?
  var repeat_store = cont.Continuation(dir: dir, state: repeat_state)
  let first_repeat = cont.next_step(repeat_store)?
  let first_action = require_action(first_repeat)?
  repeat_store = first_repeat.store
  repeat_store = cont.settle(repeat_store, "repeat", .Applied, sha_b)?
  repeat_store = cont.commit(repeat_store, first_action)?
  let repeat_second_state = cont.submit_task(
    repeat_store.state, single_task("task-8", "session", "repeat", .Repeatable, sha_a),
  )?
  repeat_store = cont.Continuation(dir: dir, state: repeat_second_state)
  let second_repeat = cont.next_step(repeat_store)?
  let second_action = require_action(second_repeat)?
  repeat_store = second_repeat.store
  assert second_action.effect_key == "repeat"
  assert repeat_store.state.effects.get("repeat")?.attempts == 2
  repeat_store = cont.settle(repeat_store, "repeat", .Applied, sha_b)?
  repeat_store = cont.commit(repeat_store, second_action)?
  assert repeat_store.state.effects.get("repeat")?.attempts == 2
  repeat_state = repeat_store.state
  let _ = repeat_state
}}
test scripted_task_writes_one_marker { |ctx| {
  let state_dir = fp"{ctx.temp_root}/state"
  state_dir.mkdir()?
  state_dir.chmod(0o700)
  let session_id = "sess-0123456789abcdef"
  let effect_key = "sess-0123456789abcdef-effect"
  let input_sha = sha_hex("a")?
  let expected = cont.expected_marker_sha256(effect_key, input_sha)?
  let content = cont.marker_content_text(effect_key, input_sha)?
  assert content == f"{effect_key}|{input_sha}|{cont.derived_result_sha256(effect_key, input_sha)?}\n"
  let dir = cont.marker_dir(state_dir, session_id)?
  assert dir.display() == fp"{state_dir}/host/{session_id}/markers".display()
  assert cont.scripted_task(state_dir, session_id, effect_key, input_sha)? == expected
  assert dir.kind()? == "dir"
  assert dir.metadata()?.mode % 4096 == 448
  let marker = cont.marker_path(state_dir, session_id, effect_key)?
  assert marker.display() == fp"{dir}/marker-{effect_key}".display()
  assert marker.kind()? == "file"
  assert marker.metadata()?.mode % 4096 == 384
  assert marker.read_text()? == content
  assert cont.marker_sha256(state_dir, session_id, effect_key)? == expected
  assert cont.marker_matches(state_dir, session_id, effect_key, input_sha, expected)?
  assert !(cont.marker_matches(state_dir, session_id, effect_key, sha_hex("b")?, expected)?)
  assert !(cont.marker_matches(state_dir, session_id, effect_key, input_sha, sha_hex("c")?)?)
  assert cont.marker_sha256(state_dir, session_id, "other-effect")? == null
  assert cont.scripted_task(state_dir, session_id, effect_key, input_sha)? == expected
  var markers = 0
  for entry in fs.children(dir, ordered: true)? {
    if entry.name.starts_with("marker-") { markers += 1 }
  }
  assert markers == 1
  let workdir = fp"{ctx.temp_root}/workdir"
  workdir.mkdir()?
  workdir.chmod(0o700)?
  (workdir / f"marker-{effect_key}").write("pre-planted-in-workdir")?
  assert cont.marker_matches(state_dir, session_id, effect_key, input_sha, expected)?
  assert cont.scripted_task(state_dir, session_id, "../escape", input_sha) is Err(_)
  assert cont.marker_dir(state_dir, "../escape") is Err(_)
  let fresh_file = fp"{ctx.temp_root}/not-a-dir"
  fresh_file.write("x")?
  assert cont.scripted_task(fresh_file, "sess-1111111111111111", effect_key, input_sha) is Err(_)
  assert cont.marker_sha256(state_dir, session_id, "../bad") is Err(_)
  assert cont.marker_matches(state_dir, session_id, "missing-effect", input_sha, expected)? == false
  marker.write("wrong-content")?
  assert !(cont.marker_matches(state_dir, session_id, effect_key, input_sha, expected)?)
  assert cont.marker_sha256(state_dir, session_id, effect_key)? != expected
  assert cont.remove_markers(state_dir, session_id) is Ok(_)
  assert dir.kind()? == null
  let _ = workdir
}}

test settle_transition_guards { |ctx| {
  let dir = fp"{ctx.temp_root}/state"
  dir.mkdir()?
  dir.chmod(0o700)
  let sha_a = sha_hex("a")?
  let sha_b = sha_hex("b")?
  var store = cont.open(dir)?
  store = cont.submit(store, single_task("task-1", "session", "effect-1", .Once, sha_a))?
  let step = cont.next_step(store)?
  let action = require_action(step)?
  store = step.store
  store = cont.settle(store, "effect-1", .NotApplied, "")?
  assert store.state.effects.get("effect-1")?.state == .NotApplied
  assert settle_code(store, "effect-1", .Rejected) == 8
  store = cont.settle(store, "effect-1", .Doubt, "")?
  assert store.state.effects.get("effect-1")?.state == .Doubt
  store = cont.settle(store, "effect-1", .Applied, sha_b)?
  assert settle_code(store, "effect-1", .Applied) == 8
  assert settle_code(store, "effect-1", .Rejected) == 8
  assert settle_code(store, "effect-1", .NotApplied) == 8
  assert settle_code(store, "effect-1", .Doubt) == 8
  store = cont.commit(store, action)?
  assert store.state.tasks[0].phase == .Done

  let rejected_dir = fp"{ctx.temp_root}/rejected"
  rejected_dir.mkdir()?
  rejected_dir.chmod(0o700)
  var rejected_store = cont.open(rejected_dir)?
  rejected_store = cont.submit(
    rejected_store, single_task("task-1", "session", "effect-r", .Once, sha_a),
  )?
  let rejected_step = cont.next_step(rejected_store)?
  let _ = require_action(rejected_step)?
  rejected_store = rejected_step.store
  rejected_store = cont.settle(rejected_store, "effect-r", .Rejected, "")?
  assert rejected_store.state.effects.get("effect-r")?.state == .Rejected
  assert settle_code(rejected_store, "effect-r", .Applied) == 8
  assert settle_code(rejected_store, "effect-r", .Doubt) == 8
  assert settle_code(rejected_store, "effect-r", .Rejected) == 8
  let short_dir = fp"{ctx.temp_root}/short"
  short_dir.mkdir()?
  short_dir.chmod(0o700)
  var short_store = cont.open(short_dir)?
  short_store = cont.submit(short_store, single_task("task-1", "session", "effect-s", .Once, sha_a))?
  let short_step = cont.next_step(short_store)?
  let _ = require_action(short_step)?
  short_store = short_step.store
  match cont.settle(short_store, "effect-s", .Applied, "short") {
    Ok(_) => assert false
    Err(failure) => assert cont.continuation_error_code(failure) == 5
  }
}}

test doubt_scoped_per_task { |ctx| {
  let dir = fp"{ctx.temp_root}/state"
  dir.mkdir()?
  dir.chmod(0o700)
  let sha_a = sha_hex("a")?
  var store = cont.open(dir)?
  store = cont.submit(store, single_task("task-a", "session", "effect-a", .Once, sha_a))?
  store = cont.submit(store, single_task("task-b", "session", "effect-b", .Once, sha_a))?
  let first = cont.next_step(store)?
  let action_a = require_action(first)?
  store = first.store
  assert action_a.task_id == "task-a"
  store = cont.recover(store)?
  assert store.state.effects.get("effect-a")?.state == .Doubt
  let blocked = cont.next_step(store)?
  let action_b = require_action(blocked)?
  assert action_b.task_id == "task-b"
  store = blocked.store
  store = cont.settle(store, "effect-a", .Applied, sha_a)?
  store = cont.settle(store, "effect-b", .Applied, sha_a)?
  store = cont.commit(store, action_b)?
  assert store.state.tasks[1].phase == .Done
  let after = cont.next_step(store)?
  assert after.action == null
  assert after.store.state.tasks[0].phase == .Done
  let mismatched = cont.submit(
    cont.Continuation(dir: dir, state: after.store.state),
    single_task("task-c", "session", "effect-b", .Once, sha_hex("b")?),
  )
  assert mismatched is Err(_)

  let single_dir = fp"{ctx.temp_root}/single"
  single_dir.mkdir()?
  single_dir.chmod(0o700)
  var single = cont.open(single_dir)?
  single = cont.submit(single, single_task("task-s", "session", "effect-s", .Once, sha_a))?
  let single_step = cont.next_step(single)?
  let _ = require_action(single_step)?
  single = cont.recover(single_step.store)?
  match cont.next_step(single) {
    Ok(_) => assert false
    Err(failure) => assert cont.continuation_error_code(failure) == 10
  }
}}

test corrupt_state_and_bounds { |ctx| {
  let dir = fp"{ctx.temp_root}/corrupt"
  dir.mkdir()?
  let sha = sha_hex("a")?
  let store = cont.open(dir)?
  let _ = cont.submit(store, single_task("task-1", "session", "effect-1", .Once, sha))?
  let state_file = dir / "continuation.json"
  state_file.write("{truncated")?
  match cont.open(dir) {
    Ok(_) => assert false
    Err(failure) => assert cont.continuation_error_code(failure) == 5
  }
  state_file.write("{\"version\":2,\"tasks\":[],\"effects\":{},\"next_seq\":0}\n")?
  match cont.open(dir) {
    Ok(_) => assert false
    Err(failure) => assert cont.continuation_error_code(failure) == 5
  }
  state_file.remove()?
  let fresh_dir = fp"{ctx.temp_root}/fresh2"
  fresh_dir.mkdir()?
  let empty = cont.open(fresh_dir)?
  assert empty.state.tasks.len() == 0
  assert cont.open(fp"{ctx.temp_root}/not-created")?.state.tasks.len() == 0
}}

test next_step_for_task_advances_only_named_task { |ctx| {
  let dir = fp"{ctx.temp_root}/state"
  dir.mkdir()?
  dir.chmod(0o700)
  let sha_a = sha_hex("a")?
  let sha_b = sha_hex("b")?
  var store = cont.open(dir)?
  store = cont.submit(store, single_task("task-a", "session", "effect-a", .Once, sha_a))?
  store = cont.submit(store, single_task("task-b", "session", "effect-b", .Once, sha_b))?
  let step_b = cont.next_step_for_task(store, "task-b")?
  let action_b = require_action(step_b)?
  store = step_b.store
  assert action_b.task_id == "task-b" and action_b.effect_key == "effect-b"
  assert store.state.tasks[0].phase == .Ready
  assert store.state.tasks[0].steps_completed == 0
  assert !(("effect-a" in store.state.effects))
  assert store.state.effects.get("effect-b")?.state == .Pending
  assert store.state.tasks[1].phase == .Performing
  store = cont.settle(store, "effect-b", .Applied, sha_b)?
  store = cont.commit(store, action_b)?
  assert store.state.tasks[1].phase == .Done
  assert store.state.tasks[0].phase == .Ready
  assert !(("effect-a" in store.state.effects))

  let step_a = cont.next_step_for_task(store, "task-a")?
  let action_a = require_action(step_a)?
  store = step_a.store
  assert action_a.task_id == "task-a" and action_a.effect_key == "effect-a"
  store = cont.recover(store)?
  assert store.state.effects.get("effect-a")?.state == .Doubt
  assert store.state.tasks[1].phase == .Done
  match cont.next_step_for_task(store, "task-a") {
    Ok(_) => assert false
    Err(failure) => assert cont.continuation_error_code(failure) == 10
  }
  match cont.next_step_for_task(store, "task-missing") {
    Ok(_) => assert false
    Err(failure) => assert cont.continuation_error_code(failure) == 5
  }
  let done_step = cont.next_step_for_task(store, "task-b")?
  assert done_step.action == null
  assert done_step.store.state.tasks[1].phase == .Done

  var store2 = cont.open(dir)?
  assert store2.state.effects.get("effect-a")?.state == .Doubt
  let step_a2 = cont.next_step_for_task(store2, "task-a")
  assert step_a2 is Err(_)
  store2 = cont.settle(store2, "effect-a", .NotApplied, "")?
  let retry_step = cont.next_step_for_task(store2, "task-a")?
  let retry_action = require_action(retry_step)?
  store2 = retry_step.store
  assert retry_action.effect_key == "effect-a"
  assert store2.state.effects.get("effect-a")?.attempts == 2
  let _ = store2
}}
