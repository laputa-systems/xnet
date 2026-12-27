##! Durable continuation store modelling pinned XD task, effect and settle semantics.
##!
##! The state file `<state_dir>/continuation.json` is written atomically with a
##! mode-0600 temporary file, file fsync, rename and directory fsync. Its schema
##! is `{version: 1, tasks: [{id, kind, phase, input_sha256, steps_completed,
##! effects: [{key, replay, input_sha256}]}], effects: Map[key -> {state,
##! attempts, replay, result_sha256, input_sha256}], next_seq}`. Tasks are
##! bounded to 128, effects to 256, effect keys to 128 bytes and each task to
##! 32 effects. `recover` turns any effect left pending by a crash into doubt
##! and `next` refuses only that task until the doubt is settled, still
##! returning actions for other tasks; `next_step_for_task` advances exactly
##! one named task so a caller never performs another task's effect. Once
##! effects settled applied never repeat, Keyed effects dedupe on key plus
##! input hash, and Repeatable effects may run again. `Applied` and `Rejected` are terminal settle outcomes;
##! `Pending`, `Doubt` and `NotApplied` may still settle.
##!
##! Starting an effect records its expected marker digest in `result_sha256`.
##! Scripted markers live in the host-only directory
##! `<state_dir>/host/<session_id>/markers/` (not the client-writable session
##! workdir), named `marker-<effect_key>`, with deterministic content
##! `<effect_key>|<input_sha256>|<derived_sha256>\n`; recovery settles Applied
##! only when both the content and the marker file digest match the expected
##! value, keeps Doubt on mismatch, and settles NotApplied when no marker was
##! written.

use bytes
use contracts.error as xerr
use env
use fs
use hash
use json
use random

## Continuation state schema version.
export const STATE_VERSION = 1

## Most tasks retained in one state file.
export const MAX_TASKS = 128

## Most effect records retained in one state file.
export const MAX_EFFECTS = 256

## Most effects in one task.
export const MAX_TASK_EFFECTS = 32

## Largest effect key in bytes.
export const MAX_KEY_BYTES = 128

## Largest task id or kind in bytes.
export const MAX_TASK_NAME_BYTES = 64

## Largest continuation state file in bytes.
export const MAX_STATE_BYTES = 4194304

## Crash simulation exit status after writing a scripted marker.
export const CRASH_EXIT_CODE = 70

## Effect lifecycle state.
export enum EffectState: Str {
  Pending = "pending",
  Applied = "applied",
  Rejected = "rejected",
  NotApplied = "not_applied",
  Doubt = "doubt",
}

## Effect replay kind.
export enum Replay: Str {
  Once = "once",
  Keyed = "keyed",
  Repeatable = "repeatable",
}

## Task lifecycle phase.
export enum TaskPhase: Str {
  Ready = "ready",
  Performing = "performing",
  Closing = "closing",
  Done = "done",
}

## One effect declared by a task.
export type TaskEffect = {key: Str, replay: Replay, input_sha256: Str}

## One durable task.
export type Task = {
  id: Str,
  kind: Str,
  phase: TaskPhase,
  input_sha256: Str,
  steps_completed: Int,
  effects: List[TaskEffect],
}

## Durable effect status keyed by effect key.
export type EffectStatus = {
  state: EffectState,
  attempts: Int,
  replay: Replay,
  result_sha256: Str,
  input_sha256: Str,
}

## Complete continuation store state.
export type ContinuationState = {
  version: Int,
  tasks: List[Task],
  effects: Map[EffectStatus],
  next_seq: Int,
}

## One performable effect returned by next.
export type Action = {
  task_id: Str,
  task_kind: Str,
  effect_index: Int,
  effect_key: Str,
  replay: Replay,
  input_sha256: Str,
}

## Durable continuation handle.
export type Continuation = {dir: Path, state: ContinuationState}

## Continuation failure family.
export error ContinuationError = Doubt(task_id: Str, effect_key: Str) | Conflict(message: Str) | Malformed(message: Str) | Bounds(message: Str)

## Wire error code for a continuation failure.
export pure continuation_error_code(failure: Error) -> Int {
  match failure {
    ContinuationError.Doubt {..} => 10
    ContinuationError.Conflict {..} => 8
    ContinuationError.Malformed {..} => 5
    ContinuationError.Bounds {..} => 7
    else => 11
  }
}

## Empty continuation state.
export pure empty_state() -> ContinuationState {
  ContinuationState(version: STATE_VERSION, tasks: [], effects: {}, next_seq: 0)
}

pure hex64_ok(text: Str) -> Bool {
  text.byte_len() == 64 and rx"^[0-9a-f]{64}$".matches(text)
}

pure key_ok(key: Str) -> Bool {
  !key.is_empty() and key.byte_len() <= MAX_KEY_BYTES and rx"^[a-zA-Z0-9][a-zA-Z0-9._-]*$".matches(key)
}

pure task_name_ok(text: Str) -> Bool {
  !text.is_empty() and text.byte_len() <= MAX_TASK_NAME_BYTES and rx"^[a-z0-9][a-z0-9._-]*$".matches(text)
}

pure validate_effect(effect: TaskEffect) -> Result[Unit, Error] {
  guard key_ok(effect.key) else {
    return Err(ContinuationError.Malformed(message: f"invalid effect key {effect.key}"))
  }
  guard hex64_ok(effect.input_sha256) else {
    return Err(ContinuationError.Malformed(message: "effect input hash must be 64 lowercase hex digits"))
  }
  Ok(())
}

pure validate_task(task: Task) -> Result[Unit, Error] {
  guard task_name_ok(task.id) else {
    return Err(ContinuationError.Malformed(message: f"invalid task id {task.id}"))
  }
  guard task_name_ok(task.kind) else {
    return Err(ContinuationError.Malformed(message: f"invalid task kind {task.kind}"))
  }
  guard hex64_ok(task.input_sha256) else {
    return Err(ContinuationError.Malformed(message: "task input hash must be 64 lowercase hex digits"))
  }
  if task.effects.len() == 0 or task.effects.len() > MAX_TASK_EFFECTS {
    return Err(ContinuationError.Bounds(message: f"task has {task.effects.len()} effects"))
  }
  if task.steps_completed < 0 or task.steps_completed > task.effects.len() {
    return Err(ContinuationError.Bounds(message: "steps_completed is out of range"))
  }
  var keys: Map[Bool] = {}
  for effect in task.effects {
    let _ = validate_effect(effect)?
    if effect.key in keys {
      return Err(ContinuationError.Conflict(message: f"duplicate effect key {effect.key}"))
    }
    keys[effect.key] = true
  }
  Ok(())
}

pure validate_status(key: Str, status: EffectStatus) -> Result[Unit, Error] {
  guard key_ok(key) else {
    return Err(ContinuationError.Malformed(message: f"invalid effect key {key}"))
  }
  if status.attempts < 0 or status.attempts > 1000000 {
    return Err(ContinuationError.Bounds(message: "effect attempts is out of range"))
  }
  guard hex64_ok(status.input_sha256) else {
    return Err(ContinuationError.Malformed(message: "effect status input hash is malformed"))
  }
  if !status.result_sha256.is_empty() and !hex64_ok(status.result_sha256) {
    return Err(ContinuationError.Malformed(message: "effect result hash is malformed"))
  }
  Ok(())
}

## Validates the complete continuation state schema and bounds.
export pure validate_state(state: ContinuationState) -> Result[ContinuationState, Error] {
  if state.version != STATE_VERSION {
    return Err(ContinuationError.Malformed(message: f"continuation version {state.version}"))
  }
  if state.tasks.len() > MAX_TASKS {
    return Err(ContinuationError.Bounds(message: f"task count {state.tasks.len()}"))
  }
  if state.effects.len() > MAX_EFFECTS {
    return Err(ContinuationError.Bounds(message: f"effect count {state.effects.len()}"))
  }
  if state.next_seq < 0 {
    return Err(ContinuationError.Malformed(message: "next_seq is negative"))
  }
  var task_ids: Map[Bool] = {}
  for task in state.tasks {
    let _ = validate_task(task)?
    if task.id in task_ids {
      return Err(ContinuationError.Conflict(message: f"duplicate task id {task.id}"))
    }
    task_ids[task.id] = true
  }
  for {key, value: status} in state.effects {
    let _ = validate_status(key, status)?
  }
  Ok(state)
}

## Turns every pending effect left by a crash into doubt.
export pure recover_state(state: ContinuationState) -> Result[ContinuationState, Error] {
  let _ = validate_state(state)?
  var effects: Map[EffectStatus] = {}
  var changed = false
  for {key, value: status} in state.effects {
    if status.state == .Pending {
      effects[key] = EffectStatus(
        state: .Doubt, attempts: status.attempts, replay: status.replay,
        result_sha256: status.result_sha256, input_sha256: status.input_sha256,
      )
      changed = true
    } else {
      effects[key] = status
    }
  }
  if !changed { return Ok(state) }
  Ok(ContinuationState(
    version: state.version, tasks: state.tasks, effects:, next_seq: state.next_seq,
  ))
}

## Submits one validated task, refusing duplicate ids and keyed input conflicts.
export pure submit_task(state: ContinuationState, task: Task) -> Result[ContinuationState, Error] {
  let _ = validate_state(state)?
  let _ = validate_task(task)?
  if task.phase != .Ready or task.steps_completed != 0 {
    return Err(ContinuationError.Conflict(message: "a submitted task must start ready with no completed steps"))
  }
  if state.tasks.len() >= MAX_TASKS {
    return Err(ContinuationError.Bounds(message: "task table is full"))
  }
  for existing in state.tasks {
    if existing.id == task.id {
      return Err(ContinuationError.Conflict(message: f"task {task.id} already exists"))
    }
  }
  for effect in task.effects {
    if effect.replay != .Repeatable and effect.key in state.effects {
      let previous = state.effects.get(effect.key)?
      if previous.input_sha256 != effect.input_sha256 {
        return Err(ContinuationError.Conflict(message: f"effect {effect.key} input hash differs"))
      }
    }
    if state.effects.len() >= MAX_EFFECTS and !(effect.key in state.effects) {
      return Err(ContinuationError.Bounds(message: "effect table is full"))
    }
  }
  var updated_state = state
  updated_state.tasks = [@state.tasks, task]
  updated_state.next_seq = state.next_seq + 1
  Ok(updated_state)
}

pure replace_task(tasks: List[Task], index: Int, updated: Task) -> List[Task] {
  var out: List[Task] = []
  var position = 0
  for task in tasks {
    if position == index { out += [updated] } else { out += [task] }
    position += 1
  }
  out
}

pure task_of(tasks: List[Task], task_id: Str) -> Task? {
  for task in tasks {
    if task.id == task_id { return task }
  }
  null
}

pure task_index(tasks: List[Task], task_id: Str) -> Int {
  var position = 0
  for task in tasks {
    if task.id == task_id { return position }
    position += 1
  }
  -1
}

type NextPlan = {state: ContinuationState, action: Action?, changed: Bool}

pure check_blockers(state: ContinuationState, task: Task) -> Result[Unit, Error] {
  for effect in task.effects {
    if effect.key in state.effects {
      let status = state.effects.get(effect.key)?
      if status.state == .Doubt or status.state == .Pending {
        return Err(ContinuationError.Doubt(task_id: task.id, effect_key: effect.key))
      }
    }
  }
  Ok(())
}

pure phase_after(next_steps: Int, total: Int) -> TaskPhase {
  if next_steps >= total { .Done } else { .Performing }
}

pure start_effect(
  state: ContinuationState,
  task: Task,
  task_pos: Int,
  effect: TaskEffect,
) -> Result[NextPlan, Error] {
  var attempts = 1
  if effect.key in state.effects {
    let previous = state.effects.get(effect.key)?
    attempts = previous.attempts + 1
  }
  let status = EffectStatus(
    state: .Pending, attempts:, replay: effect.replay,
    result_sha256: expected_marker_sha256(effect.key, effect.input_sha256)?,
    input_sha256: effect.input_sha256,
  )
  var working = state
  working.effects = state.effects.set(effect.key, status)
  let updated_task = Task(
    id: task.id, kind: task.kind, phase: .Performing, input_sha256: task.input_sha256,
    steps_completed: task.steps_completed, effects: task.effects,
  )
  working.tasks = replace_task(state.tasks, task_pos, updated_task)
  working.next_seq = state.next_seq + 1
  let action = Action(
    task_id: task.id, task_kind: task.kind, effect_index: task.steps_completed,
    effect_key: effect.key, replay: effect.replay, input_sha256: effect.input_sha256,
  )
  Ok(NextPlan(state: working, action:, changed: true))
}

pure advance_task(state: ContinuationState, task: Task, task_pos: Int) -> Result[NextPlan, Error] {
  let _ = check_blockers(state, task)?
  if task.steps_completed >= task.effects.len() {
    let done = Task(
      id: task.id, kind: task.kind, phase: .Done, input_sha256: task.input_sha256,
      steps_completed: task.steps_completed, effects: task.effects,
    )
    var working = state
    working.tasks = replace_task(state.tasks, task_pos, done)
    return Ok(NextPlan(state: working, action: null, changed: true))
  }
  let effect = task.effects[task.steps_completed]
  if effect.key in state.effects {
    let status = state.effects.get(effect.key)?
    match status.state {
      Pending => return Err(ContinuationError.Doubt(task_id: task.id, effect_key: effect.key))
      Doubt => return Err(ContinuationError.Doubt(task_id: task.id, effect_key: effect.key))
      Rejected => return Err(ContinuationError.Conflict(
        message: f"effect {effect.key} was rejected",
      ))
      NotApplied => return start_effect(state, task, task_pos, effect)
      Applied => {
        if status.input_sha256 != effect.input_sha256 {
          return Err(ContinuationError.Conflict(
            message: f"effect {effect.key} input hash differs from its applied record",
          ))
        }
        if effect.replay == .Repeatable {
          return start_effect(state, task, task_pos, effect)
        }
        let next_steps = task.steps_completed + 1
        let phase = phase_after(next_steps, task.effects.len())
        let updated = Task(
          id: task.id, kind: task.kind, phase:, input_sha256: task.input_sha256,
          steps_completed: next_steps, effects: task.effects,
        )
        var working = state
        working.tasks = replace_task(state.tasks, task_pos, updated)
        working.next_seq = state.next_seq + 1
        return Ok(NextPlan(state: working, action: null, changed: true))
      }
    }
  }
  start_effect(state, task, task_pos, effect)
}

pure plan_next(state: ContinuationState) -> Result[NextPlan, Error] {
  let _ = validate_state(state)?
  var working = state
  var changed = false
  var first_failure: Error? = null
  var position = 0
  while position < working.tasks.len() {
    let task = working.tasks[position]
    if task.phase == .Done {
      position += 1
      continue
    }
    match advance_task(working, task, position) {
      Ok(plan) => {
        working = plan.state
        if plan.changed { changed = true }
        if let action = plan.action {
          return Ok(NextPlan(state: working, action:, changed: true))
        }
        if !plan.changed { position += 1 }
      }
      Err(failure) => {
        if first_failure == null { first_failure = failure }
        position += 1
      }
    }
  }
  if let failure = first_failure { return Err(failure) }
  Ok(NextPlan(state: working, action: null, changed:))
}

# Advances exactly one named task, leaving every other task untouched.
pure plan_next_for_task(state: ContinuationState, task_id: Str) -> Result[NextPlan, Error] {
  let _ = validate_state(state)?
  let position = task_index(state.tasks, task_id)
  if position < 0 {
    return Err(ContinuationError.Malformed(message: f"unknown task {task_id}"))
  }
  let task = state.tasks[position]
  if task.phase == .Done {
    return Ok(NextPlan(state:, action: null, changed: false))
  }
  advance_task(state, task, position)
}

## Commits one completed action into its task and advances the task.
export pure commit_action(state: ContinuationState, action: Action) -> Result[ContinuationState, Error] {
  let _ = validate_state(state)?
  let position = task_index(state.tasks, action.task_id)
  if position < 0 {
    return Err(ContinuationError.Malformed(message: f"unknown task {action.task_id}"))
  }
  let task = state.tasks[position]
  if task.phase == .Done {
    return Err(ContinuationError.Conflict(message: f"task {task.id} is already done"))
  }
  if action.effect_index != task.steps_completed or action.effect_index >= task.effects.len() {
    return Err(ContinuationError.Conflict(message: "action does not match the next task step"))
  }
  let effect = task.effects[action.effect_index]
  if effect.key != action.effect_key {
    return Err(ContinuationError.Conflict(message: "action effect key does not match the task step"))
  }
  guard action.effect_key in state.effects else {
    return Err(ContinuationError.Malformed(message: f"unknown effect {action.effect_key}"))
  }
  let status = state.effects.get(action.effect_key)?
  if status.state == .Doubt or status.state == .Pending {
    return Err(ContinuationError.Doubt(task_id: task.id, effect_key: action.effect_key))
  }
  if status.state != .Applied {
    return Err(ContinuationError.Conflict(message: f"effect {action.effect_key} is not applied"))
  }
  let next_steps = task.steps_completed + 1
  let phase = phase_after(next_steps, task.effects.len())
  let updated = Task(
    id: task.id, kind: task.kind, phase:, input_sha256: task.input_sha256,
    steps_completed: next_steps, effects: task.effects,
  )
  var working = state
  working.tasks = replace_task(state.tasks, position, updated)
  working.next_seq = state.next_seq + 1
  Ok(working)
}

## Whether one settle transition is allowed: Applied and Rejected are terminal,
## Pending/Doubt settle to any outcome, and NotApplied may retry to Applied or
## Doubt (or stay NotApplied) but not become Rejected.
export pure settle_allowed(from: EffectState, to: EffectState) -> Bool {
  if from == .Applied or from == .Rejected { return false }
  if from == .NotApplied { return to != .Rejected }
  true
}

## Settles one effect with Applied, Rejected, NotApplied or Doubt.
export pure settle_effect(
  state: ContinuationState,
  effect_key: Str,
  outcome: EffectState,
  result_sha256: Str,
) -> Result[ContinuationState, Error] {
  let _ = validate_state(state)?
  if outcome == .Pending {
    return Err(ContinuationError.Malformed(message: "settle requires Applied, Rejected, NotApplied or Doubt"))
  }
  guard effect_key in state.effects else {
    return Err(ContinuationError.Malformed(message: f"unknown effect {effect_key}"))
  }
  let previous = state.effects.get(effect_key)?
  if !settle_allowed(previous.state, outcome) {
    return Err(ContinuationError.Conflict(
      message: f"effect {effect_key} cannot settle from {previous.state} to {outcome}",
    ))
  }
  var result = ""
  if outcome == .Applied {
    if result_sha256.is_empty() {
      result = previous.result_sha256
    } else if !hex64_ok(result_sha256) {
      return Err(ContinuationError.Malformed(message: "settle result hash is malformed"))
    } else {
      result = result_sha256
    }
  }
  let updated = EffectStatus(
    state: outcome, attempts: previous.attempts, replay: previous.replay,
    result_sha256: result, input_sha256: previous.input_sha256,
  )
  var working = state
  working.effects = state.effects.set(effect_key, updated)
  working.next_seq = state.next_seq + 1
  Ok(working)
}

## Loads continuation state from `<state_dir>/continuation.json`.
export proc load_state(state_dir: Path) -> Result[ContinuationState, Error] {
  let target = state_dir / "continuation.json"
  let kind = target.kind()?
  if kind == null { return Ok(empty_state()) }
  if kind != "file" {
    return Err(ContinuationError.Malformed(message: "continuation state is not a regular file"))
  }
  let meta = target.metadata()?
  if meta.size > MAX_STATE_BYTES {
    return Err(ContinuationError.Bounds(message: f"continuation state is {meta.size} bytes"))
  }
  let text = target.read_text()?
  let decoded = match json.decode(text) {
    Ok(value) => value
    Err(failure) => {
      return Err(ContinuationError.Malformed(message: failure.message), cause: failure)
    }
  }
  let parsed = match decoded.require(ContinuationState) {
    Ok(value) => value
    Err(failure) => {
      return Err(ContinuationError.Malformed(message: failure.message), cause: failure)
    }
  }
  validate_state(parsed)
}

## Saves continuation state atomically with mode 0600 and directory fsync.
export proc save_state(state_dir: Path, state: ContinuationState) -> Result[Unit, Error] {
  let checked = validate_state(state)?
  let kind = state_dir.kind()?
  if kind != "dir" {
    return Err(ContinuationError.Malformed(message: "state directory is missing"))
  }
  let target = state_dir / "continuation.json"
  let text = json.encode(checked)?
  write_private_atomic(target, bytes.from_text(text + "\n"))
}

## Opens the durable store, recovering pending effects to doubt.
export proc open(state_dir: Path) -> Result[Continuation, Error] {
  let loaded = load_state(state_dir)?
  let recovered = recover_state(loaded)?
  let had_pending = recovered != loaded
  if had_pending { save_state(state_dir, recovered)? }
  Ok(Continuation(dir: state_dir, state: recovered))
}

## Submits a task and persists the updated state.
export proc submit(store: Continuation, task: Task) -> Result[Continuation, Error] {
  let updated_state = submit_task(store.state, task)?
  save_state(store.dir, updated_state)?
  Ok(Continuation(dir: store.dir, state: updated_state))
}

## Returns the next performable action and persists its pending attempt.
export proc next(store: Continuation) -> Result[Action?, Error] {
  let plan = plan_next(store.state)?
  if plan.changed { save_state(store.dir, plan.state)? }
  Ok(plan.action)
}

## Result of one next step with its updated handle.
export type NextStep = {store: Continuation, action: Action?}

## Returns the next action while also returning the updated handle.
export proc next_step(store: Continuation) -> Result[NextStep, Error] {
  let plan = plan_next(store.state)?
  if plan.changed { save_state(store.dir, plan.state)? }
  Ok(NextStep(store: Continuation(dir: store.dir, state: plan.state), action: plan.action))
}

## Returns the next action for one named task only; another task's doubt or
## progress never blocks or leaks into this task.
export proc next_step_for_task(store: Continuation, task_id: Str) -> Result[NextStep, Error] {
  let plan = plan_next_for_task(store.state, task_id)?
  if plan.changed { save_state(store.dir, plan.state)? }
  Ok(NextStep(store: Continuation(dir: store.dir, state: plan.state), action: plan.action))
}

## Commits one completed action atomically and persists the updated state.
export proc commit(store: Continuation, action: Action) -> Result[Continuation, Error] {
  let updated_state = commit_action(store.state, action)?
  save_state(store.dir, updated_state)?
  Ok(Continuation(dir: store.dir, state: updated_state))
}

## Settles an effect and persists the updated state.
export proc settle(
  store: Continuation,
  effect_key: Str,
  outcome: EffectState,
  result_sha256: Str = "",
) -> Result[Continuation, Error] {
  let updated_state = settle_effect(store.state, effect_key, outcome, result_sha256)?
  save_state(store.dir, updated_state)?
  Ok(Continuation(dir: store.dir, state: updated_state))
}

## Recovers pending effects to doubt and persists the updated state.
export proc recover(store: Continuation) -> Result[Continuation, Error] {
  let updated_state = recover_state(store.state)?
  save_state(store.dir, updated_state)?
  Ok(Continuation(dir: store.dir, state: updated_state))
}

## Whether a session id is a safe host marker directory name.
export pure session_dir_ok(session_id: Str) -> Bool {
  session_id.byte_len() <= 64 and rx"^[a-z][a-z0-9-]*$".matches(session_id)
}

## Derived per-effect digest embedded in the marker content.
export pure derived_result_sha256(effect_key: Str, input_sha256: Str) -> Result[Str, Error] {
  guard key_ok(effect_key) else {
    return Err(ContinuationError.Malformed(message: f"invalid effect key {effect_key}"))
  }
  guard hex64_ok(input_sha256) else {
    return Err(ContinuationError.Malformed(message: "effect input hash must be 64 lowercase hex digits"))
  }
  Ok(hash.sha256(bytes.from_text(f"{effect_key}|{input_sha256}")).hex())
}

## Deterministic marker file content: `<key>|<input_sha256>|<derived>\n`.
export pure marker_content_text(effect_key: Str, input_sha256: Str) -> Result[Str, Error] {
  let derived = derived_result_sha256(effect_key, input_sha256)?
  Ok(f"{effect_key}|{input_sha256}|{derived}\n")
}

## Expected marker file digest, recorded at start of the effect.
export pure expected_marker_sha256(effect_key: Str, input_sha256: Str) -> Result[Str, Error] {
  let content = marker_content_text(effect_key, input_sha256)?
  Ok(hash.sha256(bytes.from_text(content)).hex())
}

## Host-only marker directory for one session: `<state_dir>/host/<id>/markers`.
export pure marker_dir(state_dir: Path, session_id: Str) -> Result[Path, Error] {
  guard session_dir_ok(session_id) else {
    return Err(ContinuationError.Malformed(message: f"invalid session id {session_id}"))
  }
  Ok(state_dir / "host" / session_id / "markers")
}

## Marker file path for one scripted effect under the host-only directory.
export pure marker_path(state_dir: Path, session_id: Str, effect_key: Str) -> Result[Path, Error] {
  guard key_ok(effect_key) else {
    return Err(ContinuationError.Malformed(message: f"invalid effect key {effect_key}"))
  }
  let dir = marker_dir(state_dir, session_id)?
  Ok(dir / f"marker-{effect_key}")
}

## Ensures the host marker directory exists with mode 0700.
export proc ensure_marker_dir(state_dir: Path, session_id: Str) -> Result[Path, Error] {
  let dir = marker_dir(state_dir, session_id)?
  let host_dir = dir.parent()
  let host_kind = host_dir.kind()?
  if host_kind == null {
    host_dir.mkdir()?
    host_dir.chmod(0o700)?
  } else if host_kind != "dir" {
    return Err(ContinuationError.Malformed(message: "host marker path is not a directory"))
  }
  let dir_kind = dir.kind()?
  if dir_kind == null {
    dir.mkdir()?
    dir.chmod(0o700)?
  } else if dir_kind != "dir" {
    return Err(ContinuationError.Malformed(message: "marker path is not a directory"))
  }
  Ok(dir)
}

## Writes one deterministic host-only marker file, returns its sha256, and can
## simulate a crash before settle.
export proc scripted_task(
  state_dir: Path,
  session_id: Str,
  effect_key: Str,
  input_sha256: Str,
) -> Result[Str, Error] {
  let expected = expected_marker_sha256(effect_key, input_sha256)?
  let content = marker_content_text(effect_key, input_sha256)?
  let _ = ensure_marker_dir(state_dir, session_id)?
  let marker = marker_path(state_dir, session_id, effect_key)?
  write_private_atomic(marker, bytes.from_text(content))
  let crash = env.get_or("XNET_N4_CRASH_AFTER_MARKER", "0")?
  if crash == "1" {
    exit CRASH_EXIT_CODE
  }
  Ok(expected)
}

## Returns the sha256 of an existing host-only marker file, or null when absent.
export proc marker_sha256(
  state_dir: Path,
  session_id: Str,
  effect_key: Str,
) -> Result[Str?, Error] {
  let marker = marker_path(state_dir, session_id, effect_key)?
  let kind = marker.kind()?
  if kind == null { return Ok(null) }
  if kind != "file" {
    return Err(ContinuationError.Malformed(message: "marker path is not a regular file"))
  }
  let data = marker.read_bytes()?
  Ok(hash.sha256(data).hex())
}

## Whether the host-only marker exists with exact content and expected digest.
export proc marker_matches(
  state_dir: Path,
  session_id: Str,
  effect_key: Str,
  input_sha256: Str,
  expected_sha256: Str,
) -> Result[Bool, Error] {
  let marker = marker_path(state_dir, session_id, effect_key)?
  let kind = marker.kind()?
  if kind == null { return Ok(false) }
  if kind != "file" { return Ok(false) }
  let content = marker_content_text(effect_key, input_sha256)?
  let data = marker.read_bytes()?
  if data != bytes.from_text(content) { return Ok(false) }
  hash.sha256(data).hex() == expected_sha256
}

## Removes a session's host marker directory.
export proc remove_markers(state_dir: Path, session_id: Str) -> Result[Unit, Error] {
  let dir = marker_dir(state_dir, session_id)?
  let host_dir = dir.parent()
  if dir.kind()? != null { dir.remove()? }
  if host_dir.kind()? == "dir" {
    let _ = try { host_dir.remove()? }
  }
  Ok(())
}

## Atomically writes a private file: temp 0600, fsync, rename, directory fsync.
export proc write_private_atomic(target: Path, data: Bytes) -> Result[Unit, Error] {
  let parent = target.parent()
  let token = random.secure_bytes(8)?.hex()
  let temp = fp"{parent}/.{target.basename()}.{token}.tmp"
  var keep = false
  defer { if !keep { let _ = temp.remove() } }
  let file = fs.open_file(temp, writable: true, create: true, exclusive: true)?
  var closed = false
  defer { if !closed { let _ = file.close() } }
  temp.chmod(0o600)?
  file.write_at(0, data)?
  file.sync()?
  file.close()?
  closed = true
  temp.rename(to: target, overwrite: true)?
  keep = true
  fs.fsync(parent)?
  Ok(())
}
