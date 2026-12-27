##! N4-B XD owner program: one short owner process per drive call over the
##! pinned `xd.model` / `xd.runtime` modules loaded through `XSH_MODULE_PATH`.
##!
##!   xsh integrations/n4b/owner.xsh drive --store PATH --marker-dir DIR --out FILE --session ID [--crash-after-marker]
##!   xsh integrations/n4b/owner.xsh init --store PATH
##!
##! `drive` registers the `xnet.session` kind (oldest 1, current 1), admits the
##! `session-task` root once with input `{session_id, marker_name,
##! expected_digest, operation}`, and loops on `xdrt.next`: Advance commits a
##! Perform step only when no checkpoint exists, otherwise decides from the
##! wake and latest effect state: Applied commits Finish Completed with the
##! applied value, Rejected and NotApplied commit Finish Failed, and Doubt or
##! any unclear effect fails closed without committing Completed. Cancel
##! commits Finish Cancelled. Perform writes the marker (0600, temp + fsync +
##! rename in a 0700 directory) only when a matching marker is absent and
##! settles Applied; Reconcile reads the marker without rewriting and settles
##! Applied/NotApplied/Doubt; Idle stops the loop. `close(owner)` and one JSON
##! line report follow. The crash injection exits 70 after the fsynced marker
##! write and before `settle`. `init` opens the store once, closes it cleanly,
##! and prints its identity JSON line for the xnet host. A store holds one
##! session: the root task name is fixed and another session is rejected.

use bytes
use env
use fs
use hash
use json
use random
use time
use owner_parse as op
use xd.model
use xd.runtime as xdrt

const MAX_MARKER_BYTES = 65536

type DriveOptions = {
  store: Str,
  marker_dir: Str,
  out: Str,
  session: Str,
  crash: Bool,
}

type Checkpoint = {
  expected_digest: Str,
  marker_name: Str,
  operation: Str,
  session_id: Str,
  stage: Str,
}

type CancelValue = {session_id: Str}

type RootState = {input: op.SessionInput, submitted: Bool}

proc ensure_private_dir(path: Path) -> Result[Path, Error] {
  let kind = path.kind()?
  if kind == null {
    path.mkdir()?
    path.chmod(0o700)?
  } else if kind != "dir" {
    fail f"{path.display()} is not a directory"
  } else {
    path.chmod(0o700)?
  }
  Ok(path)
}

proc ensure_store_parent(store: Path) -> Result[Unit, Error] {
  let parent = store.parent()
  let shown = parent.display()
  if shown == "." or shown == "/" { return Ok(()) }
  let kind = parent.kind()?
  if kind == null {
    parent.mkdir()?
    parent.chmod(0o700)?
  } else if kind != "dir" {
    fail f"{parent.display()} is not a directory"
  }
  Ok(())
}

proc marker_path(marker_dir: Path, marker_name: Str) -> Path {
  marker_dir / marker_name
}

proc read_marker_digest(marker_dir: Path, marker_name: Str) -> Result[Str?, Error] {
  let path = marker_path(marker_dir, marker_name)
  let kind = path.kind()?
  if kind == null { return Ok(null) }
  if kind != "file" { fail f"marker {path.display()} is not a regular file" }
  let meta = path.metadata()?
  if meta.size > MAX_MARKER_BYTES { fail f"marker {path.display()} exceeds {MAX_MARKER_BYTES} bytes" }
  let data = path.read_bytes()?
  Ok(hash.sha256(data).hex())
}

proc write_marker(marker_dir: Path, marker_name: Str, content: Bytes) -> Result[Path, Error] {
  let target = marker_dir / marker_name
  let token = random.secure_bytes(8)?.hex()
  let temp = marker_dir / f".{marker_name}.{token}.tmp"
  var keep = false
  defer { if !keep { let _ = temp.remove() } }
  let file = fs.open_file(temp, writable: true, create: true, exclusive: true)?
  var closed = false
  defer { if !closed { let _ = file.close() } }
  temp.chmod(0o600)?
  file.write_at(0, content)?
  file.sync()?
  file.close()?
  closed = true
  temp.rename(to: target, overwrite: false)?
  keep = true
  fs.fsync(marker_dir)?
  Ok(target)
}

proc count_markers(marker_dir: Path) -> Result[Int, Error] {
  let kind = marker_dir.kind()?
  if kind == null { return Ok(0) }
  if kind != "dir" { fail f"{marker_dir.display()} is not a directory" }
  var count = 0
  for entry in fs.children(marker_dir, ordered: true)? {
    if entry.kind == "file" and entry.name.starts_with("marker-") { count += 1 }
  }
  Ok(count)
}

proc crash_requested(options: DriveOptions) -> Result[Bool, Error] {
  if options.crash { return Ok(true) }
  let raw = env.get_or("XNET_N4B_CRASH_AFTER_MARKER", "")?
  Ok(raw == "1" or raw == "true")
}

proc write_report(out_text: Str, report: op.Report) -> Result[Unit, Error] {
  let target = fp"{out_text}"
  let parent = target.parent()
  let kind = parent.kind()?
  if kind != "dir" { fail f"report directory {parent.display()} is missing" }
  target.write_atomic(op.report_line(report)?)?
  target.chmod(0o600)?
  Ok(())
}

proc report_now(owner: xdrt.Owner, submitted: Bool, marker_dir: Path) -> Result[op.Report, Error] {
  let marker_count = count_markers(marker_dir)?
  let row = xdrt.inspect(owner.db, op.ROOT_NAME)?
  if let found = row {
    if f"{found.phase}" == "done" {
      var verdict: Str? = null
      if let decided = found.verdict { verdict = f"{decided}" }
      var outcome: Any = null
      if let raw = found.value {
        outcome = match json.decode(raw) {
          Ok(value) => value
          Err(_) => null
        }
      }
      return Ok(op.Report(
        generation: owner.generation, submitted:, status: "done", verdict:, outcome:, marker_count:,
      ))
    }
  }
  Ok(op.Report(
    generation: owner.generation, submitted:, status: "idle", verdict: null, outcome: null, marker_count:,
  ))
}

proc ensure_root(
  owner: xdrt.Owner,
  session_id: Str,
  marker_name: Str,
  expected_digest: Str,
) -> Result[RootState, Error] {
  let draft = op.SessionInput(
    session_id:, marker_name:, expected_digest:, operation: op.OPERATION,
  )
  let checked = op.parse_input(draft)?
  let existing = xdrt.inspect(owner.db, op.ROOT_NAME)?
  if existing == null {
    let root = model.Child(
      name: op.ROOT_NAME, kind: op.KIND, version: op.VERSION, input: checked,
    )
    let admitted = xdrt.submit(owner.db, root, time.now())?
    if admitted != xdrt.Admitted {
      fail f"root task {op.ROOT_NAME} was not admitted: {admitted}"
    }
    return Ok(RootState(input: checked, submitted: true))
  }
  let found = existing
  if f"{found.kind}" != op.KIND or found.version != op.VERSION {
    fail f"root task {op.ROOT_NAME} has an unexpected kind or version"
  }
  let decoded = json.decode(found.input)?
  let stored = op.parse_input(decoded)?
  if stored.session_id != session_id {
    fail op.ROOT_CONFLICT_MESSAGE
  }
  if stored.operation != op.OPERATION {
    fail f"store task {op.ROOT_NAME} has operation {stored.operation}"
  }
  if stored.marker_name != marker_name {
    fail "store task marker name does not match this session"
  }
  if stored.expected_digest != expected_digest {
    fail "store task expected digest does not match this store identity"
  }
  Ok(RootState(input: stored, submitted: false))
}

proc wake_class(wake: model.Wake) -> op.WakeClass {
  match wake {
    model.Settled(finding) => match finding {
      model.Applied(_) => op.SettledApplied
      model.Rejected(_) => op.SettledRejected
      model.NotApplied(_) => op.SettledNotApplied
      model.Doubt(_) => op.SettledDoubt
    }
    model.Started => op.Fresh
    else => op.Other
  }
}

proc applied_value(wake: model.Wake) -> Any {
  match wake {
    model.Settled(finding) => match finding {
      model.Applied(value) => value
      else => null
    }
    else => null
  }
}

proc effect_class(state: xdrt.EffectState) -> op.EffectClass {
  match state {
    xdrt.Pending => op.Pending
    xdrt.Begun => op.Pending
    xdrt.InDoubt => op.Doubt
    xdrt.Unknown => op.Unknown
    xdrt.Performed => op.Applied
    xdrt.Refused => op.Rejected
    xdrt.Abandoned => op.NotApplied
    xdrt.Uncertain => op.Doubt
  }
}

proc effect_classes(owner: xdrt.Owner, task: Str) -> Result[List[op.EffectClass], Error] {
  let rows = xdrt.effects(owner.db, task)?
  var out: List[op.EffectClass] = []
  for row in rows {
    out += [effect_class(row.state)]
  }
  Ok(out)
}

proc commit_finish(
  owner: xdrt.Owner,
  view: xdrt.View,
  verdict: model.Verdict,
  value: Any,
) -> Result[Unit, Error] {
  let outcome = model.Outcome(verdict:, value:)
  let step = model.Step(children: [], move: model.Finish(outcome))
  let receipt = xdrt.commit(owner, view, step, time.now())?
  match receipt {
    xdrt.Committed(_) => {}
    xdrt.Broke(_, why) => fail f"finish step was refused: {why}"
  }
  Ok(())
}

proc drive_loop(
  owner: xdrt.Owner,
  options: DriveOptions,
  marker_dir: Path,
  root: RootState,
  expected_key: Str,
) -> Result[op.Report, Error] {
  let input = root.input
  let crash = crash_requested(options)?
  var iterations = 0
  while iterations < op.MAX_ITERATIONS {
    iterations += 1
    let turn = xdrt.next(owner, time.now())?
    match turn {
      xdrt.Advance(view) => {
        let current = op.parse_input(view.input)?
        if current.session_id != input.session_id {
          fail "task input session changed inside the store"
        }
        let classes = effect_classes(owner, view.id)?
        let decision = if view.checkpoint == null {
          if classes.is_empty() {
            op.Perform
          } else {
            op.FailClosed("effects without checkpoint")
          }
        } else {
          op.finish_for(wake_class(view.wake), classes)
        }
        match decision {
          op.Perform => {
            let checkpoint = Checkpoint(
              expected_digest: current.expected_digest,
              marker_name: current.marker_name,
              operation: current.operation,
              session_id: current.session_id,
              stage: "perform",
            )
            let payload = op.RequestPayload(
              session_id: current.session_id, marker_name: current.marker_name,
            )
            let request = model.Request(
              operation: current.operation, payload:, policy: .Once, attempts: 2, delay: 0,
            )
            let step = model.Step(children: [], move: model.Perform(checkpoint, request))
            let receipt = xdrt.commit(owner, view, step, time.now())?
            match receipt {
              xdrt.Committed(_) => {}
              xdrt.Broke(_, why) => fail f"perform step was refused: {why}"
            }
          }
          op.Complete => {
            let applied = applied_value(view.wake)
            let value = op.FinishValue(session_id: current.session_id, applied:)
            commit_finish(owner, view, .Completed, value)?
          }
          op.Fail(reason) => {
            let value = op.FailedFinishValue(session_id: current.session_id, reason:)
            commit_finish(owner, view, .Failed, value)?
          }
          op.FailClosed(reason) => {
            fail f"effect outcome is not settled: {reason}"
          }
        }
      }
      xdrt.Cancel(view) => {
        let current = op.parse_input(view.input)?
        if current.session_id != input.session_id {
          fail "task input session changed inside the store"
        }
        let value = CancelValue(session_id: current.session_id)
        commit_finish(owner, view, .Cancelled, value)?
      }
      xdrt.Perform(effect) => {
        if effect.operation != input.operation or effect.key != expected_key {
          fail "perform effect does not match the session task request"
        }
        let existing = read_marker_digest(marker_dir, input.marker_name)?
        if let found = existing {
          if found == input.expected_digest {
            let value = op.AppliedValue(digest: found, key: effect.key)
            let _ = xdrt.settle(owner, effect, model.Applied(value), time.now())?
          } else {
            let _ = xdrt.settle(owner, effect, model.Doubt("marker digest mismatch"), time.now())?
          }
        } else {
          let content = bytes.from_text(op.marker_content(
            effect.key, input.session_id, input.operation,
          ))
          let digest = hash.sha256(content).hex()
          if digest != input.expected_digest {
            fail "computed marker digest does not match the expected digest"
          }
          let _ = write_marker(marker_dir, input.marker_name, content)?
          if crash { exit 70 }
          let value = op.AppliedValue(digest:, key: effect.key)
          let _ = xdrt.settle(owner, effect, model.Applied(value), time.now())?
        }
      }
      xdrt.Reconcile(effect) => {
        if effect.operation != input.operation or effect.key != expected_key {
          fail "reconcile effect does not match the session task request"
        }
        let existing = read_marker_digest(marker_dir, input.marker_name)?
        if let found = existing {
          if found == input.expected_digest {
            let value = op.AppliedValue(digest: found, key: effect.key)
            let _ = xdrt.settle(owner, effect, model.Applied(value), time.now())?
          } else {
            let _ = xdrt.settle(owner, effect, model.Doubt("marker digest mismatch"), time.now())?
          }
        } else {
          let _ = xdrt.settle(owner, effect, model.NotApplied("marker missing"), time.now())?
        }
      }
      xdrt.Idle(_) => {
        return report_now(owner, root.submitted, marker_dir)
      }
    }
  }
  fail f"owner loop exceeded {op.MAX_ITERATIONS} iterations"
}

proc expected_digest_from_store(identity: Str, options: DriveOptions) -> Result[Str, Error] {
  let expected = op.expected_digest_for(identity, options.session, op.OPERATION)?
  let supplied = env.get_or("XNET_N4B_EXPECTED_DIGEST", "")?
  if !supplied.is_empty() and supplied != expected {
    fail "host supplied expected digest does not match the store effect key"
  }
  Ok(expected)
}

proc run_drive(options: DriveOptions) -> Result[Unit, Error] {
  guard op.valid_session_id(options.session) else {
    fail f"invalid session id {options.session}"
  }
  let marker_name = op.marker_name_for(options.session, op.OPERATION)?
  let marker_dir = fp"{options.marker_dir}"
  let _ = ensure_private_dir(marker_dir)?
  let store = fp"{options.store}"
  ensure_store_parent(store)?
  let kinds = [xdrt.Kind(name: op.KIND, oldest: op.VERSION, current: op.VERSION)]
  let owner = xdrt.open(store, kinds)?
  let identity = owner.identity
  let expected_digest = match expected_digest_from_store(identity, options) {
    Ok(value) => value
    Err(failure) => {
      let _ = xdrt.close(owner)
      fail failure.message
    }
  }
  let expected_key = match op.first_effect_key(identity, options.session, marker_name, op.OPERATION) {
    Ok(value) => value
    Err(failure) => {
      let _ = xdrt.close(owner)
      fail failure.message
    }
  }
  let root = match ensure_root(owner, options.session, marker_name, expected_digest) {
    Ok(value) => value
    Err(failure) => {
      let _ = xdrt.close(owner)
      fail failure.message
    }
  }
  let report = match drive_loop(owner, options, marker_dir, root, expected_key) {
    Ok(value) => value
    Err(failure) => {
      let _ = xdrt.close(owner)
      fail failure.message
    }
  }
  xdrt.close(owner)?
  write_report(options.out, report)
}

proc run_init(store_text: Str) -> Result[Unit, Error] {
  let store = fp"{store_text}"
  ensure_store_parent(store)?
  let kinds = [xdrt.Kind(name: op.KIND, oldest: op.VERSION, current: op.VERSION)]
  let owner = xdrt.open(store, kinds)?
  let identity = owner.identity
  let generation = owner.generation
  xdrt.close(owner)?
  print json.encode(op.StoreIdentity(generation:, identity:))?
  Ok(())
}

proc usage() {
  eprint "usage: xsh integrations/n4b/owner.xsh drive --store PATH --marker-dir DIR --out FILE --session ID [--crash-after-marker]"
  eprint "       xsh integrations/n4b/owner.xsh init --store PATH"
  exit 2
}

var command = ""
var store_text = ""
var marker_dir_text = ""
var out_text = ""
var session_text = ""
var crash = false
var index = 0
while index < args.len() {
  let argument = args[index]
  if argument == "drive" or argument == "init" {
    if !command.is_empty() { usage() }
    command = argument
    index += 1
  } else if argument == "--store" or argument == "--marker-dir" or argument == "--out"
    or argument == "--session" {
    if index + 1 >= args.len() { usage() }
    let value = args[index + 1]
    if argument == "--store" { store_text = value }
    if argument == "--marker-dir" { marker_dir_text = value }
    if argument == "--out" { out_text = value }
    if argument == "--session" { session_text = value }
    index += 2
  } else if argument == "--crash-after-marker" {
    crash = true
    index += 1
  } else if argument == "--help" or argument == "-h" {
    usage()
  } else {
    eprint f"unknown argument {argument}"
    usage()
  }
}
if command.is_empty() { usage() }
let outcome = match command {
  "drive" => {
    if store_text.is_empty() or marker_dir_text.is_empty() or out_text.is_empty()
      or session_text.is_empty() {
      usage()
    }
    run_drive(DriveOptions(
      store: store_text, marker_dir: marker_dir_text, out: out_text, session: session_text, crash:,
    ))
  }
  "init" => {
    if store_text.is_empty() { usage() }
    run_init(store_text)
  }
  else => {
    usage()
    Ok(())
  }
}
match outcome {
  Ok(_) => {}
  Err(failure) => {
    eprint f"n4b owner {command} failed: {failure.message}"
    exit 1
  }
}
