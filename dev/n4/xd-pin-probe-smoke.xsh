##! XD pin probe: ephemeral-store runtime smoke (submit/next/commit/next Idle/close).
use time
use xd.model as model
use xd.runtime as xdrt

proc smoke() -> Result[Unit, Error] {
  let kinds = [xdrt.Kind(name: "probe", oldest: 1, current: 1)]
  let owner = xdrt.ephemeral(kinds)?
  let root = model.Child(name: "probe", kind: "probe", version: 1, input: {n: 1})
  let admitted = xdrt.submit(owner.db, root, time.now())?
  print f"admitted={admitted}"
  let view = match xdrt.next(owner, time.now())? {
    xdrt.Advance(found) => found
    else => { fail "expected Advance" }
  }
  let step = model.Step(children: [], move: model.Finish(model.Outcome(verdict: .Completed, value: {ok: true})))
  match xdrt.commit(owner, view, step, time.now())? {
    xdrt.Committed(_) => { print "committed=true" }
    xdrt.Broke(_, why) => { print f"committed=false why={why}" }
  }
  let idle = match xdrt.next(owner, time.now())? {
    xdrt.Idle(_) => true
    else => false
  }
  print f"idle={idle}"
  let _ = xdrt.close(owner)
  print "xd-runtime-ok"
  Ok(())
}

match smoke() {
  Ok(_) => ()
  Err(problem) => {
    eprint f"xd smoke failed: {problem.message}"
    exit 1
  }
}
