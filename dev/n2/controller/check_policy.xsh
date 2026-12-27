##! Dev-only ACL evaluation checks against a controller registry database.
##!
##! Usage: xsh check_policy.xsh --db PATH --now-ms N --source alpha --dest beta
##!   --allow-port 80 --deny-port 22 --mode active|revoked

use contracts.control as ctl
use contracts.error as xerr
use contracts.policy as pol
use policy.engine
use sqlite
use store.registry as reg

proc error_text(failure: Error) -> Str {
  match failure {
    xerr.XnetError.Invalid { message } => message
    xerr.XnetError.Unsupported { message } => message
    xerr.XnetError.Denied { reason } => reason
    xerr.XnetError.Bounds { limit, received } => f"bound {limit} exceeded with {received}"
    xerr.XnetError.Stale { generation, current } => f"stale generation {generation}, current {current}"
    xerr.XnetError.Expired { deadline_ms, now_ms } => f"expired at {deadline_ms} before {now_ms}"
    else => failure.message
  }
}

proc usage() {
  eprint "usage: xsh check_policy.xsh --db PATH --now-ms N --source NAME --dest NAME --allow-port N --deny-port N --mode active|revoked"
  exit 2
}

proc request(peer: Str, src_addr: Str, dst_addr: Str, port: Int) -> pol.Request {
  pol.Request(peer:, src_addr:, dst_addr:, protocol: .Tcp, dst_port: port)
}

proc must_device(db: SqliteDb, name: Str) -> Result[ctl.Device, Error] {
  guard let found = reg.get_device(db, name)? else {
    return Err(xerr.XnetError.Invalid(f"missing device {name}"))
  }
  Ok(found)
}

proc accept_check(
  db: SqliteDb,
  policy: pol.Policy,
  req: pol.Request,
  now_ms: Int,
  label: Str,
) -> Result[Int, Error] {
  let outcome = engine.evaluate_policy(db, policy, req, now_ms)
  match outcome {
    Ok(action) => {
      match action {
        pol.Accept => {
          print f"PASS {label} accepted"
          Ok(1)
        }
        pol.Deny => {
          print f"FAIL {label} expected accept, got deny"
          Ok(0)
        }
      }
    }
    Err(failure) => {
      print f"FAIL {label} expected accept, got error {error_text(failure)}"
      Ok(0)
    }
  }
}

proc deny_check(
  db: SqliteDb,
  policy: pol.Policy,
  req: pol.Request,
  now_ms: Int,
  label: Str,
) -> Result[Int, Error] {
  let outcome = engine.evaluate_policy(db, policy, req, now_ms)
  match outcome {
    Ok(action) => {
      match action {
        pol.Deny => {
          print f"PASS {label} denied"
          Ok(1)
        }
        pol.Accept => {
          print f"FAIL {label} expected deny, got accept"
          Ok(0)
        }
      }
    }
    Err(failure) => {
      print f"FAIL {label} expected deny, got error {error_text(failure)}"
      Ok(0)
    }
  }
}

proc error_check(
  db: SqliteDb,
  policy: pol.Policy,
  req: pol.Request,
  now_ms: Int,
  label: Str,
) -> Result[Int, Error] {
  let outcome = engine.evaluate_policy(db, policy, req, now_ms)
  match outcome {
    Ok(action) => {
      let _ = action
      print f"FAIL {label} expected refusal, got an action"
      Ok(0)
    }
    Err(failure) => {
      match failure {
        xerr.XnetError.Denied {..} => {
          print f"PASS {label} refused"
          Ok(1)
        }
        else => {
          print f"FAIL {label} expected Denied, got error {error_text(failure)}"
          Ok(0)
        }
      }
    }
  }
}

var db_path = ""
var now_ms = -1
var source = ""
var dest = ""
var allow_port = -1
var deny_port = -1
var mode = "active"
var arg_index = 0
while arg_index < args.len() {
  let argument = args[arg_index]
  if argument == "--db" or argument == "--now-ms" or argument == "--source" or argument == "--dest"
    or argument == "--allow-port" or argument == "--deny-port" or argument == "--mode" {
    if arg_index + 1 >= args.len() { usage() }
    let value = args[arg_index + 1]
    if argument == "--db" { db_path = value }
    if argument == "--now-ms" { now_ms = value.parse_int() ?? -1 }
    if argument == "--source" { source = value }
    if argument == "--dest" { dest = value }
    if argument == "--allow-port" { allow_port = value.parse_int() ?? -1 }
    if argument == "--deny-port" { deny_port = value.parse_int() ?? -1 }
    if argument == "--mode" { mode = value }
    arg_index += 2
  } else {
    usage()
  }
}
if db_path.is_empty() or source.is_empty() or dest.is_empty() or allow_port < 1 or deny_port < 1 or now_ms < 0 {
  usage()
}

let db = reg.open(fp"{db_path}")?
let policy = reg.get_policy(db)?
let src = must_device(db, source)?
let dst = must_device(db, dest)?
var passed = 0
var total = 0
if mode == "active" {
  total += 1
  passed += accept_check(
    db, policy, request(source, src.v4, dst.v4, allow_port), now_ms, f"allowed-port-{allow_port}",
  )?
  total += 1
  passed += deny_check(
    db, policy, request(source, src.v4, dst.v4, deny_port), now_ms, f"default-deny-port-{deny_port}",
  )?
  total += 1
  passed += error_check(
    db, policy, request(source, dst.v4, dst.v4, allow_port), now_ms, "spoofed-source",
  )?
  total += 1
  passed += error_check(
    db, policy, request(source, src.v4, "100.64.0.250", allow_port), now_ms, "unknown-destination",
  )?
} else if mode == "revoked" {
  total += 1
  passed += error_check(
    db, policy, request(source, src.v4, dst.v4, allow_port), now_ms, "revoked-destination",
  )?
  total += 1
  passed += error_check(
    db, policy, request(dest, dst.v4, src.v4, allow_port), now_ms, "revoked-peer",
  )?
} else {
  usage()
}
print f"acl checks passed={passed}/{total}"
if passed != total { exit 1 }
