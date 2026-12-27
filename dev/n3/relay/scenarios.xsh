##! Dev relay receipt scenarios: opaque WireGuard-shaped forwarding and negative
##! admission, binding expiry, quota and backpressure cases over real TLS.
##!
##! Usage:
##!   xsh dev/n3/relay/scenarios.xsh opaque-beta PORT CA GRANT_KEY MARKER READY_FILE
##!   xsh dev/n3/relay/scenarios.xsh opaque-alpha PORT CA GRANT_KEY MARKER
##!   xsh dev/n3/relay/scenarios.xsh admission PORT CA GRANT_KEY
##!   xsh dev/n3/relay/scenarios.xsh binding-expiry PORT CA GRANT_KEY
##!   xsh dev/n3/relay/scenarios.xsh quota PORT CA GRANT_KEY
##!   xsh dev/n3/relay/scenarios.xsh backpressure PORT CA GRANT_KEY

use bytes
use contracts.error as xerr
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use net
use random
use relay.client as client
use relay.frames as frames
use time

proc fail_now(message: Str) -> Result[Unit, Error] {
  Err(xerr.XnetError.Invalid(message))
}

proc wg_payload(kini: List[Int], pad: Int, total: Int, marker: Str) -> Result[Bytes, Error] {
  let prefix = bytes.from_ints(kini)?
  let mark = bytes.from_text(marker)
  let rest = total - prefix.len() - pad - mark.len()
  if rest < 0 { return Err(xerr.XnetError.Invalid("opaque marker does not fit payload")) }
  Ok(bytes.concat([prefix, bytes.zero(pad)?, mark, bytes.zero(rest)?]))
}

proc wg_init(marker: Str) -> Result[Bytes, Error] {
  wg_payload([1, 0, 0, 0], 60, 148, marker)
}

proc wg_response(marker: Str) -> Result[Bytes, Error] {
  wg_payload([2, 0, 0, 0], 8, 92, marker)
}

proc wg_transport(marker: Str) -> Result[Bytes, Error] {
  wg_payload([4, 0, 0, 0], 12, 128, marker)
}

pure alpha_frame_name(index: Int) -> Str {
  if index == 0 { return "wg_handshake_init" }
  if index == 1 { return "wg_handshake_response" }
  "wg_transport_data"
}

pure beta_frame_name(index: Int) -> Str {
  if index == 0 { return "wg_transport_data" }
  if index == 1 { return "wg_handshake_init" }
  "wg_handshake_response"
}

proc fresh_grant(key: Bytes, device: Str) -> Result[Bytes, Error] {
  let now_ms = time.now()
  relay.issue_grant(key, "relay-a", device, random.secure_bytes(relay.NONCE_BYTES)?, now_ms, now_ms + 60000)
}

proc connect(port: Int, ca: Str) -> Result[TcpConnection, Error] {
  client.connect_tls("127.0.0.1", port, "localhost", fp"{ca}", 5s)
}

proc expect_bind_rejected(conn: TcpConnection) -> Result[Str, Error] {
  let frame = client.recv_frame(conn, 5s)?
  if frame.kind != .Rejected { return Err(xerr.XnetError.Invalid("relay did not reject the bind")) }
  let reason = frames.rejected_text(frame)?
  if reason != "relay bind rejected" {
    return Err(xerr.XnetError.Invalid(f"bind rejection text {reason} is not uniform"))
  }
  Ok(reason)
}

proc expect_rejected(conn: TcpConnection, fragment: Str) -> Result[Str, Error] {
  let frame = client.recv_frame(conn, 5s)?
  if frame.kind != .Rejected { return Err(xerr.XnetError.Invalid("relay did not reject the frame")) }
  let reason = frames.rejected_text(frame)?
  if reason.find(fragment) == null {
    return Err(xerr.XnetError.Invalid(f"rejection reason {reason} does not contain {fragment}"))
  }
  Ok(reason)
}

proc opaque_beta(port: Int, ca: Str, grant_text: Str, marker: Str, ready_file: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let conn = connect(port, ca)?
  defer { let _ = conn.close() }
  let token = fresh_grant(key, "beta")?
  let bound = client.bind(conn, "beta", token, 5s)?
  assert bound == "beta"
  fp"{ready_file}".write("ready")?
  print "PASS relay-opaque beta bind device=beta"
  let expected = [wg_init(marker)?, wg_response(marker)?, wg_transport(marker)?]
  for index in range(3) {
    let got = client.recv_deliver(conn, 8s)?
    assert got.from == "alpha" and got.to == "beta"
    assert got.payload == expected[index]
    print f"PASS relay-opaque alpha->beta frame={alpha_frame_name(index)} bytes={got.payload.len()} marker_roundtrip=yes marker={marker}"
  }
  let replies = [wg_transport(marker)?, wg_init(marker)?, wg_response(marker)?]
  for index in range(3) {
    client.send_payload(conn, "beta", "alpha", replies[index], 5s)?
    print f"PASS relay-opaque beta->alpha frame={beta_frame_name(index)} bytes={replies[index].len()} marker_embedded=yes"
  }
  Ok(())
}

proc opaque_alpha(port: Int, ca: Str, grant_text: Str, marker: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let conn = connect(port, ca)?
  defer { let _ = conn.close() }
  let token = fresh_grant(key, "alpha")?
  let bound = client.bind(conn, "alpha", token, 5s)?
  assert bound == "alpha"
  print "PASS relay-opaque alpha bind device=alpha"
  let payloads = [wg_init(marker)?, wg_response(marker)?, wg_transport(marker)?]
  for index in range(3) {
    client.send_payload(conn, "alpha", "beta", payloads[index], 5s)?
    print f"PASS relay-opaque alpha->beta frame={alpha_frame_name(index)} bytes={payloads[index].len()} marker_embedded=yes"
  }
  let expected = [wg_transport(marker)?, wg_init(marker)?, wg_response(marker)?]
  for index in range(3) {
    let got = client.recv_deliver(conn, 8s)?
    assert got.from == "beta" and got.to == "alpha"
    assert got.payload == expected[index]
    print f"PASS relay-opaque beta->alpha frame={beta_frame_name(index)} bytes={got.payload.len()} marker_roundtrip=yes marker={marker}"
  }
  Ok(())
}

proc admission(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let valid = connect(port, ca)?
  let valid_token = fresh_grant(key, "alpha")?
  let bound = client.bind(valid, "alpha", valid_token, 5s)?
  assert bound == "alpha"
  let _ = valid.close()
  print "PASS relay-admission valid_grant_bound device=alpha"

  let tampered_conn = connect(port, ca)?
  let good = fresh_grant(key, "alpha")?
  let last = good.byte_at(good.len() - 1) ?? 0
  let tampered = bytes.concat([good.slice(0, good.len() - 1), bytes.from_ints([(last + 1) % 256])?])
  client.send_frame(tampered_conn, .Bind, "alpha", null, tampered, 5s)?
  let tampered_reason = expect_bind_rejected(tampered_conn)?
  let _ = tampered_conn.close()
  print f"PASS relay-admission tampered_grant_rejected reason={tampered_reason}"

  let expired_conn = connect(port, ca)?
  let now_ms = time.now()
  let expired_token = relay.issue_grant(key, "relay-a", "alpha", random.secure_bytes(relay.NONCE_BYTES)?, now_ms - 10000, now_ms - 5000)?
  client.send_frame(expired_conn, .Bind, "alpha", null, expired_token, 5s)?
  let expired_reason = expect_bind_rejected(expired_conn)?
  let _ = expired_conn.close()
  print f"PASS relay-admission expired_grant_rejected reason={expired_reason}"

  let ghost_conn = connect(port, ca)?
  client.send_frame(ghost_conn, .Bind, "ghost", null, fresh_grant(key, "ghost")?, 5s)?
  let ghost_reason = expect_bind_rejected(ghost_conn)?
  let _ = ghost_conn.close()
  print f"PASS relay-admission unknown_device_rejected reason={ghost_reason} uniform=yes"

  let first = connect(port, ca)?
  let reuse_token = fresh_grant(key, "alpha")?
  assert client.bind(first, "alpha", reuse_token, 5s)? == "alpha"
  let second = connect(port, ca)?
  client.send_frame(second, .Bind, "alpha", null, reuse_token, 5s)?
  let reused_reason = expect_bind_rejected(second)?
  let _ = second.close()
  let _ = first.close()
  print f"PASS relay-admission reused_grant_rejected reason={reused_reason}"

  let owner = connect(port, ca)?
  let owner_beta = connect(port, ca)?
  assert client.bind(owner, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  assert client.bind(owner_beta, "beta", fresh_grant(key, "beta")?, 5s)? == "beta"
  let duplicate = connect(port, ca)?
  client.send_frame(duplicate, .Bind, "alpha", null, fresh_grant(key, "alpha")?, 5s)?
  let duplicate_reason = expect_bind_rejected(duplicate)?
  let _ = duplicate.close()
  client.send_payload(owner, "alpha", "beta", bytes.from_text("still-owner"), 5s)?
  let delivered = client.recv_deliver(owner_beta, 5s)?
  assert delivered.from == "alpha" and delivered.to == "beta"
  let _ = owner.close()
  let _ = owner_beta.close()
  print f"PASS relay-admission duplicate_bind_rejected reason={duplicate_reason} owner_kept=yes"

  let unbound = connect(port, ca)?
  client.send_frame(unbound, .Send, "alpha", "beta", bytes.from_text("unbound"), 5s)?
  let unbound_reason = expect_rejected(unbound, "no relay binding")?
  let _ = unbound.close()
  print f"PASS relay-admission unbound_sender_rejected reason={unbound_reason}"

  let oversized = connect(port, ca)?
  let declared = 2 * id.NAME_BYTES + wire.RELAY_BYTES + 4
  client.send_raw(oversized, bytes.pack_be(declared, 4)?, 5s)?
  let oversized_reason = expect_rejected(oversized, "exceeds RELAY_BYTES")?
  let _ = oversized.close()
  print f"PASS relay-admission oversized_frame_rejected reason={oversized_reason}"
  Ok(())
}

proc binding_expiry(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let beta = connect(port, ca)?
  let alpha = connect(port, ca)?
  defer {
    let _ = alpha.close()
    let _ = beta.close()
  }
  assert client.bind(beta, "beta", fresh_grant(key, "beta")?, 5s)? == "beta"
  assert client.bind(alpha, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  let _ = time.sleep(450ms)?
  client.send_payload(alpha, "alpha", "beta", bytes.from_text("after-binding-expiry"), 5s)?
  let alpha_reason = expect_rejected(alpha, "expired")?
  print f"PASS relay-binding-expiry sender_rejected reason={alpha_reason}"
  client.send_payload(beta, "beta", "alpha", bytes.from_text("after-binding-expiry"), 5s)?
  let beta_reason = expect_rejected(beta, "expired")?
  print f"PASS relay-binding-expiry peer_rejected reason={beta_reason}"
  Ok(())
}

proc quota(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let beta = connect(port, ca)?
  let alpha = connect(port, ca)?
  defer {
    let _ = alpha.close()
    let _ = beta.close()
  }
  assert client.bind(beta, "beta", fresh_grant(key, "beta")?, 5s)? == "beta"
  assert client.bind(alpha, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  let first_payload = bytes.zero(80)?
  client.send_payload(alpha, "alpha", "beta", first_payload, 5s)?
  let delivered = client.recv_deliver(beta, 5s)?
  assert delivered.from == "alpha" and delivered.to == "beta" and delivered.payload == first_payload
  print f"PASS relay-quota first_frame_forwarded bytes={first_payload.len()}"
  let over_payload = bytes.zero(50)?
  client.send_payload(alpha, "alpha", "beta", over_payload, 5s)?
  let reason = expect_rejected(alpha, "quota")?
  print f"PASS relay-quota excess_frame_rejected bytes={over_payload.len()} reason={reason}"
  let got_none = try { client.recv_frame(beta, 100ms)? }
  match got_none {
    Ok(_) => { return Err(xerr.XnetError.Invalid("over-quota frame was delivered")) }
    Err(_) => ()
  }
  Ok(())
}

proc backpressure(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let beta = connect(port, ca)?
  let alpha = connect(port, ca)?
  defer {
    let _ = alpha.close()
    let _ = beta.close()
  }
  assert client.bind(beta, "beta", fresh_grant(key, "beta")?, 5s)? == "beta"
  assert client.bind(alpha, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  let big = bytes.zero(60000)?
  var reason = ""
  var sent = 0
  var stop_send = false
  while sent < 400 and reason == "" and !stop_send {
    match (try { client.send_payload(alpha, "alpha", "beta", big, 5s)? }) {
      Ok(_) => {
        sent += 1
        match (try { client.recv_frame(alpha, 1ms)? }) {
          Ok(frame) => {
            if frame.kind == .Rejected { reason = frames.rejected_text(frame)? }
          }
          Err(_) => ()
        }
      }
      Err(_) => { stop_send = true }
    }
  }
  if reason == "" {
    match (try { client.recv_frame(alpha, 3s)? }) {
      Ok(frame) => {
        if frame.kind == .Rejected { reason = frames.rejected_text(frame)? }
      }
      Err(_) => ()
    }
  }
  if reason.find("queue is full") == null {
    return Err(xerr.XnetError.Invalid(f"backpressure was not enforced, reason={reason}"))
  }
  print f"PASS relay-backpressure frames_sent={sent} payload_bytes=60000 reason={reason}"
  Ok(())
}

proc hardening(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let alpha = connect(port, ca)?
  let beta = connect(port, ca)?
  defer {
    let _ = alpha.close()
    let _ = beta.close()
  }
  assert client.bind(alpha, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  assert client.bind(beta, "beta", fresh_grant(key, "beta")?, 5s)? == "beta"
  let duplicate = connect(port, ca)?
  client.send_frame(duplicate, .Bind, "alpha", null, fresh_grant(key, "alpha")?, 5s)?
  let reason = expect_bind_rejected(duplicate)?
  let _ = duplicate.close()
  client.send_payload(alpha, "alpha", "beta", bytes.from_text("after-duplicate"), 5s)?
  let got = client.recv_deliver(beta, 5s)?
  assert got.from == "alpha" and got.to == "beta" and got.payload == bytes.from_text("after-duplicate")
  print f"PASS relay-hardening duplicate-bind-rejected reason={reason} owner-binding-kept=yes"
  Ok(())
}

proc stall(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let raw = net.connect("127.0.0.1", port, timeout: 3s)?
  defer { let _ = raw.close() }
  let _ = time.sleep(120ms)?
  let started = time.monotonic()?
  let alpha = connect(port, ca)?
  let beta = connect(port, ca)?
  defer {
    let _ = alpha.close()
    let _ = beta.close()
  }
  assert client.bind(alpha, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  assert client.bind(beta, "beta", fresh_grant(key, "beta")?, 5s)? == "beta"
  client.send_payload(alpha, "alpha", "beta", bytes.from_text("after-stall"), 5s)?
  let got = client.recv_deliver(beta, 5s)?
  assert got.from == "alpha" and got.to == "beta"
  let elapsed_ms = (time.monotonic()? - started) / 1000000
  print f"PASS relay-hardening stalled-tls-handshake-did-not-block elapsed_ms={elapsed_ms} delivered=yes"
  Ok(())
}

proc cap(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let first = connect(port, ca)?
  assert client.bind(first, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  let second = client.connect_tls("127.0.0.1", port, "localhost", fp"{ca}", 1s)
  assert second is Err(_)
  client.keepalive(first, "alpha", 5s)?
  let _ = first.close()
  print "PASS relay-hardening connection-cap-excess-closed first-session-kept=yes"
  Ok(())
}

proc idle(port: Int, ca: Str, grant_text: Str) -> Result[Unit, Error] {
  let key = id.key_from_text(grant_text)?
  let silent = connect(port, ca)?
  let _ = time.sleep(500ms)?
  let now_ms = time.now()
  let bind_outcome = try { client.bind(silent, "alpha", fresh_grant(key, "alpha")?, 1s)? }
  assert bind_outcome is Err(_)
  let _ = silent.close()
  print "PASS relay-hardening unauthenticated-timeout closed-silent-connection=yes"
  let bound = connect(port, ca)?
  assert client.bind(bound, "alpha", fresh_grant(key, "alpha")?, 5s)? == "alpha"
  let _ = time.sleep(500ms)?
  let _ = try { client.keepalive(bound, "alpha", 500ms) }
  let recv_outcome = try { client.recv_frame(bound, 500ms)? }
  match recv_outcome {
    Ok(_) => { return Err(xerr.XnetError.Invalid("idle bound connection stayed open")) }
    Err(_) => ()
  }
  let _ = bound.close()
  print "PASS relay-hardening idle-timeout closed-bound-connection=yes"
  Ok(())
}

proc usage() {
  eprint "usage: scenarios.xsh SUBCOMMAND ..."
  exit 2
}

if args.len() < 2 { usage() }
let command = args[0]
let port = args[1].parse_int() ?? -1
if port < 1 or port > 65535 { usage() }
let outcome = match command {
  "opaque-beta" => {
    if args.len() != 6 { usage() }
    opaque_beta(port, args[2], args[3], args[4], args[5])
  }
  "opaque-alpha" => {
    if args.len() != 5 { usage() }
    opaque_alpha(port, args[2], args[3], args[4])
  }
  "admission" => {
    if args.len() != 4 { usage() }
    admission(port, args[2], args[3])
  }
  "binding-expiry" => {
    if args.len() != 4 { usage() }
    binding_expiry(port, args[2], args[3])
  }
  "quota" => {
    if args.len() != 4 { usage() }
    quota(port, args[2], args[3])
  }
  "backpressure" => {
    if args.len() != 4 { usage() }
    backpressure(port, args[2], args[3])
  }
  "hardening" => {
    if args.len() != 4 { usage() }
    hardening(port, args[2], args[3])
  }
  "stall" => {
    if args.len() != 4 { usage() }
    stall(port, args[2], args[3])
  }
  "cap" => {
    if args.len() != 4 { usage() }
    cap(port, args[2], args[3])
  }
  "idle" => {
    if args.len() != 4 { usage() }
    idle(port, args[2], args[3])
  }
  else => Err(xerr.XnetError.Invalid(f"unknown scenario {command}"))
}
match outcome {
  Ok(_) => ()
  Err(problem) => {
    eprint f"scenario {command} failed: {problem.message}"
    exit 1
  }
}
