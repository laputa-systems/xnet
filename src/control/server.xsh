##! Controller control-channel service: authenticated sync, enrollment, key
##! rotation, map generation, payload delivery and bounded refusals.
##!
##! Each accepted TLS connection receives a fresh 32-byte challenge in Hello,
##! then exactly one request frame. Authentication signatures are verified
##! against the registry's device control key; successes renew leases, build a
##! snapshot or delta relative to the controller's last cached map for that
##! device, attach policy/DNS/route/relay payloads, and update the cache. Every
##! refusal is a bounded Refused frame with a mapped reason code.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.payloads as payloads
use contracts.policy as pol
use contracts.relay as relay
use contracts.routes as rtx
use contracts.wire as wire
use control.config as configx
use control.enroll as ctrl
use control.keys as keys
use control.protocol as proto
use net
use random
use sqlite
use store.registry as reg
use time
use unix

const IO_TIMEOUT = 10s
const HANDSHAKE_TIMEOUT = 10s
const ACCEPT_POLL = 200ms

## One decoded client request on a control session.
export enum SessionRequest {
  Acknowledge(proto.AuthRequest),
  Enroll(proto.EnrollRequest),
  Rotate(proto.RotateRequest),
}

## One encoded server reply frame.
export type ServerReply = {kind: wire.ControlKind, body: Bytes}

## Result of handling one request, including the updated per-device cache.
export type HandleOutcome = {reply: ServerReply, cache: Map[ctl.PeerMap]}

## Options for the bounded serve loop.
export type ServeOptions = {
  stop_file: Str?,
  ready_file: Str?,
  max_sessions: Int,
  max_lifetime_ms: Int,
  handle_signals: Bool,
}

## Default serve options: no stop file, unlimited sessions and lifetime.
export pure default_options() -> ServeOptions {
  ServeOptions(
    stop_file: null, ready_file: null, max_sessions: 0, max_lifetime_ms: 0, handle_signals: false,
  )
}

type PayloadSection = {
  payloads: proto.Payloads,
  relay: proto.RelayOffer?,
  addresses: List[Str],
  active_devices: List[Str],
}

pure clip_text(text: Str) -> Str {
  if text.byte_len() <= 200 { return text }
  "controller refused request"
}

pure failure_text(failure: Error) -> Str {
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

## Encodes one bounded Refused reply.
export pure refused_reply(reason: proto.RefusalReason, text: Str) -> Result[ServerReply, Error] {
  let body = proto.encode_refused(proto.reason_to_code(reason), clip_text(text))?
  Ok(ServerReply(kind: .Refused, body:))
}

pure refused_outcome(
  reason: proto.RefusalReason,
  text: Str,
  cache: Map[ctl.PeerMap],
) -> Result[HandleOutcome, Error] {
  let reply = refused_reply(reason, text)?
  Ok(HandleOutcome(reply:, cache:))
}

pure cached_base(cache: Map[ctl.PeerMap], device: Str, has_generation: Int) -> ctl.PeerMap? {
  guard let cached = cache.get(device) else { return null }
  if cached.generation == has_generation { cached } else { null }
}

pure min_int(left: Int, right: Int) -> Int {
  if left < right { left } else { right }
}

pure without_continuity(snapshot: ctl.Snapshot) -> ctl.Snapshot {
  ctl.Snapshot(
    generation: snapshot.generation, issued_ms: snapshot.issued_ms,
    expires_ms: snapshot.expires_ms, self: snapshot.self, peers: snapshot.peers,
    continuity: [],
  )
}

proc update_cache(
  cache: Map[ctl.PeerMap],
  device: Str,
  update: ctl.Update?,
  now_ms: Int,
) -> Result[Map[ctl.PeerMap], Error] {
  var next: Map[ctl.PeerMap] = {}
  for {key: name, value} in cache { next[name] = value }
  if let actual = update {
    match actual {
      ctl.Full(snapshot) => {
        next[device] = ctl.apply(null, .Full(without_continuity(snapshot)), now_ms)?
      }
      ctl.Incremental(delta) => {
        guard let old = cache.get(device) else {
          return Err(xerr.XnetError.Invalid("delta response has no cached base map"))
        }
        next[device] = ctl.apply(old, .Incremental(delta), now_ms)?
      }
    }
  }
  Ok(next)
}

## Registry addresses and lease-live active device names at `now_ms`.
export type PayloadContext = {addresses: List[Str], active_devices: List[Str]}

## Builds the mesh address list and lease-live active device names.
export proc payload_context(db: SqliteDb, now_ms: Int) -> Result[PayloadContext, Error] {
  let devices = reg.list_devices(db)?
  let live = reg.active_devices(db, now_ms)?
  var active_devices: List[Str] = []
  for entry in live { active_devices = [@active_devices, entry.device.device] }
  var addresses: List[Str] = []
  for entry in devices {
    addresses = [@addresses, entry.v4, entry.v6]
  }
  Ok(PayloadContext(addresses:, active_devices:))
}

## Builds the stored payload fields, filtering out individual routes whose
## owner is no longer active and lease-live at the context time.
export proc stored_payloads(db: SqliteDb, context: PayloadContext) -> Result[proto.Payloads, Error] {
  let policy = reg.get_policy(db)?
  let zone_opt = reg.get_zone(db)?
  var zone: dnsx.Zone? = null
  var split: List[dnsx.SplitRule]? = null
  if let stored_zone = zone_opt {
    let rules = reg.list_split_rules(db)?
    let _ = dnsx.validate_split(rules, stored_zone)?
    zone = stored_zone
    split = rules
  }
  var route_list: List[rtx.Route] = []
  let stored_routes = reg.list_routes(db)?
  for route in stored_routes {
    match rtx.validate_routes([route], context.addresses, context.active_devices) {
      Ok(_) => { route_list = [@route_list, route] }
      Err(_) => ()
    }
  }
  let routes_field: List[rtx.Route]? = route_list
  Ok(proto.Payloads(policy:, zone:, split:, routes: routes_field))
}

proc build_payloads(
  db: SqliteDb,
  config: configx.ControllerConfig,
  device: Str,
  now_ms: Int,
) -> Result[PayloadSection, Error] {
  let context = payload_context(db, now_ms)?
  let fields = stored_payloads(db, context)?
  var relay_offer: proto.RelayOffer? = null
  if configx.relay_enabled(config) {
    guard let relay_name = config.relay_name else { return Err(xerr.XnetError.Invalid("relay_name is missing")) }
    guard let relay_address = config.relay_address else {
      return Err(xerr.XnetError.Invalid("relay_address is missing"))
    }
    guard let relay_port = config.relay_port else {
      return Err(xerr.XnetError.Invalid("relay_port is missing"))
    }
    let relay_key = configx.relay_key_bytes(config)?
    let nonce = random.secure_bytes(relay.NONCE_BYTES)?
    let grant = relay.issue_grant(
      relay_key, relay_name, device, nonce, now_ms, now_ms + relay.GRANT_MAX_MS,
    )?
    let ca = configx.relay_ca_sha256(config)?
    relay_offer = proto.RelayOffer(
      name: relay_name,
      endpoint: ctl.Endpoint(address: relay_address, port: relay_port, family: .V4),
      ca_sha256: ca, grant: grant,
    )
  }
  Ok(PayloadSection(
    payloads: fields, relay: relay_offer,
    addresses: context.addresses, active_devices: context.active_devices,
  ))
}

proc handle_acknowledge(
  db: SqliteDb,
  config: configx.ControllerConfig,
  auth: proto.AuthRequest,
  challenge: Bytes,
  now_ms: Int,
  cache: Map[ctl.PeerMap],
) -> Result[HandleOutcome, Error] {
  let found = reg.get_device(db, auth.device)?
  guard let device = found else {
    return refused_outcome(.Unauthenticated, "unknown device", cache)
  }
  if !device.active or device.revoked_at_ms != null {
    return refused_outcome(.Revoked, "device is revoked", cache)
  }
  let message = proto.auth_message(challenge, auth.nonce, auth.device)?
  guard keys.verify_ed25519(device.control_key, message, auth.signature)? else {
    return refused_outcome(.Unauthenticated, "authentication signature does not verify", cache)
  }
  let lease_opt = reg.get_lease(db, device.device)?
  guard let lease = lease_opt else {
    return refused_outcome(.Expired, "device has no lease", cache)
  }
  if now_ms >= lease.expires_ms {
    return refused_outcome(.Expired, "device lease has expired", cache)
  }
  let window = lease.expires_ms - lease.issued_ms
  let remaining = lease.expires_ms - now_ms
  var current_lease = lease
  if remaining * 2 < window {
    current_lease = ctrl.renew(db, device.device, now_ms, now_ms + config.lease_ms)?
  }
  let issued_ms = now_ms
  let expires_ms = min_int(now_ms + config.lease_ms, current_lease.expires_ms)
  if expires_ms <= issued_ms {
    return refused_outcome(.Expired, "device lease has expired", cache)
  }
  let generation = reg.generation(db)?
  var base = cached_base(cache, device.device, auth.has_generation)
  var working_cache = cache
  if base == null {
    base = reg.load_served_map(db, device.device, auth.has_generation)?
    if let loaded = base { working_cache[device.device] = loaded }
  }
  var update: ctl.Update? = null
  if auth.has_generation == generation and base == null {
    update = null
  } else {
    update = ctrl.update_for(db, device.device, base, issued_ms, expires_ms, now_ms)?
  }
  let status = if let actual = update {
    match actual {
      ctl.Full(snapshot) => {
        let _ = snapshot
        proto.Snapshot
      }
      ctl.Incremental(delta) => {
        let _ = delta
        proto.Delta
      }
    }
  } else {
    proto.UpToDate
  }
  let section = build_payloads(db, config, device.device, now_ms)?
  let response = proto.MapResponse(
    status:, generation:, update:, payloads: section.payloads, relay: section.relay,
  )
  let body = proto.encode_map_response(response, section.addresses, section.active_devices)?
  let next_cache = update_cache(working_cache, device.device, update, now_ms)?
  Ok(HandleOutcome(
    reply: ServerReply(kind: proto.map_kind(status), body:), cache: next_cache,
  ))
}

proc handle_enroll(
  db: SqliteDb,
  config: configx.ControllerConfig,
  request: proto.EnrollRequest,
  challenge: Bytes,
  now_ms: Int,
  cache: Map[ctl.PeerMap],
) -> Result[HandleOutcome, Error] {
  let message = proto.auth_message(challenge, request.auth_nonce, request.device)?
  guard keys.verify_ed25519(request.control_key, message, request.auth_signature)? else {
    return refused_outcome(.Unauthenticated, "authentication signature does not verify", cache)
  }
  let invitation_opt = reg.get_invitation(db, request.invitation_id)?
  guard let invitation = invitation_opt else {
    return refused_outcome(.Denied, "unknown invitation", cache)
  }
  if invitation.used_by != null {
    return refused_outcome(.Denied, "invitation was already used", cache)
  }
  if now_ms >= invitation.expires_ms {
    return refused_outcome(.Expired, "invitation has expired", cache)
  }
  if !ctl.invitation_live(invitation, now_ms) {
    return refused_outcome(.Denied, "invitation is not live", cache)
  }
  let lease_expires = now_ms + config.lease_ms
  let enrolled = ctrl.enroll(
    db, request.invitation_id, request.device, request.control_key, request.wg_key,
    request.binding, request.enroll_proof, now_ms, lease_expires,
  )?
  let snapshot = enrolled.map
  let body = proto.encode_enroll_result(snapshot)?
  let cache_update: ctl.Update = .Full(snapshot)
  let next_cache = update_cache(cache, request.device, cache_update, now_ms)?
  Ok(HandleOutcome(
    reply: ServerReply(kind: .EnrollResult, body:), cache: next_cache,
  ))
}

proc handle_rotate(
  db: SqliteDb,
  config: configx.ControllerConfig,
  request: proto.RotateRequest,
  challenge: Bytes,
  now_ms: Int,
  cache: Map[ctl.PeerMap],
) -> Result[HandleOutcome, Error] {
  let found = reg.get_device(db, request.device)?
  guard let device = found else {
    return refused_outcome(.Unauthenticated, "unknown device", cache)
  }
  if !device.active or device.revoked_at_ms != null {
    return refused_outcome(.Revoked, "device is revoked", cache)
  }
  let message = proto.auth_message(challenge, request.nonce, request.device)?
  guard keys.verify_ed25519(device.control_key, message, request.auth_signature)? else {
    return refused_outcome(.Unauthenticated, "authentication signature does not verify", cache)
  }
  let lease_opt = reg.get_lease(db, request.device)?
  guard let lease = lease_opt else {
    return refused_outcome(.Expired, "device has no lease", cache)
  }
  if now_ms >= lease.expires_ms {
    return refused_outcome(.Expired, "device lease has expired", cache)
  }
  let _ = ctrl.rotate(
    db, request.device, request.new_control_key, request.new_wg_key,
    request.new_binding, request.rotation_proof, now_ms,
  )?
  let window = lease.expires_ms - lease.issued_ms
  let remaining = lease.expires_ms - now_ms
  var current_lease = lease
  if remaining * 2 < window {
    current_lease = ctrl.renew(db, request.device, now_ms, now_ms + config.lease_ms)?
  }
  let issued_ms = now_ms
  let expires_ms = min_int(now_ms + config.lease_ms, current_lease.expires_ms)
  if expires_ms <= issued_ms {
    return refused_outcome(.Expired, "device lease has expired", cache)
  }
  var cached_opt: ctl.PeerMap? = null
  match cache.get(request.device) {
    Ok(cached) => {
      if cached.self.device == request.device { cached_opt = cached }
    }
    Err(_) => ()
  }
  var update_opt: ctl.Update? = null
  if let base = cached_opt {
    update_opt = ctrl.update_for(db, request.device, base, issued_ms, expires_ms, now_ms)?
  } else {
    let rotated_snapshot = ctrl.rotated_snapshot_for(
      db, request.device, issued_ms, expires_ms, now_ms,
    )?
    let update: ctl.Update? = .Full(rotated_snapshot)
    update_opt = update
  }
  guard let update = update_opt else {
    return refused_outcome(.Internal, "rotation produced no snapshot", cache)
  }
  var snapshot_ok = false
  match update {
    ctl.Full(snapshot) => {
      let _ = snapshot
      snapshot_ok = true
    }
    ctl.Incremental(delta) => {
      let _ = delta
    }
  }
  if !snapshot_ok {
    return refused_outcome(.Internal, "rotation did not produce a full snapshot", cache)
  }
  let generation = reg.generation(db)?
  let section = build_payloads(db, config, request.device, now_ms)?
  let response = proto.MapResponse(
    status: .Snapshot, generation:, update:, payloads: section.payloads, relay: section.relay,
  )
  let body = proto.encode_map_response(response, section.addresses, section.active_devices)?
  let next_cache = update_cache(cache, request.device, update, now_ms)?
  Ok(HandleOutcome(
    reply: ServerReply(kind: .MapSnapshot, body:), cache: next_cache,
  ))
}

proc handle_inner(
  db: SqliteDb,
  config: configx.ControllerConfig,
  request: SessionRequest,
  challenge: Bytes,
  now_ms: Int,
  cache: Map[ctl.PeerMap],
) -> Result[HandleOutcome, Error] {
  if challenge.len() != proto.CHALLENGE_BYTES {
    return refused_outcome(.Malformed, "invalid server challenge", cache)
  }
  match request {
    Acknowledge(auth) => handle_acknowledge(db, config, auth, challenge, now_ms, cache)
    Enroll(request_body) => handle_enroll(db, config, request_body, challenge, now_ms, cache)
    Rotate(request_body) => handle_rotate(db, config, request_body, challenge, now_ms, cache)
  }
}

## Handles one decoded control request at `now_ms` and returns the reply to
## send plus the updated per-device map cache. Every request failure becomes a
## bounded Refused reply with a mapped reason code.
export proc handle(
  db: SqliteDb,
  config: configx.ControllerConfig,
  request: SessionRequest,
  challenge: Bytes,
  now_ms: Int,
  cache: Map[ctl.PeerMap],
) -> Result[HandleOutcome, Error] {
  if now_ms < 0 { return refused_outcome(.Malformed, "controller time is not negative", cache) }
  let outcome = try { handle_inner(db, config, request, challenge, now_ms, cache)? }
  match outcome {
    Ok(handled) => Ok(handled)
    Err(failure) => {
      let reason = proto.refusal_reason(failure)
      let reply = refused_reply(reason, failure_text(failure))?
      Ok(HandleOutcome(reply:, cache:))
    }
  }
}

proc decode_request(frame: wire.ControlFrame) -> Result[SessionRequest, Error] {
  match frame.kind {
    wire.Acknowledge => {
      let request: SessionRequest = .Acknowledge(proto.decode_acknowledge(frame.body)?)
      Ok(request)
    }
    wire.Enroll => {
      let request: SessionRequest = .Enroll(proto.decode_enroll(frame.body)?)
      Ok(request)
    }
    wire.Rotate => {
      let request: SessionRequest = .Rotate(proto.decode_rotate(frame.body)?)
      Ok(request)
    }
    else => Err(xerr.XnetError.Invalid("unsupported control request frame"))
  }
}

proc serve_connection(
  conn: TcpConnection,
  db: SqliteDb,
  config: configx.ControllerConfig,
  cache: Map[ctl.PeerMap],
) -> Result[Map[ctl.PeerMap], Error] {
  defer { let _ = conn.close() }
  match conn.tls_accept(
    cert_chain: fp"{config.cert_chain}", key: fp"{config.key}", timeout: HANDSHAKE_TIMEOUT,
  ) {
    Ok(_) => ()
    Err(failure) => {
      return Err(xerr.XnetError.Denied(f"controller TLS accept failed: {failure.message}"))
    }
  }
  let challenge = random.secure_bytes(proto.CHALLENGE_BYTES)?
  proto.send_frame(conn, .Hello, proto.encode_hello(challenge)?, IO_TIMEOUT)?
  let frame = proto.read_frame(conn, IO_TIMEOUT)?
  let request = match decode_request(frame) {
    Ok(parsed) => parsed
    Err(failure) => {
      let reply = refused_reply(proto.refusal_reason(failure), failure_text(failure))?
      let _ = proto.send_frame(conn, reply.kind, reply.body, IO_TIMEOUT)
      return Ok(cache)
    }
  }
  match handle(db, config, request, challenge, time.now(), cache) {
    Ok(handled) => {
      proto.send_frame(conn, handled.reply.kind, handled.reply.body, IO_TIMEOUT)?
      Ok(handled.cache)
    }
    Err(failure) => {
      let reply = refused_reply(proto.refusal_reason(failure), failure_text(failure))?
      let _ = proto.send_frame(conn, reply.kind, reply.body, IO_TIMEOUT)
      Ok(cache)
    }
  }
}

proc should_stop(options: ServeOptions, sessions: Int, started_ns: Int) -> Result[Bool, Error] {
  if options.max_sessions > 0 and sessions >= options.max_sessions { return Ok(true) }
  if options.max_lifetime_ms > 0 {
    let elapsed = (time.monotonic()? - started_ns) / 1000000
    if elapsed >= options.max_lifetime_ms { return Ok(true) }
  }
  if let stop = options.stop_file {
    let kind = fp"{stop}".kind()?
    if kind != null { return Ok(true) }
  }
  if options.handle_signals {
    let pending = unix.take_signals()?
    if !pending.is_empty() { return Ok(true) }
  }
  Ok(false)
}

## Runs the controller service with bounded options until the stop file
## appears, `max_sessions` connections have been handled, the lifetime elapses
## or a captured signal arrives.
export proc serve_with(
  config: configx.ControllerConfig,
  options: ServeOptions,
) -> Result[Unit, Error] {
  let checked = configx.validate_config(config)?
  let _ = configx.require_regular_file(fp"{checked.cert_chain}", "cert_chain")?
  let _ = configx.require_private_file(fp"{checked.key}", "key")?
  let _ = configx.require_regular_file(fp"{checked.ca_file}", "ca_file")?
  let _ = configx.anchor(checked)?
  if configx.relay_enabled(checked) {
    let _ = configx.relay_ca_sha256(checked)?
  }
  if options.handle_signals {
    unix.signal_setup(["SIGINT", "SIGTERM"])?
  }
  let db = reg.open(fp"{checked.state_db}")?
  let listener = net.listen(checked.listen_host, checked.listen_port)?
  defer { let _ = listener.close() }
  print f"serving name={checked.name} listen={checked.listen_host}:{checked.listen_port}"
  if let ready = options.ready_file {
    fp"{ready}".write("ready\n")?
  }
  var cache: Map[ctl.PeerMap] = {}
  var sessions = 0
  let started = time.monotonic()?
  var running = true
  while running {
    if should_stop(options, sessions, started)? {
      running = false
      break
    }
    match listener.accept(timeout: ACCEPT_POLL) {
      Ok(conn) => {
        sessions += 1
        match serve_connection(conn, db, checked, cache) {
          Ok(next) => { cache = next }
          Err(_) => ()
        }
      }
      Err(NetError.Timeout {..}) => ()
      Err(failure) => {
        if should_stop(options, sessions, started)? {
          running = false
          break
        }
        return Err(xerr.XnetError.Denied(f"controller accept failed: {failure.message}"))
      }
    }
  }
  Ok(())
}

## Runs the controller service until a stop file appears, a duration elapses
## or the process is stopped.
export proc serve(config: configx.ControllerConfig) -> Result[Unit, Error] {
  serve_with(config, default_options())
}
