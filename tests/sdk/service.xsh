##! Listener ingest and session-tick security properties: silent drops for
##! unknown/unauthenticated Hellos, bounded low-order ephemeral handling,
##! Hello replay cache, rate limit, lease revalidation and bad-record bound.

use bytes
use contracts.control as ctl
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use contracts.wire as cwire
use control.keys as keys
use crypto
use net
use sdk.handshake as handshake
use sdk.service as service
use sdk.session as sess
use sdk.state as state
use sdk.wire as wire

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const BETA_SEED = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os="
const GAMMA_SEED = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
const CA_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

type LowHello = {body: Bytes, hello: Bytes}

type HelloCtx = {
  hello: handshake.BuiltHello,
  reply: wire.DecodedReply,
  reply_body: Bytes,
  client: sess.Session,
  sessions: Map[service.ServiceSession],
  replays: service.HelloReplayCache,
  rate: service.HelloRate,
}

type ResetFrames = {session: sess.Session, reasons: List[wire.ResetReason]}

type Fixture = {
  service: service.RegisteredService,
  beta: state.DeviceState,
  alpha: state.DeviceState,
  target: TcpListener,
}

proc make_peer(seed: Str, device: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer] {
  let control = id.key_from_text(keys.ed_public(seed)?)?
  let wg = keys.wg_keygen()?
  let wg_public = id.key_from_text(wg.public)?
  let binding = keys.sign(seed, ctl.binding_message(device, wg_public)?)?
  ctl.validate_peer(ctl.Peer(
    device: device, control_key: control, wg_key: wg_public, binding: binding,
    v4: v4, v6: v6, endpoints: [], expires_ms: expires_ms,
  ))
}

proc build_map(now_ms: Int, self_peer: ctl.Peer, peers: List[ctl.Peer], expires_ms: Int) -> Result[ctl.PeerMap] {
  let snapshot = ctl.Snapshot(
    generation: 1, issued_ms: now_ms - 1000, expires_ms: expires_ms,
    self: self_peer, peers: peers, continuity: [],
  )
  ctl.apply(null, .Full(snapshot), now_ms)
}

proc allow_policy(port: Int) -> pol.Policy {
  pol.Policy(rules: [
    pol.Rule(
      id: "alpha-to-beta", sources: ["alpha"], destinations: ["beta"], protocol: .Tcp,
      ports: [pol.PortRange(first: port, last: port)], action: .Accept,
    ),
  ])
}

proc device_state(device: Str, seed: Str, map: ctl.PeerMap, policy: pol.Policy) -> Result[state.DeviceState] {
  let config = node.AgentConfig(
    device: device, interface: "wg0", listen_port: 51820, wg_private_key: "",
    control_seed: seed,
    controller: node.ControllerConfig(
      address: "127.0.0.1", port: 1, server_name: "ctrl", ca_file: "/tmp/ca.pem", ca_sha256: CA_B64,
    ),
    adapter_binary: "/bin/true", state_dir: "/tmp/xnet-sdk-service-test",
    wg_bind_base: 51830, underlay_bind_base: 52840, lease_ms: 120000,
    underlay_peers: {}, relay_ca_file: null,
  )
  let control_public = id.key_from_text(keys.ed_public(seed)?)?
  let wg_public = bytes.zero(32)?
  Ok(state.DeviceState(
    device: device, config: config, map: map, policy: policy, relay: null,
    self_public: control_public, wg_public: wg_public,
    map_signature: state.map_signature(config), persisted_high_water_ms: map.high_water_ms,
  ))
}

proc fixture(now_ms: Int, expires_ms: Int) -> Result[Fixture] {
  let alpha = make_peer(ALPHA_SEED, "alpha", "100.64.0.1", "fd00::1", expires_ms)?
  let beta = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", expires_ms)?
  let gamma = make_peer(GAMMA_SEED, "gamma", "100.64.0.3", "fd00::3", expires_ms)?
  let alpha_map = build_map(now_ms, alpha, [beta, gamma], expires_ms)?
  let beta_map = build_map(now_ms, beta, [alpha, gamma], expires_ms)?
  let target = net.listen("127.0.0.1", 0)?
  let spec = service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: target.port,
  )
  let alpha_state = device_state("alpha", ALPHA_SEED, alpha_map, allow_policy(7000))?
  let beta_state = device_state("beta", BETA_SEED, beta_map, allow_policy(7000))?
  Ok(Fixture(service: spec, beta: beta_state, alpha: alpha_state, target: target))
}

proc unsigned_low_order_hello(sid: Bytes) -> Result[LowHello] {
  let body = wire.encode_hello_fields(wire.HelloFields(
    sid: sid, ephemeral: bytes.zero(32)?, device: "alpha", service: "echo",
  ))?
  let auth = keys.sign(ALPHA_SEED, handshake.hello_sign_input(body)?)?
  Ok({body: body, hello: bytes.concat([body, auth])})
}

proc standard_ingest(
  state_value: state.DeviceState,
  spec: service.RegisteredService,
  sessions: Map[service.ServiceSession],
  replays: service.HelloReplayCache,
  rate: service.HelloRate,
  now_ms: Int,
  payload: Bytes,
  host: Str,
  port: Int,
) -> service.IngestResult {
  service.ingest_payload(
    state_value, spec, sessions, replays, 8, now_ms, payload, "direct", host, port, "", rate,
  )
}

test low_order_ephemeral_and_unauthenticated_unknown_hellos_are_bounded {
  let now_ms = 1000
  let fx = fixture(now_ms, 50000)?
  let sessions: Map[service.ServiceSession] = {}
  let replays = service.new_replay_cache()
  let rate = service.new_hello_rate()
  let beta_key = fx.beta.map.self.control_key

  # Unknown device: silent drop, no signed reply.
  let unknown = handshake.build_hello(GAMMA_SEED, "ghost", "echo")?
  let r1 = standard_ingest(fx.beta, fx.service, sessions, replays, rate, now_ms, unknown.hello, "127.0.0.1", 4444)
  assert r1.events.denied_unknown_peer == 1
  assert r1.events.accepted == 0 and r1.outgoing.len() == 0 and r1.sessions.len() == 0
  assert r1.events.target_failures == 0

  # Claimed map device signed by the wrong key: silent drop, no reply.
  let forged = handshake.build_hello(GAMMA_SEED, "alpha", "echo")?
  let r2 = standard_ingest(fx.beta, fx.service, sessions, r1.replays, r1.rate, now_ms, forged.hello, "127.0.0.1", 4444)
  assert r2.events.denied_unauthenticated == 1
  assert r2.events.accepted == 0 and r2.outgoing.len() == 0 and r2.sessions.len() == 0
  assert r2.events.target_failures == 0

  # Authorized peer with a low-order ephemeral gets a bounded signed bad-request
  # and never reaches the target or creates a session.
  let sid = bytes.from_ints([9 for _ in range(wire.SID_BYTES)])?
  let low = unsigned_low_order_hello(sid)?
  let r3 = standard_ingest(fx.beta, fx.service, sessions, r2.replays, r2.rate, now_ms, low.hello, "127.0.0.1", 4444)
  assert r3.events.denied_bad_request == 1
  assert r3.events.accepted == 0 and r3.sessions.len() == 0 and r3.events.target_failures == 0
  assert r3.outgoing.len() == 1
  let verified = handshake.verify_reply(r3.outgoing[0].payload, low.body, beta_key)?
  assert verified.reply.reason == .BadRequest
  assert wire.reason_token(verified.reply.reason) == "bad-request"

  # The listener still accepts a valid Hello afterwards.
  let valid = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let r4 = standard_ingest(fx.beta, fx.service, sessions, r3.replays, r3.rate, now_ms, valid.hello, "127.0.0.1", 4444)
  assert r4.events.accepted == 1 and r4.sessions.len() == 1 and r4.outgoing.len() == 1
  assert r4.events.target_failures == 0
  let _ = fx.target.close()
}

test hello_rate_limit_bounds_unverified_hellos {
  let now_ms = 1000
  let fx = fixture(now_ms, 50000)?
  let sessions: Map[service.ServiceSession] = {}
  let replays = service.new_replay_cache()
  var rate = service.new_hello_rate()
  let unknown = handshake.build_hello(GAMMA_SEED, "ghost", "echo")?
  var processed = 0
  var limited = 0
  var outgoing_total = 0
  var index = 0
  while index < service.HELLO_RATE_BURST + 8 {
    let result = standard_ingest(fx.beta, fx.service, sessions, replays, rate, now_ms, unknown.hello, "127.0.0.1", 4444)
    rate = result.rate
    processed += result.events.denied_unknown_peer
    limited += result.events.hello_rate_limited
    outgoing_total += result.outgoing.len()
    index += 1
  }
  assert processed == service.HELLO_RATE_BURST
  assert limited == 8
  assert outgoing_total == 0
  # A second later the bucket refills for legitimate clients.
  let refilled = standard_ingest(fx.beta, fx.service, sessions, replays, rate, now_ms + 1000, unknown.hello, "127.0.0.1", 4444)
  assert refilled.events.denied_unknown_peer == 1
  assert refilled.events.hello_rate_limited == 0
  let _ = fx.target.close()
}

test hello_replay_cache_survives_session_removal {
  let now_ms = 1000
  let fx = fixture(now_ms, 50000)?
  # Closed target port: an accepted Hello counts a target failure; a replay
  # must not attempt another target connection.
  let closed = net.listen("127.0.0.1", 0)?
  let closed_port = closed.port
  let _ = closed.close()
  let spec = service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: closed_port,
  )
  let sessions: Map[service.ServiceSession] = {}
  let replays = service.new_replay_cache()
  let rate = service.new_hello_rate()
  let built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let first = standard_ingest(fx.beta, spec, sessions, replays, rate, now_ms, built.hello, "127.0.0.1", 4444)
  assert first.events.accepted == 1 and first.events.target_failures == 1
  assert first.sessions.len() == 1 and first.outgoing.len() == 1
  let reply = first.outgoing[0].payload
  # Session removed (idle or reset): the same Hello bytes replay the cached
  # Reply, never reopening a target or a session.
  let removed: Map[service.ServiceSession] = {}
  let replay = standard_ingest(fx.beta, spec, removed, first.replays, first.rate, now_ms, built.hello, "127.0.0.1", 4444)
  assert replay.events.duplicate_hello == 1
  assert replay.events.accepted == 0 and replay.events.target_failures == 0
  assert replay.sessions.len() == 0 and replay.outgoing.len() == 1
  assert replay.outgoing[0].payload == reply
  # Same sid with different bytes is refused outright.
  let last_at = built.hello.len() - 1
  let last_value = built.hello.byte_at(last_at) ?? 0
  let flipped = if last_value == 0 { 1 } else { 0 }
  let tampered = bytes.concat([built.hello.slice(0, last_at), bytes.from_ints([flipped])?])
  let conflict = standard_ingest(fx.beta, spec, removed, replay.replays, replay.rate, now_ms, tampered, "127.0.0.1", 4444)
  assert conflict.events.bad_hello == 1 and conflict.events.accepted == 0
  assert conflict.sessions.len() == 0 and conflict.outgoing.len() == 0
  let _ = fx.target.close()
}

test hello_replay_reply_is_bound_to_accepted_source {
  let now_ms = 1000
  let fx = fixture(now_ms, 50000)?
  let closed = net.listen("127.0.0.1", 0)?
  let closed_port = closed.port
  let _ = closed.close()
  let spec = service.RegisteredService(
    name: "echo", port: 7000, target_host: "127.0.0.1", target_port: closed_port,
  )
  let sessions: Map[service.ServiceSession] = {}
  let built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let first = standard_ingest(
    fx.beta, spec, sessions, service.new_replay_cache(), service.new_hello_rate(),
    now_ms, built.hello, "127.0.0.1", 4444,
  )
  assert first.outgoing.len() == 1
  let reply = first.outgoing[0].payload
  let removed: Map[service.ServiceSession] = {}
  # A replay from another direct source port is dropped, never answered.
  let wrong = standard_ingest(
    fx.beta, spec, removed, first.replays, first.rate, now_ms, built.hello, "127.0.0.1", 5555,
  )
  assert wrong.events.bad_hello == 1 and wrong.events.duplicate_hello == 0
  assert wrong.outgoing.len() == 0 and wrong.sessions.len() == 0
  # Replay from the accepted source still returns the identical cached Reply.
  let same = standard_ingest(
    fx.beta, spec, removed, wrong.replays, wrong.rate, now_ms, built.hello, "127.0.0.1", 4444,
  )
  assert same.events.duplicate_hello == 1 and same.events.bad_hello == 0
  assert same.outgoing.len() == 1 and same.outgoing[0].payload == reply
  # Relay sources bind to the accepted device identity.
  let relay_built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let relay_first = service.ingest_payload(
    fx.beta, spec, removed, service.new_replay_cache(), 8, now_ms, relay_built.hello,
    "relay", "", 0, "alpha", service.new_hello_rate(),
  )
  assert relay_first.outgoing.len() == 1
  let relay_wrong = service.ingest_payload(
    fx.beta, spec, removed, relay_first.replays, 8, now_ms, relay_built.hello,
    "relay", "", 0, "gamma", relay_first.rate,
  )
  assert relay_wrong.events.bad_hello == 1 and relay_wrong.outgoing.len() == 0
  let relay_same = service.ingest_payload(
    fx.beta, spec, removed, relay_wrong.replays, 8, now_ms, relay_built.hello,
    "relay", "", 0, "alpha", relay_wrong.rate,
  )
  assert relay_same.outgoing.len() == 1
  assert relay_same.outgoing[0].payload == relay_first.outgoing[0].payload
  let _ = fx.target.close()
}

proc hello_and_reply(state_value: state.DeviceState, spec: service.RegisteredService, now_ms: Int) -> Result[HelloCtx] {
  let built = handshake.build_hello(ALPHA_SEED, "alpha", "echo")?
  let empty: Map[service.ServiceSession] = {}
  let result = standard_ingest(
    state_value, spec, empty, service.new_replay_cache(), service.new_hello_rate(),
    now_ms, built.hello, "127.0.0.1", 4444,
  )
  assert result.events.accepted == 1
  let decoded = handshake.verify_reply(
    result.outgoing[0].payload, built.body, state_value.map.self.control_key,
  )?
  let keys_client = handshake.client_keys(
    built.secret, decoded.reply.ephemeral, built.sid, built.body, decoded.body,
  )?
  Ok({
    hello: built, reply: decoded, reply_body: decoded.body,
    client: sess.new_session(built.sid, true, keys_client),
    sessions: result.sessions, replays: result.replays, rate: result.rate,
  })
}

proc server_reset_frames(outgoing: List[service.OutboundPayload], client: sess.Session) -> Result[ResetFrames] {
  var current = client
  var reasons: List[wire.ResetReason] = []
  for out in outgoing {
    let opened = sess.open_record(current, out.payload)?
    current = opened.session
    if opened.frame.kind == .Reset {
      let info = wire.decode_reset_data(opened.frame.data)?
      reasons += [info.reason]
    }
  }
  Ok({session: current, reasons: reasons})
}

test established_session_resets_when_map_and_peer_lease_expire {
  let now_ms = 1000
  let expires_ms = 50000
  let fx = fixture(now_ms, expires_ms)?
  let ctx = hello_and_reply(fx.beta, fx.service, now_ms)?
  # A record arriving after expiry is refused and marks the session for reset
  # without applying application data or sending an immediate reply.
  let frame = wire.Frame(kind: .Data, seq: 0, ack: 0, window: wire.RECV_WINDOW_BYTES, data: bytes.from_text("late"))
  var client = ctx.client
  let sealed = sess.seal_frame(client, frame)?
  client = sealed.session
  let expired_state = state.observe_state(fx.beta, expires_ms)
  let late = standard_ingest(
    expired_state, fx.service, ctx.sessions, ctx.replays, ctx.rate, expires_ms,
    sealed.record, "127.0.0.1", 4444,
  )
  assert late.events.frames_received == 0 and late.outgoing.len() == 0
  let sid_hex = ctx.hello.sid.hex()
  let marked = late.sessions.get(sid_hex)?
  assert marked.flow.reset_out != null
  let info = marked.flow.reset_out
  assert info.reason == .MapExpired

  # Ticks after expiry emit bounded Reset retries with MapExpired and then drop
  # the session, with no new packets from the peer.
  var sessions = late.sessions
  var reasons: List[wire.ResetReason] = []
  let first = service.advance_sessions(expired_state, fx.service, sessions, expires_ms, 300000)
  sessions = first.sessions
  assert first.events.resets_sent == 1 and first.events.sessions_reset == 0
  let opened1 = server_reset_frames(first.outgoing, client)?
  client = opened1.session
  reasons = reasons + opened1.reasons
  let second = service.advance_sessions(expired_state, fx.service, sessions, expires_ms + 100, 300000)
  sessions = second.sessions
  let opened2 = server_reset_frames(second.outgoing, client)?
  client = opened2.session
  reasons = reasons + opened2.reasons
  let third = service.advance_sessions(expired_state, fx.service, sessions, expires_ms + 300, 300000)
  sessions = third.sessions
  assert third.events.sessions_reset == 1 and sessions.len() == 0
  let opened3 = server_reset_frames(third.outgoing, client)?
  reasons = reasons + opened3.reasons
  assert reasons.len() == 3
  for reason in reasons { assert reason == .MapExpired }
  assert service.advance_sessions(expired_state, fx.service, sessions, expires_ms + 1000, 300000).outgoing.len() == 0
  let _ = fx.target.close()
}

test established_session_resets_on_revocation_and_policy_change {
  let now_ms = 1000
  let fx = fixture(now_ms, 50000)?
  # Peer removed from a newer map: reset with unknown-peer.
  let ctx = hello_and_reply(fx.beta, fx.service, now_ms)?
  let beta = make_peer(BETA_SEED, "beta", "100.64.0.2", "fd00::2", 50000)?
  let gamma = make_peer(GAMMA_SEED, "gamma", "100.64.0.3", "fd00::3", 50000)?
  let reduced_map = build_map(now_ms, beta, [gamma], 50000)?
  let reduced_state = device_state("beta", BETA_SEED, reduced_map, allow_policy(7000))?
  let advanced = service.advance_sessions(reduced_state, fx.service, ctx.sessions, now_ms + 1000, 300000)
  assert advanced.events.sessions_reset == 0
  let revoked = server_reset_frames(advanced.outgoing, ctx.client)?
  assert revoked.reasons == [wire.PeerUnknown]
  # The cheap per-record liveness path also marks a revoked peer for reset.
  let ctx3 = hello_and_reply(fx.beta, fx.service, now_ms)?
  let frame = wire.Frame(kind: .Data, seq: 0, ack: 0, window: wire.RECV_WINDOW_BYTES, data: bytes.from_text("late"))
  let sealed = sess.seal_frame(ctx3.client, frame)?
  let revoked_record = standard_ingest(
    reduced_state, fx.service, ctx3.sessions, ctx3.replays, ctx3.rate, now_ms + 10,
    sealed.record, "127.0.0.1", 4444,
  )
  assert revoked_record.events.frames_received == 0
  let marked = revoked_record.sessions.get(ctx3.hello.sid.hex())?
  let recorded = marked.flow.reset_out
  if let info = recorded {
    assert info.reason == .PeerUnknown
  } else {
    assert false
  }
  # Policy changed to deny alpha: reset with denied.
  let ctx2 = hello_and_reply(fx.beta, fx.service, now_ms)?
  let denied_policy = pol.Policy(rules: [])
  let deny_state = device_state("beta", BETA_SEED, fx.beta.map, denied_policy)?
  let denied = service.advance_sessions(deny_state, fx.service, ctx2.sessions, now_ms + 1000, 300000)
  let opened = server_reset_frames(denied.outgoing, ctx2.client)?
  assert opened.reasons == [wire.Denied]
  let _ = fx.target.close()
}

test duplicate_data_record_counts_application_bytes_once {
  let now_ms = 1000
  let fx = fixture(now_ms, 50000)?
  let ctx = hello_and_reply(fx.beta, fx.service, now_ms)?
  let payload = bytes.from_text("hello-dedup")?
  let frame = wire.Frame(kind: .Data, seq: 0, ack: 0, window: wire.RECV_WINDOW_BYTES, data: payload)
  let first_sealed = sess.seal_frame(ctx.client, frame)?
  let second_sealed = sess.seal_frame(first_sealed.session, frame)?
  let first = standard_ingest(
    fx.beta, fx.service, ctx.sessions, ctx.replays, ctx.rate, now_ms,
    first_sealed.record, "127.0.0.1", 4444,
  )
  assert first.events.frames_received == 1
  assert first.events.application_bytes_in == payload.len()
  let second = standard_ingest(
    fx.beta, fx.service, first.sessions, first.replays, first.rate, now_ms,
    second_sealed.record, "127.0.0.1", 4444,
  )
  assert second.events.frames_received == 1
  assert second.events.application_bytes_in == 0
  let entry = second.sessions.get(ctx.hello.sid.hex())?
  assert entry.flow.duplicates == 1
  assert entry.flow.received_bytes == payload.len()
  assert entry.flow.received_chunks == 1
  let _ = fx.target.close()
}

test bad_record_bound_resets_on_the_64th_invalid_record {
  let now_ms = 1000
  let fx = fixture(now_ms, 50000)?
  let ctx = hello_and_reply(fx.beta, fx.service, now_ms)?
  var client = ctx.client
  let flow = sess.new_stream()
  let accepted = sess.accept_data(flow, bytes.from_text("hello"))
  let frame = sess.pump(accepted.flow, now_ms)
  var record = bytes.zero(0)?
  if frame.frames.len() == 1 {
    let sealed = sess.seal_frame(client, frame.frames[0])?
    client = sealed.session
    record = sealed.record
  }
  assert record.len() > 0
  var sessions = ctx.sessions
  var replays = ctx.replays
  var rate = ctx.rate
  let first = standard_ingest(fx.beta, fx.service, sessions, replays, rate, now_ms, record, "127.0.0.1", 4444)
  assert first.events.frames_received == 1 and first.events.bad_records == 0
  sessions = first.sessions
  replays = first.replays
  rate = first.rate
  let sid_hex = ctx.hello.sid.hex()
  var bad_total = 0
  var index = 0
  while index < sess.MAX_BAD_RECORDS {
    let replay = standard_ingest(fx.beta, fx.service, sessions, replays, rate, now_ms + index + 1, record, "127.0.0.1", 4444)
    sessions = replay.sessions
    replays = replay.replays
    rate = replay.rate
    bad_total += replay.events.bad_records
    let entry = sessions.get(sid_hex)?
    if index + 1 < sess.MAX_BAD_RECORDS {
      assert entry.flow.reset_out == null
    } else {
      assert entry.flow.reset_out != null
    }
    index += 1
  }
  assert bad_total == sess.MAX_BAD_RECORDS
  let _ = fx.target.close()
}
