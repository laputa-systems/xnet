##! Rootless named-service listener: authenticate peers with their controller
##! identity keys, authorize each request through the same default-deny policy
##! contract as the packet path, and proxy authorized streams between the
##! peer and a local target socket over direct UDP or relay transport.
##!
##! No TUN device, route, firewall rule or privileged helper is used. Every
##! session is bounded: one stream per session, receive window
##! `RECV_WINDOW_BYTES`, send buffer `SEND_BUFFER_BYTES`, target pending
##! `LOCAL_PENDING_BYTES`, open sessions `max_sessions`, and invalid records
##! `MAX_BAD_RECORDS`. When the target or peer stops reading, the SDK stops
##! reading the other side instead of growing a buffer.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.policy as pol
use control.keys as keys
use node.lib as lib
use net
use sdk.authz as authz
use sdk.handshake as handshake
use sdk.session as sess
use sdk.state as state
use sdk.transport as transport
use sdk.wire as wire
use time
use unix

## A locally registered named service: DNS-safe name, declared ACL port and
## the local `host:port` target the stream is proxied to.
export type RegisteredService = {name: Str, port: Int, target_host: Str, target_port: Int}

## Service listener configuration.
export type ServiceConfig = {
  device: Str,
  service: RegisteredService,
  listen_host: Str?,
  listen_port: Int,
  relay_enabled: Bool,
  stop_file: Str?,
  ready_file: Str?,
  max_ticks: Int,
  max_ms: Int,
  max_sessions: Int,
  idle_timeout_ms: Int,
  now_ms: Int?,
}

## One outbound handshake or record payload and where to send it.
export type OutboundPayload = {
  transport: Str,
  host: Str,
  port: Int,
  device: Str,
  payload: Bytes,
}

## One live accepted service session.
export type ServiceSession = {
  sid_hex: Str,
  sid: Bytes,
  crypto: sess.Session,
  flow: sess.ByteStream,
  peer: Str,
  service: Str,
  transport: Str,
  peer_host: Str,
  peer_port: Int,
  reply: Bytes,
  hello_bytes: Bytes,
  target: TcpConnection?,
  target_pending: Bytes,
  target_eof: Bool,
  target_shutdown: Bool,
  inbound_done: Bool,
  closing: Bool,
  target_failed: Bool,
  last_rx_ms: Int,
  created_ms: Int,
  bad_records: Int,
  reported_sent: Int,
  reported_retransmits: Int,
  reported_received: Int,
  reported_duplicates: Int,
  reported_drops: Int,
  reported_acks_sent: Int,
  reported_acks_received: Int,
  reported_max_inbound: Int,
  reported_max_outbound: Int,
  max_pending: Int,
}

## Counter deltas produced by ingesting one inbound payload.
export type IngestEvents = {
  hello_received: Int,
  accepted: Int,
  denied_policy: Int,
  denied_unknown_peer: Int,
  denied_unauthenticated: Int,
  denied_unknown_service: Int,
  denied_map_expired: Int,
  denied_backpressure: Int,
  denied_bad_request: Int,
  bad_hello: Int,
  duplicate_hello: Int,
  target_failures: Int,
  records_opened: Int,
  bad_records: Int,
  frames_received: Int,
  application_bytes_in: Int,
  resets_received: Int,
}

## Result of ingesting one payload.
export type IngestResult = {
  sessions: Map[ServiceSession],
  events: IngestEvents,
  outgoing: List[OutboundPayload],
}

## Counter deltas produced by one advance tick over all sessions.
export type TickEvents = {
  frames_sealed: Int,
  resets_sent: Int,
  sessions_completed: Int,
  sessions_reset: Int,
  bytes_to_peers: Int,
  bytes_to_target: Int,
  chunks_sent: Int,
  retransmits: Int,
  received_chunks: Int,
  duplicates: Int,
  drops: Int,
  acks_sent: Int,
  acks_received: Int,
  max_inbound: Int,
  max_outbound: Int,
  max_target_pending: Int,
}

## Result of advancing every session one tick.
export type AdvanceResult = {
  sessions: Map[ServiceSession],
  outgoing: List[OutboundPayload],
  events: TickEvents,
}

## Listener summary printed at stop, with no secrets.
export type ServiceSummary = {
  ticks: Int,
  direct_bound: Bool,
  direct_port: Int,
  relay_bound: Bool,
  relay_error: Str,
  hello_received: Int,
  accepted: Int,
  denied_policy: Int,
  denied_unknown_peer: Int,
  denied_unauthenticated: Int,
  denied_unknown_service: Int,
  denied_map_expired: Int,
  denied_backpressure: Int,
  denied_bad_request: Int,
  bad_hello: Int,
  duplicate_hello: Int,
  target_failures: Int,
  records_opened: Int,
  bad_records: Int,
  frames_received: Int,
  frames_sealed: Int,
  application_bytes_in: Int,
  resets_sent: Int,
  sessions_completed: Int,
  sessions_reset: Int,
  chunks_sent: Int,
  retransmits: Int,
  received_chunks: Int,
  duplicates: Int,
  drops: Int,
  acks_sent: Int,
  acks_received: Int,
  bytes_to_peers: Int,
  bytes_to_target: Int,
  max_sessions_open: Int,
  sessions_open: Int,
  max_inbound: Int,
  max_outbound: Int,
  max_target_pending: Int,
  relay_frames_rx: Int,
  relay_rejections: Int,
  relay_outbox_drops: Int,
  udp_send_failures: Int,
}

## A service listener configuration with relay transport off and no binds.
export pure default_config(device: Str, service: RegisteredService) -> ServiceConfig {
  ServiceConfig(
    device: device, service: service, listen_host: null, listen_port: 0,
    relay_enabled: false, stop_file: null, ready_file: null, max_ticks: 0,
    max_ms: 0, max_sessions: sess.DEFAULT_MAX_SESSIONS, idle_timeout_ms: 300000,
    now_ms: null,
  )
}

## A zeroed listener summary.
export pure empty_summary() -> ServiceSummary {
  ServiceSummary(
    ticks: 0, direct_bound: false, direct_port: 0, relay_bound: false, relay_error: "",
    hello_received: 0, accepted: 0, denied_policy: 0, denied_unknown_peer: 0,
    denied_unauthenticated: 0, denied_unknown_service: 0, denied_map_expired: 0,
    denied_backpressure: 0, denied_bad_request: 0, bad_hello: 0, duplicate_hello: 0,
    target_failures: 0, records_opened: 0, bad_records: 0, frames_received: 0,
    frames_sealed: 0, application_bytes_in: 0, resets_sent: 0, sessions_completed: 0,
    sessions_reset: 0, chunks_sent: 0, retransmits: 0, received_chunks: 0, duplicates: 0,
    drops: 0, acks_sent: 0, acks_received: 0, bytes_to_peers: 0, bytes_to_target: 0,
    max_sessions_open: 0, sessions_open: 0, max_inbound: 0, max_outbound: 0, max_target_pending: 0,
    relay_frames_rx: 0, relay_rejections: 0, relay_outbox_drops: 0, udp_send_failures: 0,
  )
}

pure empty_ingest() -> IngestEvents {
  IngestEvents(
    hello_received: 0, accepted: 0, denied_policy: 0, denied_unknown_peer: 0,
    denied_unauthenticated: 0, denied_unknown_service: 0, denied_map_expired: 0,
    denied_backpressure: 0, denied_bad_request: 0, bad_hello: 0, duplicate_hello: 0,
    target_failures: 0, records_opened: 0, bad_records: 0, frames_received: 0,
    application_bytes_in: 0, resets_received: 0,
  )
}

pure empty_tick() -> TickEvents {
  TickEvents(
    frames_sealed: 0, resets_sent: 0, sessions_completed: 0, sessions_reset: 0,
    bytes_to_peers: 0, bytes_to_target: 0, chunks_sent: 0, retransmits: 0,
    received_chunks: 0, duplicates: 0, drops: 0, acks_sent: 0, acks_received: 0,
    max_inbound: 0, max_outbound: 0, max_target_pending: 0,
  )
}

# Bounds diagnostic text to the handshake reason limit as ASCII bytes.
pure clip(text: Str) -> Str {
  let raw = bytes.from_text(text)
  if raw.len() <= wire.MAX_REASON_BYTES { return text }
  match raw.slice(0, wire.MAX_REASON_BYTES).utf8() {
    Ok(value) => value
    Err(_) => "denied"
  }
}

# Builds one signed rejection Reply for an inbound Hello.
proc reject_reply(state: state.DeviceState, hello_body: Bytes, sid: Bytes, reason: wire.Reason, text: Str) -> Result[Bytes, Error] {
  let built = handshake.build_reply(
    state.config.control_seed, state.device, hello_body, sid, reason, clip(text),
  )?
  Ok(built.reply)
}

# Builds one outbound payload addressed back along the transport that carried
# the request.
pure reply_outbound(transport_kind: Str, from_host: Str, from_port: Int, from_device: Str, payload: Bytes) -> OutboundPayload {
  OutboundPayload(
    transport: transport_kind, host: from_host, port: from_port, device: from_device, payload: payload,
  )
}

# Whether a Hello for `service` may be accepted at `now_ms`, or which stable
# denial reason applies. Signature verification and the policy decision are
# separate so the Hello body is only trusted after its device key verified.
pure authorize_hello(
  state_value: state.DeviceState,
  service: RegisteredService,
  hello: wire.Hello,
  now_ms: Int,
) -> authz.Decision {
  let spec = authz.ServiceSpec(name: service.name, port: service.port)
  authz.authorize(state_value.map, state_value.policy, state_value.device, hello.device, spec, now_ms)
}

## Ingests one inbound handshake or record payload on the service. Records for
## an open session are authenticated and applied to its stream; Hello messages
## are decoded, authenticated by the claimed device's map key, authorized
## through the policy contract and answered with a signed Reply. Nothing here
## sends anything: replies and any later records are returned as outbound
## payloads for the caller to transmit.
export proc ingest_payload(
  state_value: state.DeviceState,
  service: RegisteredService,
  sessions: Map[ServiceSession],
  max_sessions: Int,
  now_ms: Int,
  payload: Bytes,
  transport_kind: Str,
  from_host: Str,
  from_port: Int,
  from_device: Str,
) -> Result[IngestResult, Error] {
  var events = empty_ingest()
  var outgoing: List[OutboundPayload] = []
  var next_sessions = sessions
  if payload.len() < 1 + wire.SID_BYTES or payload.byte_at(0) != wire.VERSION {
    events.bad_hello += 1
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  let sid = payload.slice(1, wire.SID_BYTES)
  let sid_hex = sid.hex()
  if sid_hex in sessions {
    let existing = sessions.get(sid_hex)?
    if existing.transport != transport_kind {
      return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
    }
    if transport_kind == "relay" {
      if from_device != existing.peer {
        return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
      }
    } else if from_host != existing.peer_host or from_port != existing.peer_port {
      return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
    }
    if payload == existing.hello_bytes {
      # A retried Hello: answer with the identical signed Reply.
      events.duplicate_hello += 1
      outgoing = [@outgoing, reply_outbound(
        existing.transport, existing.peer_host, existing.peer_port, existing.peer, existing.reply,
      )]
      return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
    }
    var entry = existing
    match sess.open_record(entry.crypto, payload) {
      Ok(opened) => {
        entry.crypto = opened.session
        entry.last_rx_ms = now_ms
        events.records_opened += 1
        if opened.frame.kind == .Reset {
          events.resets_received += 1
        }
        if opened.frame.kind == .Data {
          events.application_bytes_in += opened.frame.data.len()
        }
        match sess.receive_frame(entry.flow, opened.frame) {
          Ok(updated) => {
            entry.flow = updated
            events.frames_received += 1
          }
          Err(_) => {
            entry.flow = sess.reset_stream(entry.flow, .Protocol, "protocol error")
            entry.closing = true
          }
        }
        next_sessions[sid_hex] = entry
      }
      Err(_) => {
        entry.bad_records += 1
        events.bad_records += 1
        if entry.bad_records > sess.MAX_BAD_RECORDS {
          entry.flow = sess.reset_stream(entry.flow, .Protocol, "too many invalid records")
          entry.closing = true
        }
        next_sessions[sid_hex] = entry
      }
    }
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  events.hello_received += 1
  let decoded = match wire.decode_hello(payload) {
    Ok(found) => found
    Err(_) => {
      events.bad_hello += 1
      return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
    }
  }
  let hello = decoded.hello
  # Rejections before identity verification are signed by this device's key so
  # a legitimate peer with a different map sees a stable reason; an unknown
  # relay sender is dropped without a reply.
  if transport_kind == "relay" and from_device != hello.device {
    events.bad_hello += 1
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  if !ctl.map_live(state_value.map, now_ms) or !ctl.self_live(state_value.map, now_ms) {
    events.denied_map_expired += 1
    let reply = reject_reply(state_value, decoded.body, hello.sid, .LeaseExpired, "denied: local map lease is not live")?
    outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, reply)]
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  var claimed: ctl.Peer? = null
  match state_value.map.peers.get(hello.device) {
    Ok(found) => { claimed = found }
    Err(_) => ()
  }
  guard let peer = claimed else {
    events.denied_unknown_peer += 1
    let reply = reject_reply(state_value, decoded.body, hello.sid, .UnknownPeer, "denied: peer is not in the peer map")?
    outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, reply)]
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  let effective_now = ctl.effective_now(state_value.map, now_ms)
  if effective_now >= peer.expires_ms {
    events.denied_map_expired += 1
    let reply = reject_reply(state_value, decoded.body, hello.sid, .LeaseExpired, "denied: peer lease has expired")?
    outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, reply)]
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  match handshake.verify_hello(payload, peer.control_key) {
    Ok(_) => ()
    Err(_) => {
      events.denied_unauthenticated += 1
      let reply = reject_reply(state_value, decoded.body, hello.sid, .Unauthenticated, "denied: hello signature does not verify")?
      outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, reply)]
      return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
    }
  }
  if hello.service != service.name {
    events.denied_unknown_service += 1
    let reply = reject_reply(state_value, decoded.body, hello.sid, .ServiceNotFound, "denied: service is not registered")?
    outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, reply)]
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  let decision = authorize_hello(state_value, service, hello, now_ms)
  if !decision.accept {
    match decision.reason {
      wire.DeniedPolicy => { events.denied_policy += 1 }
      wire.UnknownPeer => { events.denied_unknown_peer += 1 }
      wire.LeaseExpired => { events.denied_map_expired += 1 }
      wire.ServiceNotFound => { events.denied_unknown_service += 1 }
      wire.Capacity => { events.denied_backpressure += 1 }
      else => { events.denied_bad_request += 1 }
    }
    let reply = reject_reply(state_value, decoded.body, hello.sid, decision.reason, decision.text)?
    outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, reply)]
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  if sessions.len() >= max_sessions {
    events.denied_backpressure += 1
    let reply = reject_reply(state_value, decoded.body, hello.sid, .Capacity, "denied: session limit reached")?
    outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, reply)]
    return Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
  }
  let accepted = handshake.build_reply(
    state_value.config.control_seed, state_value.device, decoded.body, hello.sid, .Accept, "",
  )?
  let keys = handshake.server_keys(
    accepted.secret, hello.ephemeral, hello.sid, decoded.body, accepted.body,
  )?
  var flow = sess.new_stream()
  var target: TcpConnection? = null
  var target_failed = false
  match net.connect(service.target_host, service.target_port, timeout: 500ms) {
    Ok(conn) => { target = conn }
    Err(_) => {
      target_failed = true
      flow = sess.reset_stream(flow, .Closed, "target unavailable")
    }
  }
  if target_failed { events.target_failures += 1 }
  let empty = bytes.zero(0)?
  let entry = ServiceSession(
    sid_hex: sid_hex, sid: sid, crypto: sess.new_session(hello.sid, false, keys), flow: flow,
    peer: peer.device, service: service.name, transport: transport_kind,
    peer_host: from_host, peer_port: from_port, reply: accepted.reply, hello_bytes: payload,
    target: target, target_pending: empty, target_eof: false, target_shutdown: false,
    inbound_done: false, closing: false, target_failed: target_failed, last_rx_ms: now_ms,
    created_ms: now_ms, bad_records: 0, reported_sent: 0, reported_retransmits: 0,
    reported_received: 0, reported_duplicates: 0, reported_drops: 0, reported_acks_sent: 0,
    reported_acks_received: 0, reported_max_inbound: 0, reported_max_outbound: 0, max_pending: 0,
  )
  next_sessions[sid_hex] = entry
  events.accepted += 1
  outgoing = [@outgoing, reply_outbound(transport_kind, from_host, from_port, from_device, accepted.reply)]
  Ok(IngestResult(sessions: next_sessions, events: events, outgoing: outgoing))
}

# Closes an optional session target connection.
proc close_target(conn: TcpConnection?) {
  if let target = conn { let _ = target.close() }
}

## Advances every session one tick: drains target output into the stream (within
## the advertised window), drains stream input into bounded target pending
## bytes, half-closes the target when the peer FIN arrived, pumps frames
## sealed into records, and removes finished or reset sessions. Peak buffer
## sizes and counter deltas are reported in `TickEvents`.
export proc advance_sessions(
  sessions: Map[ServiceSession],
  now_ms: Int,
  idle_timeout_ms: Int,
) -> Result[AdvanceResult, Error] {
  var next_sessions: Map[ServiceSession] = {}
  var outgoing: List[OutboundPayload] = []
  var events = empty_tick()
  for {key: sid_hex, value: original} in sessions {
    var entry = original
    var flow = entry.flow
    var pending = entry.target_pending
    var finished = false
    if flow.reset_in != null {
      close_target(entry.target)
      events.sessions_reset += 1
      finished = true
    } else {
      if flow.reset_out == null and now_ms - entry.last_rx_ms > idle_timeout_ms {
        flow = sess.reset_stream(flow, .Closed, "idle timeout")
        entry.closing = true
      }
      if flow.reset_out == null {
        if let conn = entry.target {
          if pending.len() > 0 {
            match conn.send_some(pending, timeout: 0ms) {
              Ok(moved) => {
                if moved > 0 {
                  pending = pending.slice(moved, pending.len() - moved)
                  events.bytes_to_target += moved
                }
              }
              Err(NetError.Timeout { .. }) => ()
              Err(_) => {
                flow = sess.reset_stream(flow, .Closed, "target write failed")
                entry.closing = true
              }
            }
          }
          if flow.reset_out == null {
            if !entry.target_eof {
              let limit = sess.accept_limit(flow)
              if limit > 0 {
                var want = 4096
                if limit < want { want = limit }
                match conn.recv(want, timeout: 0ms) {
                  Ok(data) => {
                    if data.len() == 0 {
                      entry.target_eof = true
                      flow = sess.queue_fin(flow)
                    } else {
                      let accepted = sess.accept_data(flow, data)
                      flow = accepted.flow
                      events.bytes_to_peers += accepted.accepted
                    }
                  }
                  Err(NetError.Timeout { .. }) => ()
                  Err(_) => {
                    entry.target_eof = true
                    flow = sess.queue_fin(flow)
                  }
                }
              }
            }
            if pending.len() < sess.LOCAL_PENDING_BYTES {
              var room = sess.LOCAL_PENDING_BYTES - pending.len()
              if room > 4096 { room = 4096 }
              let read = sess.read_app(flow, room)
              flow = read.flow
              if read.data.len() > 0 {
                pending = bytes.concat([pending, read.data])
              }
              if read.eof {
                entry.inbound_done = true
              }
            } else if sess.inbound_eof(flow) {
              entry.inbound_done = true
            }
            if pending.len() > entry.max_pending { entry.max_pending = pending.len() }
            if pending.len() > events.max_target_pending { events.max_target_pending = pending.len() }
            if entry.inbound_done and pending.len() == 0 and !entry.target_shutdown and flow.reset_out == null {
              let _ = conn.shutdown(how: .Write)
              entry.target_shutdown = true
            }
          }
        }
      }
      if flow.reset_out != null {
        # Pump below emits the Reset frame once.
      }
      let sent_delta = flow.sent_chunks - entry.reported_sent
      if sent_delta > 0 { events.chunks_sent += sent_delta }
      entry.reported_sent = flow.sent_chunks
      let retransmit_delta = flow.retransmits - entry.reported_retransmits
      if retransmit_delta > 0 { events.retransmits += retransmit_delta }
      entry.reported_retransmits = flow.retransmits
      let received_delta = flow.received_chunks - entry.reported_received
      if received_delta > 0 { events.received_chunks += received_delta }
      entry.reported_received = flow.received_chunks
      let duplicate_delta = flow.duplicates - entry.reported_duplicates
      if duplicate_delta > 0 { events.duplicates += duplicate_delta }
      entry.reported_duplicates = flow.duplicates
      let drop_delta = flow.drops - entry.reported_drops
      if drop_delta > 0 { events.drops += drop_delta }
      entry.reported_drops = flow.drops
      let ack_sent_delta = flow.acks_sent - entry.reported_acks_sent
      if ack_sent_delta > 0 { events.acks_sent += ack_sent_delta }
      entry.reported_acks_sent = flow.acks_sent
      let ack_received_delta = flow.acks_received - entry.reported_acks_received
      if ack_received_delta > 0 { events.acks_received += ack_received_delta }
      entry.reported_acks_received = flow.acks_received
      if flow.max_inbound > events.max_inbound { events.max_inbound = flow.max_inbound }
      if flow.max_outbound > events.max_outbound { events.max_outbound = flow.max_outbound }

      let pumped = sess.pump(flow, now_ms)
      flow = pumped.flow
      var crypto_session = entry.crypto
      for frame in pumped.frames {
        let sealed = sess.seal_frame(crypto_session, frame)?
        crypto_session = sealed.session
        outgoing = [@outgoing, OutboundPayload(
          transport: entry.transport, host: entry.peer_host, port: entry.peer_port,
          device: entry.peer, payload: sealed.record,
        )]
        events.frames_sealed += 1
        if frame.kind == .Reset { events.resets_sent += 1 }
      }
      entry.crypto = crypto_session
      if flow.reset_out != null and flow.reset_sent {
        close_target(entry.target)
        events.sessions_reset += 1
        finished = true
      } else if flow.reset_in != null {
        close_target(entry.target)
        events.sessions_reset += 1
        finished = true
      } else if sess.stream_done(flow) and pending.len() == 0 and entry.inbound_done and entry.target_shutdown {
        close_target(entry.target)
        events.sessions_completed += 1
        finished = true
      }
    }
    if !finished {
      entry.flow = flow
      entry.target_pending = pending
      next_sessions[sid_hex] = entry
    }
  }
  Ok(AdvanceResult(sessions: next_sessions, outgoing: outgoing, events: events))
}

# Sends one outbound payload on the transport it names, returning the updated
# relay link and whether the transport accepted the payload whole.
type SendOutcome = {relay: transport.RelayLink?, accepted: Bool}

proc send_outbound(
  out: OutboundPayload,
  sock: UdpSocket?,
  relay: transport.RelayLink?,
) -> Result[SendOutcome, Error] {
  if out.transport == "relay" {
    if let link = relay {
      let queued = transport.relay_queue(link, out.device, out.payload)?
      return Ok(SendOutcome(relay: queued.link, accepted: queued.accepted))
    }
    return Ok(SendOutcome(relay: relay, accepted: false))
  }
  if let socket = sock {
    let sent = transport.udp_send(socket, out.host, out.port, out.payload)?
    return Ok(SendOutcome(relay: relay, accepted: sent))
  }
  Ok(SendOutcome(relay: relay, accepted: false))
}

# Adds one ingest event set into the running summary.
proc absorb_ingest(summary: ServiceSummary, e: IngestEvents) -> ServiceSummary {
  {...summary,
    hello_received: summary.hello_received + e.hello_received,
    accepted: summary.accepted + e.accepted,
    denied_policy: summary.denied_policy + e.denied_policy,
    denied_unknown_peer: summary.denied_unknown_peer + e.denied_unknown_peer,
    denied_unauthenticated: summary.denied_unauthenticated + e.denied_unauthenticated,
    denied_unknown_service: summary.denied_unknown_service + e.denied_unknown_service,
    denied_map_expired: summary.denied_map_expired + e.denied_map_expired,
    denied_backpressure: summary.denied_backpressure + e.denied_backpressure,
    denied_bad_request: summary.denied_bad_request + e.denied_bad_request,
    bad_hello: summary.bad_hello + e.bad_hello,
    duplicate_hello: summary.duplicate_hello + e.duplicate_hello,
    target_failures: summary.target_failures + e.target_failures,
    records_opened: summary.records_opened + e.records_opened,
    bad_records: summary.bad_records + e.bad_records,
    frames_received: summary.frames_received + e.frames_received,
    application_bytes_in: summary.application_bytes_in + e.application_bytes_in,
  }
}

# Adds one tick event set into the running summary.
proc absorb_tick(summary: ServiceSummary, e: TickEvents) -> ServiceSummary {
  var peak_inbound = summary.max_inbound
  if e.max_inbound > peak_inbound { peak_inbound = e.max_inbound }
  var peak_outbound = summary.max_outbound
  if e.max_outbound > peak_outbound { peak_outbound = e.max_outbound }
  var peak_pending = summary.max_target_pending
  if e.max_target_pending > peak_pending { peak_pending = e.max_target_pending }
  {...summary,
    frames_sealed: summary.frames_sealed + e.frames_sealed,
    resets_sent: summary.resets_sent + e.resets_sent,
    sessions_completed: summary.sessions_completed + e.sessions_completed,
    sessions_reset: summary.sessions_reset + e.sessions_reset,
    bytes_to_peers: summary.bytes_to_peers + e.bytes_to_peers,
    bytes_to_target: summary.bytes_to_target + e.bytes_to_target,
    chunks_sent: summary.chunks_sent + e.chunks_sent,
    retransmits: summary.retransmits + e.retransmits,
    received_chunks: summary.received_chunks + e.received_chunks,
    duplicates: summary.duplicates + e.duplicates,
    drops: summary.drops + e.drops,
    acks_sent: summary.acks_sent + e.acks_sent,
    acks_received: summary.acks_received + e.acks_received,
    max_inbound: peak_inbound, max_outbound: peak_outbound, max_target_pending: peak_pending,
  }
}

# Sends every outbound payload in order and folds transport drops into the
# summary and updated relay link.
type DispatchResult = {relay: transport.RelayLink?, summary: ServiceSummary}

proc dispatch_outgoing(
  outgoing: List[OutboundPayload],
  sock: UdpSocket?,
  relay: transport.RelayLink?,
  summary: ServiceSummary,
) -> Result[DispatchResult] {
  var link = relay
  var next_summary = summary
  for out in outgoing {
    let sent = send_outbound(out, sock, link)?
    link = sent.relay
    if !sent.accepted {
      if out.transport == "relay" {
        next_summary.relay_outbox_drops += 1
      } else {
        next_summary.udp_send_failures += 1
      }
    }
  }
  Ok(DispatchResult(relay: link, summary: next_summary))
}

## Runs the named-service listener until the stop file, a signal, the tick/time
## bound or an error. Direct UDP binds when `listen_host` is set; relay binds
## when `relay_enabled` and the state carries relay state. A ready file, when
## configured, receives `direct=... relay=...` once binds completed.
export proc run_service(
  config: ServiceConfig,
  state_value: state.DeviceState,
) -> Result[ServiceSummary, Error] {
  if !id.name_ok(config.service.name) {
    return Err(xerr.XnetError.Invalid(f"invalid service name {config.service.name}"))
  }
  if !id.port_ok(config.service.port) {
    return Err(xerr.XnetError.Invalid(f"invalid service port {config.service.port}"))
  }
  if state_value.device != config.device or state_value.map.self.device != config.device {
    return Err(xerr.XnetError.Denied("sdk state belongs to another device"))
  }
  if config.listen_host == null and !config.relay_enabled {
    return Err(xerr.XnetError.Invalid("sdk listen needs a direct --listen address or relay transport"))
  }
  match unix.signal_setup(["INT", "TERM"]) {
    Ok(_) => ()
    Err(_) => ()
  }
  var summary = empty_summary()
  var sock: UdpSocket? = null
  var relay: transport.RelayLink? = null
  var relay_error = ""
  if let host = config.listen_host {
    match net.udp_bind(host, config.listen_port) {
      Ok(bound) => {
        sock = bound
        summary.direct_bound = true
        summary.direct_port = bound.port
      }
      Err(problem) => { return Err(xerr.XnetError.Denied(f"sdk direct bind failed: {problem.message}")) }
    }
  }
  if config.relay_enabled {
    if let relay_state = state_value.relay {
      match transport.relay_connect(relay_state, config.device) {
        Ok(link) => {
          relay = link
          summary.relay_bound = true
        }
        Err(problem) => {
          relay_error = problem.message
          if sock == null { return Err(problem) }
        }
      }
    } else {
      relay_error = "no relay state"
      if sock == null { return Err(xerr.XnetError.Denied("sdk relay state is not available")) }
    }
  }
  summary.relay_error = relay_error
  var stop_path: Path? = null
  if let stop_text = config.stop_file {
    if !stop_text.is_empty() { stop_path = fp"{stop_text}" }
  }
  if let ready_text = config.ready_file {
    if !ready_text.is_empty() {
      let direct_text = if summary.direct_bound { f"{config.listen_host ?? "0.0.0.0"}:{summary.direct_port}" } else { "none" }
      let relay_text = if summary.relay_bound { state_value.relay?.name ?? "relay" } else { "none" }
      lib.write_atomic_private(ready_text, bytes.from_text(f"direct={direct_text} relay={relay_text}\n"))?
    }
  }
  let started_ns = time.monotonic()?
  var sessions: Map[ServiceSession] = {}
  var stopping = false
  while !stopping {
    let now_ms = if let fixed = config.now_ms { fixed } else { time.now() }
    var activity = false
    if let link = relay {
      let inbound = transport.relay_pump(link, 0)?
      relay = inbound.link
      summary.relay_frames_rx += inbound.messages.len()
      for text in inbound.rejection_texts {
        let _ = text
        summary.relay_rejections += 1
      }
      for message in inbound.messages {
        activity = true
        let ingested = ingest_payload(
          state_value, config.service, sessions, config.max_sessions, now_ms,
          message.payload, "relay", "", 0, message.from,
        )?
        sessions = ingested.sessions
        summary = absorb_ingest(summary, ingested.events)
        let dispatched = dispatch_outgoing(ingested.outgoing, sock, relay, summary)?
        relay = dispatched.relay
        summary = dispatched.summary
      }
      if inbound.link.closed { relay = null; summary.relay_bound = false }
    }
    if let socket = sock {
      var budget = 64
      var wait_ms = 0
      if !activity {
        var relay_pending = false
        if let link = relay {
          if link.outbox.len() > 0 or link.rx.len() > 0 { relay_pending = true }
        }
        if !relay_pending { wait_ms = 5 }
      }
      var draining = true
      while draining and budget > 0 {
        match socket.recv_from(timeout: time.millis(wait_ms)) {
          Ok(packet) => {
            wait_ms = 0
            budget -= 1
            activity = true
            let ingested = ingest_payload(
              state_value, config.service, sessions, config.max_sessions, now_ms,
              packet.data, "direct", packet.host, packet.port, "",
            )?
            sessions = ingested.sessions
            summary = absorb_ingest(summary, ingested.events)
            let dispatched = dispatch_outgoing(ingested.outgoing, sock, relay, summary)?
            relay = dispatched.relay
            summary = dispatched.summary
          }
          Err(NetError.Timeout { .. }) => { draining = false }
          Err(_) => { draining = false }
        }
      }
    } else if relay == null {
      let _ = time.sleep(5ms)
    }
    let advanced = advance_sessions(sessions, now_ms, config.idle_timeout_ms)?
    sessions = advanced.sessions
    summary = absorb_tick(summary, advanced.events)
    let dispatched = dispatch_outgoing(advanced.outgoing, sock, relay, summary)?
    relay = dispatched.relay
    summary = dispatched.summary
    summary.sessions_open = sessions.len()
    if sessions.len() > summary.max_sessions_open { summary.max_sessions_open = sessions.len() }
    summary.ticks += 1
    if let stop = stop_path {
      let kind = stop.kind()?
      if kind != null { stopping = true }
    }
    let signals = unix.take_signals() ?? []
    if !signals.is_empty() { stopping = true }
    if config.max_ticks > 0 and summary.ticks >= config.max_ticks { stopping = true }
    if config.max_ms > 0 and (time.monotonic()? - started_ns) / 1000000 >= config.max_ms {
      stopping = true
    }
  }
  for {key: sid_hex, value: entry} in sessions {
    let _ = sid_hex
    close_target(entry.target)
  }
  if let sock_value = sock { let _ = sock_value.close() }
  if let link = relay { let _ = transport.relay_close(link) }
  Ok(summary)
}
