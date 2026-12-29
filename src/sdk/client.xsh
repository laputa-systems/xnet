##! Rootless named-service client: open an authenticated, encrypted stream to a
##! peer's named service and bridge it to a local Unix stream socket.
##!
##! The client resolves the peer's control key and address from its local
##! controller-validated map, signs a Hello with its own control key, verifies
##! the server Reply under the peer's key, derives directional session keys
##! and runs the bounded reliable stream over direct UDP or the TLS relay
##! fallback. Local applications connect to the Unix socket (mode 0600); each
##! connection gets one authenticated peer stream. When the peer, the target
##! or the local app stops reading, reading stops on the other side and
##! buffers stay inside their declared bounds.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use node.lib as lib
use net
use sdk.handshake as handshake
use sdk.session as sess
use sdk.state as state
use sdk.transport as transport
use sdk.wire as wire
use time
use unix

## One established client link: transport resources, crypto session and stream.
export type ClientLink = {
  transport: Str,
  sock: UdpSocket?,
  relay: transport.RelayLink?,
  peer_host: Str,
  peer_port: Int,
  peer_device: Str,
  peer_control_hex: Str,
  crypto: sess.Session,
  flow: sess.ByteStream,
}

## How often a client re-checks its state directory, in milliseconds.
export const STATE_RELOAD_MS = 100

## Interval between high-water mark persistence writes, in milliseconds.
export const STATE_PERSIST_MS = 1000

## Mutable state-watch progress carried through the client loops.
export type ClientStateWatch = {
  state: state.DeviceState,
  sig: Str,
  last_check_ns: Int,
  last_persist_ns: Int,
}

## Outcome of one transport handshake attempt sequence.
export type HandshakeOutcome = {
  link: ClientLink?,
  denied: Bool,
  reason: Str,
  detail: Str,
  attempts: Int,
}

## Result of queueing one payload on a client link.
export type LinkSend = {link: ClientLink, accepted: Bool}

## Result of draining inbound payloads from a client link.
export type LinkInbound = {
  link: ClientLink,
  payloads: List[Bytes],
  relay_rejections: Int,
  relay_frames_rx: Int,
  closed: Bool,
}

## Client configuration for one `connect` invocation.
export type ClientConfig = {
  device: Str,
  peer: Str,
  service: Str,
  peer_host: Str?,
  peer_port: Int,
  transport: Str,
  socket_path: Str?,
  ready_file: Str?,
  stop_file: Str?,
  max_ticks: Int,
  max_ms: Int,
  once: Bool,
  handshake_timeout_ms: Int,
  now_ms: Int?,
}

## Result of one bridged local application connection.
export type ConnectionResult = {
  outcome: Str,
  reason: Str,
  detail: Str,
  stopped: Bool,
  bytes_tx: Int,
  bytes_rx: Int,
  frames_sealed: Int,
  frames_received: Int,
  chunks_sent: Int,
  received_chunks: Int,
  retransmits: Int,
  duplicates: Int,
  drops: Int,
  acks_sent: Int,
  acks_received: Int,
  bad_records: Int,
  max_inbound: Int,
  max_outbound: Int,
  max_local_pending: Int,
  relay_outbox_drops: Int,
  udp_send_failures: Int,
}

## Summary of one `connect` run.
export type ClientSummary = {
  outcome: Str,
  reason: Str,
  detail: Str,
  transport: Str,
  connects: Int,
  ticks: Int,
  bytes_tx: Int,
  bytes_rx: Int,
  frames_sealed: Int,
  frames_received: Int,
  chunks_sent: Int,
  received_chunks: Int,
  retransmits: Int,
  duplicates: Int,
  drops: Int,
  acks_sent: Int,
  acks_received: Int,
  bad_records: Int,
  max_inbound: Int,
  max_outbound: Int,
  max_local_pending: Int,
  relay_outbox_drops: Int,
  udp_send_failures: Int,
}

# Reply judgment: accept plus a crypto session, or a stable denial.
type ReplyDecision = {
  accept: Bool,
  denied: Bool,
  reason: Str,
  detail: Str,
  session: sess.Session?,
}

## A client configuration with auto transport, a 1500 ms handshake timeout and
## no local socket yet.
export pure default_config(device: Str, peer: Str, service: Str) -> ClientConfig {
  ClientConfig(
    device: device, peer: peer, service: service, peer_host: null, peer_port: 0,
    transport: "auto", socket_path: null, ready_file: null, stop_file: null,
    max_ticks: 0, max_ms: 0, once: false, handshake_timeout_ms: 1500, now_ms: null,
  )
}

## A zeroed client summary.
export pure empty_summary() -> ClientSummary {
  ClientSummary(
    outcome: "none", reason: "none", detail: "", transport: "none", connects: 0, ticks: 0,
    bytes_tx: 0, bytes_rx: 0, frames_sealed: 0, frames_received: 0, chunks_sent: 0,
    received_chunks: 0, retransmits: 0, duplicates: 0, drops: 0, acks_sent: 0,
    acks_received: 0, bad_records: 0, max_inbound: 0, max_outbound: 0,
    max_local_pending: 0, relay_outbox_drops: 0, udp_send_failures: 0,
  )
}

# Extracts the stable token from a pre-dial denial error.
pure denial_token(problem: Error) -> Str {
  match problem {
    xerr.XnetError.Denied { reason } => {
      if reason.starts_with("xnet-sdk-denied:") { reason[16..] } else { "policy" }
    }
    else => "bad-request"
  }
}

## Judges one verified server Reply against the exact Hello that was sent;
## mismatched sid/device is a bounded `bad-request` denial.
export proc judge_reply(
  decoded: wire.DecodedReply,
  built: handshake.BuiltHello,
  peer: ctl.Peer,
) -> Result[ReplyDecision, Error] {
  if decoded.reply.sid != built.sid or decoded.reply.device != peer.device {
    return Ok(ReplyDecision(
      accept: false, denied: true, reason: "bad-request",
      detail: "reply does not match the handshake", session: null,
    ))
  }
  if decoded.reply.reason != .Accept {
    return Ok(ReplyDecision(
      accept: false, denied: true, reason: wire.reason_token(decoded.reply.reason),
      detail: decoded.reply.text, session: null,
    ))
  }
  let keys = handshake.client_keys(
    built.secret, decoded.reply.ephemeral, built.sid, built.body, decoded.body,
  )?
  let crypto_session = sess.new_session(built.sid, true, keys)
  Ok(ReplyDecision(accept: true, denied: false, reason: "accept", detail: "", session: crypto_session))
}

## Closes the transport resources held by a client link.
export proc close_link(link: ClientLink) {
  if let sock = link.sock { let _ = sock.close() }
  if let relay = link.relay { let _ = transport.relay_close(relay) }
}

proc try_direct(
  state_value: state.DeviceState,
  peer: ctl.Peer,
  service_name: Str,
  host: Str,
  port: Int,
  timeout_ms: Int,
) -> Result[HandshakeOutcome, Error] {
  let sock = net.udp_bind("0.0.0.0", 0)?
  let built = handshake.build_hello(state_value.config.control_seed, state_value.device, service_name)?
  let started = time.monotonic()?
  var attempts = 0
  var outcome: HandshakeOutcome? = null
  while outcome == null {
    let elapsed = (time.monotonic()? - started) / 1000000
    if elapsed >= timeout_ms { break }
    let _ = transport.udp_send(sock, host, port, built.hello)?
    attempts += 1
    var slice = 250
    if timeout_ms - elapsed < slice { slice = timeout_ms - elapsed }
    let slice_started = time.monotonic()?
    var waiting = true
    while waiting and outcome == null {
      let slice_elapsed = (time.monotonic()? - slice_started) / 1000000
      let total_elapsed = (time.monotonic()? - started) / 1000000
      if slice_elapsed >= slice or total_elapsed >= timeout_ms { waiting = false } else {
        var remaining = slice - slice_elapsed
        if timeout_ms - total_elapsed < remaining { remaining = timeout_ms - total_elapsed }
        match sock.recv_from(timeout: time.millis(remaining)) {
          Ok(packet) => {
            if packet.host == host and packet.port == port {
              match handshake.verify_reply(packet.data, built.body, peer.control_key) {
                Ok(decoded) => {
                  let judged = judge_reply(decoded, built, peer)?
                  if judged.accept {
                    if let crypto_session = judged.session {
                      let link = ClientLink(
                        transport: "direct", sock: sock, relay: null, peer_host: host,
                        peer_port: port, peer_device: peer.device,
                        peer_control_hex: peer.control_key.hex(), crypto: crypto_session,
                        flow: sess.new_stream(),
                      )
                      outcome = HandshakeOutcome(link: link, denied: false, reason: "accept", detail: "", attempts: attempts)
                    }
                  } else {
                    outcome = HandshakeOutcome(link: null, denied: true, reason: judged.reason, detail: judged.detail, attempts: attempts)
                  }
                }
                Err(_) => ()
              }
            }
          }
          Err(NetError.Timeout { .. }) => { waiting = false }
          Err(_) => { waiting = false }
        }
      }
    }
  }
  guard let result = outcome else {
    let _ = sock.close()
    return Ok(HandshakeOutcome(
      link: null, denied: false, reason: "unreachable",
      detail: "direct handshake timed out", attempts: attempts,
    ))
  }
  if result.link == null { let _ = sock.close() }
  Ok(result)
}

proc try_relay(
  state_value: state.DeviceState,
  peer: ctl.Peer,
  service_name: Str,
  timeout_ms: Int,
) -> Result[HandshakeOutcome, Error] {
  guard let relay_state = state_value.relay else {
    return Ok(HandshakeOutcome(
      link: null, denied: false, reason: "unreachable", detail: "no relay state", attempts: 0,
    ))
  }
  let connected = match transport.relay_connect(relay_state, state_value.device, state_value.config.relay_ca_file) {
    Ok(link) => link
    Err(problem) => {
      return Ok(HandshakeOutcome(
        link: null, denied: false, reason: "unreachable",
        detail: f"relay connect failed: {problem.message}", attempts: 0,
      ))
    }
  }
  var relay_link = connected
  let built = handshake.build_hello(state_value.config.control_seed, state_value.device, service_name)?
  let started = time.monotonic()?
  var attempts = 0
  var outcome: HandshakeOutcome? = null
  while outcome == null {
    let elapsed = (time.monotonic()? - started) / 1000000
    if elapsed >= timeout_ms { break }
    let queued = transport.relay_queue(relay_link, peer.device, built.hello)?
    relay_link = queued.link
    attempts += 1
    var slice = 250
    if timeout_ms - elapsed < slice { slice = timeout_ms - elapsed }
    let pumped = transport.relay_pump(relay_link, slice)?
    relay_link = pumped.link
    for message in pumped.messages {
      if outcome == null and message.from == peer.device {
        match handshake.verify_reply(message.payload, built.body, peer.control_key) {
          Ok(decoded) => {
            let judged = judge_reply(decoded, built, peer)?
            if judged.accept {
              if let crypto_session = judged.session {
                let link = ClientLink(
                  transport: "relay", sock: null, relay: relay_link, peer_host: "",
                  peer_port: 0, peer_device: peer.device,
                  peer_control_hex: peer.control_key.hex(), crypto: crypto_session,
                  flow: sess.new_stream(),
                )
                outcome = HandshakeOutcome(link: link, denied: false, reason: "accept", detail: "", attempts: attempts)
              }
            } else {
              outcome = HandshakeOutcome(link: null, denied: true, reason: judged.reason, detail: judged.detail, attempts: attempts)
            }
          }
          Err(_) => ()
        }
      }
    }
    if outcome == null and relay_link.closed {
      outcome = HandshakeOutcome(
        link: null, denied: false, reason: "unreachable",
        detail: "relay closed during handshake", attempts: attempts,
      )
    }
  }
  guard let result = outcome else {
    let _ = transport.relay_close(relay_link)
    return Ok(HandshakeOutcome(
      link: null, denied: false, reason: "unreachable",
      detail: "relay handshake timed out", attempts: attempts,
    ))
  }
  if result.link == null { let _ = transport.relay_close(relay_link) }
  Ok(result)
}

proc open_link(
  config: ClientConfig,
  state_value: state.DeviceState,
  peer: ctl.Peer,
  now_ms: Int,
) -> Result[HandshakeOutcome, Error] {
  let _ = now_ms
  var last = HandshakeOutcome(
    link: null, denied: false, reason: "unreachable",
    detail: "no transport configured", attempts: 0,
  )
  if config.transport != "relay" {
    if let host = config.peer_host {
      let direct = try_direct(state_value, peer, config.service, host, config.peer_port, config.handshake_timeout_ms)?
      if direct.link != null or direct.denied { return Ok(direct) }
      last = direct
    } else if config.transport == "direct" {
      return Ok(HandshakeOutcome(
        link: null, denied: false, reason: "unreachable",
        detail: "no direct peer address", attempts: 0,
      ))
    }
  }
  if config.transport != "direct" {
    let relay = try_relay(state_value, peer, config.service, config.handshake_timeout_ms)?
    if relay.link != null or relay.denied or config.transport == "relay" { return Ok(relay) }
    if relay.reason != "unreachable" { last = relay }
  }
  Ok(last)
}

## Resolves the peer from local state and runs one transport handshake without
## binding a local socket; for diagnostics and tests. A denied pre-check or a
## denial Reply returns a HandshakeOutcome with a null link and stable reason.
export proc open_once(config: ClientConfig, state_value: state.DeviceState, now_ms: Int) -> Result[HandshakeOutcome, Error] {
  let observed = state.observe_state(state_value, now_ms)
  let _ = state.persist_high_water(observed, now_ms)
  let peer_result = state.active_peer(observed, config.peer, now_ms)
  let peer = match peer_result {
    Ok(found) => found
    Err(problem) => {
      let token = denial_token(problem)
      return Ok(HandshakeOutcome(
        link: null, denied: true, reason: token, detail: f"denied: {token}", attempts: 0,
      ))
    }
  }
  open_link(config, observed, peer, now_ms)
}

proc send_link_payload(link: ClientLink, payload: Bytes) -> Result[LinkSend, Error] {
  if link.transport == "relay" {
    if let relay = link.relay {
      let queued = transport.relay_queue(relay, link.peer_device, payload)?
      var next = link
      next.relay = queued.link
      return Ok(LinkSend(link: next, accepted: queued.accepted))
    }
    return Ok(LinkSend(link: link, accepted: false))
  }
  if let sock = link.sock {
    let sent = transport.udp_send(sock, link.peer_host, link.peer_port, payload)?
    return Ok(LinkSend(link: link, accepted: sent))
  }
  Ok(LinkSend(link: link, accepted: false))
}

proc receive_link_payload(link: ClientLink, timeout_ms: Int) -> Result[LinkInbound, Error] {
  var next = link
  var payloads: List[Bytes] = []
  var rejections = 0
  var frames_rx = 0
  var closed = false
  if next.transport == "relay" {
    if let relay = next.relay {
      let pumped = transport.relay_pump(relay, timeout_ms)?
      next.relay = pumped.link
      rejections = pumped.rejection_texts.len()
      frames_rx = pumped.messages.len()
      for message in pumped.messages {
        if message.from == next.peer_device {
          payloads = [@payloads, message.payload]
        }
      }
      closed = pumped.link.closed
    } else {
      closed = true
    }
    return Ok(LinkInbound(
      link: next, payloads: payloads, relay_rejections: rejections,
      relay_frames_rx: frames_rx, closed: closed,
    ))
  }
  if let sock = next.sock {
    var draining = true
    var budget = 16
    var wait_ms = timeout_ms
    while draining and budget > 0 {
      match sock.recv_from(timeout: time.millis(wait_ms)) {
        Ok(packet) => {
          wait_ms = 0
          budget -= 1
          if packet.host == next.peer_host and packet.port == next.peer_port {
            payloads = [@payloads, packet.data]
          }
        }
        Err(NetError.Timeout { .. }) => { draining = false }
        Err(_) => { draining = false }
      }
    }
  } else {
    closed = true
  }
  Ok(LinkInbound(
    link: next, payloads: payloads, relay_rejections: rejections,
    relay_frames_rx: frames_rx, closed: closed,
  ))
}

proc empty_connection(outcome: Str, reason: Str, detail: Str, stopped: Bool) -> ConnectionResult {
  ConnectionResult(
    outcome: outcome, reason: reason, detail: detail, stopped: stopped,
    bytes_tx: 0, bytes_rx: 0, frames_sealed: 0, frames_received: 0, chunks_sent: 0,
    received_chunks: 0, retransmits: 0, duplicates: 0, drops: 0, acks_sent: 0,
    acks_received: 0, bad_records: 0, max_inbound: 0, max_outbound: 0,
    max_local_pending: 0, relay_outbox_drops: 0, udp_send_failures: 0,
  )
}

# Stops are checked against the stop file, captured signals and the time bound.
proc should_stop(stop_path: Path?, started_ns: Int, max_ms: Int) -> Bool {
  if let stop = stop_path {
    let kind = stop.kind() ?? null
    if kind != null { return true }
  }
  let signals = unix.take_signals() ?? []
  if !signals.is_empty() { return true }
  if max_ms > 0 and (time.monotonic()? - started_ns) / 1000000 >= max_ms { return true }
  false
}

proc watch_new(state_value: state.DeviceState, now_ms: Int) -> ClientStateWatch {
  let observed = state.observe_state(state_value, now_ms)
  let started = time.monotonic() ?? 0
  ClientStateWatch(
    state: observed, sig: state.fingerprint(observed.config),
    last_check_ns: started, last_persist_ns: started,
  )
}

# Observes the current time, reloads changed state files and persists the map
# high-water mark on its interval. Reload errors keep the previous state.
proc watch_tick(watch: ClientStateWatch, now_ms: Int, mono_ns: Int) -> ClientStateWatch {
  var next = watch
  next.state = state.observe_state(next.state, now_ms)
  if mono_ns - next.last_check_ns >= STATE_RELOAD_MS * 1000000 {
    next.last_check_ns = mono_ns
    let sig = state.fingerprint(next.state.config)
    if sig != next.sig {
      match state.reload_state(next.state, now_ms) {
        Ok(reloaded) => { next.state = reloaded }
        Err(_) => ()
      }
      next.sig = sig
    }
  }
  if mono_ns - next.last_persist_ns >= STATE_PERSIST_MS * 1000000 {
    next.last_persist_ns = mono_ns
    match state.persist_high_water(next.state, now_ms) {
      Ok(observed) => { next.state = observed }
      Err(_) => ()
    }
  }
  next
}

# Persists the map high-water mark once, best effort.
proc watch_persist(watch: ClientStateWatch, now_ms: Int) {
  match state.persist_high_water(watch.state, now_ms) {
    Ok(_) => ()
    Err(_) => ()
  }
}

# Bridges one accepted local app descriptor and one established peer link
# until both directions end, a reset arrives, the local app closes or a stop
# condition fires. All buffers stay bounded and reading stops on one side
# when the other side cannot accept more.
proc bridge_connection(
  config: ClientConfig,
  state_value: state.DeviceState,
  link_initial: ClientLink,
  app_fd: Int,
) -> Result[ConnectionResult, Error] {
  var watch = watch_new(state_value, config.now_ms ?? time.now())
  var link = link_initial
  var flow = link.flow
  var pending_local = bytes.zero(0)?
  var local_eof = false
  var inbound_done = false
  var app_closed = false
  var done = false
  var outcome = "done"
  var reason = "ok"
  var detail = ""
  var stopped = false
  var bytes_tx = 0
  var bytes_rx = 0
  var frames_sealed = 0
  var frames_received = 0
  var bad_records = 0
  var relay_outbox_drops = 0
  var udp_send_failures = 0
  var max_local_pending = 0
  let started_ns = time.monotonic()?
  var stop_path: Path? = null
  if let stop_text = config.stop_file {
    if !stop_text.is_empty() { stop_path = fp"{stop_text}" }
  }
  while !done {
    let now_ms = if let fixed = config.now_ms { fixed } else { time.now() }
    let mono_ns = time.monotonic() ?? 0
    watch = watch_tick(watch, now_ms, mono_ns)
    var activity = false
    if flow.reset_out == null and flow.reset_in == null {
      var lease_reset = false
      match state.active_peer(watch.state, config.peer, now_ms) {
        Ok(peer) => {
          if peer.control_key.hex() != link.peer_control_hex {
            flow = sess.reset_stream(flow, .PeerUnknown, "peer identity changed")
            outcome = "reset"
            reason = "unknown-peer"
            detail = "peer identity changed"
            lease_reset = true
          }
        }
        Err(problem) => {
          let token = denial_token(problem)
          let reset_reason: wire.ResetReason = if token == "map-expired" { .MapExpired } else { .PeerUnknown }
          flow = sess.reset_stream(flow, reset_reason, f"denied: {token}")
          outcome = "reset"
          reason = token
          detail = f"denied: {token}"
          lease_reset = true
        }
      }
      if lease_reset and !app_closed {
        unix.close_fd(app_fd)
        app_closed = true
      }
    }
    let pumped = sess.pump(flow, now_ms)
    flow = pumped.flow
    for frame in pumped.frames {
      let sealed = sess.seal_frame(link.crypto, frame)?
      link.crypto = sealed.session
      let sent = send_link_payload(link, sealed.record)?
      link = sent.link
      frames_sealed += 1
      activity = true
      if !sent.accepted {
        if link.transport == "relay" { relay_outbox_drops += 1 } else { udp_send_failures += 1 }
      }
    }
    if !local_eof and !app_closed {
      let limit = sess.accept_limit(flow)
      if limit > 0 {
        let ready = unix.poll_fds(entries: [{events: ["readable"], fd: app_fd}], timeout: 0ms)?
        if !ready.is_empty() {
          var want = 4096
          if limit < want { want = limit }
          match unix.read_fd(app_fd, want) {
            Ok(data) => {
              if data.len() == 0 {
                local_eof = true
                flow = sess.queue_fin(flow)
              } else {
                let accepted = sess.accept_data(flow, data)
                flow = accepted.flow
                bytes_tx += accepted.accepted
              }
              activity = true
            }
            Err(_) => {
              local_eof = true
              flow = sess.queue_fin(flow)
            }
          }
        }
      }
    }
    if pending_local.len() > 0 and !app_closed {
      let ready = unix.poll_fds(entries: [{events: ["writable"], fd: app_fd}], timeout: 0ms)?
      if !ready.is_empty() {
        match unix.write_fd(app_fd, pending_local) {
          Ok(moved) => {
            if moved > 0 {
              pending_local = pending_local.slice(moved, pending_local.len() - moved)
              activity = true
            }
          }
          Err(_) => {
            unix.close_fd(app_fd)
            app_closed = true
            local_eof = true
            flow = sess.reset_stream(flow, .Closed, "local app closed")
          }
        }
      }
    }
    if flow.reset_in == null and flow.reset_out == null and pending_local.len() < sess.LOCAL_PENDING_BYTES {
      var room = sess.LOCAL_PENDING_BYTES - pending_local.len()
      if room > 4096 { room = 4096 }
      let read = sess.read_app(flow, room)
      flow = read.flow
      if read.data.len() > 0 {
        pending_local = bytes.concat([pending_local, read.data])
        if pending_local.len() > max_local_pending { max_local_pending = pending_local.len() }
        activity = true
      }
      if read.eof {
        inbound_done = true
      }
    }
    if inbound_done and pending_local.len() == 0 and !app_closed {
      unix.close_fd(app_fd)
      app_closed = true
      if !local_eof {
        local_eof = true
        flow = sess.queue_fin(flow)
      }
      activity = true
    }
    if flow.reset_in != null {
      let info = flow.reset_in ?? wire.ResetInfo(reason: .Closed, text: "")
      outcome = "reset"
      reason = wire.reset_token(info.reason)
      detail = info.text
      if !app_closed {
        unix.close_fd(app_fd)
        app_closed = true
      }
      done = true
    } else {
      let wait_ms = if activity { 0 } else { 5 }
      let inbound = receive_link_payload(link, wait_ms)?
      link = inbound.link
      if inbound.closed and link.transport == "relay" and flow.reset_out == null {
        outcome = "error"
        reason = "transport"
        detail = "relay connection closed"
        flow = sess.reset_stream(flow, .Closed, "relay connection closed")
      }
      for payload in inbound.payloads {
        match sess.open_record(link.crypto, payload) {
          Ok(opened) => {
            link.crypto = opened.session
            frames_received += 1
            if opened.frame.kind == .Data {
              bytes_rx += opened.frame.data.len()
            }
            match sess.receive_frame(flow, opened.frame) {
              Ok(updated) => { flow = updated }
              Err(_) => { flow = sess.reset_stream(flow, .Protocol, "protocol error") }
            }
          }
          Err(_) => {
            bad_records += 1
            if bad_records >= sess.MAX_BAD_RECORDS and flow.reset_out == null and flow.reset_in == null {
              flow = sess.reset_stream(flow, .Protocol, "too many invalid records")
            }
          }
        }
      }
      if flow.reset_in == null and flow.reset_out == null {
        if app_closed and sess.stream_done(flow) and pending_local.len() == 0 {
          outcome = "done"
          reason = "ok"
          done = true
        }
      }
      if flow.reset_out != null and sess.stream_done(flow) and flow.reset_in == null {
        let info = flow.reset_out ?? wire.ResetInfo(reason: .Closed, text: "")
        if outcome == "done" {
          outcome = "reset"
          reason = wire.reset_token(info.reason)
          detail = info.text
        }
        if !app_closed {
          unix.close_fd(app_fd)
          app_closed = true
        }
        done = true
      }
      if !done and should_stop(stop_path, started_ns, config.max_ms) {
        outcome = "stopped"
        reason = "stop"
        detail = "client stopped"
        stopped = true
        done = true
      }
    }
  }
  if !app_closed { unix.close_fd(app_fd) }
  watch_persist(watch, config.now_ms ?? time.now())
  if outcome == "stopped" and flow.reset_in == null and flow.reset_out == null {
    flow = sess.reset_stream(flow, .Closed, "client stopped")
    let pumped = sess.pump(flow, time.now())
    flow = pumped.flow
    for frame in pumped.frames {
      let sealed = sess.seal_frame(link.crypto, frame)?
      link.crypto = sealed.session
      let sent = send_link_payload(link, sealed.record)?
      link = sent.link
      let _ = sent.accepted
    }
  }
  Ok(ConnectionResult(
    outcome: outcome, reason: reason, detail: detail, stopped: stopped,
    bytes_tx: bytes_tx, bytes_rx: bytes_rx, frames_sealed: frames_sealed,
    frames_received: frames_received, chunks_sent: flow.sent_chunks,
    received_chunks: flow.received_chunks, retransmits: flow.retransmits,
    duplicates: flow.duplicates, drops: flow.drops, acks_sent: flow.acks_sent,
    acks_received: flow.acks_received, bad_records: bad_records,
    max_inbound: flow.max_inbound, max_outbound: flow.max_outbound,
    max_local_pending: max_local_pending, relay_outbox_drops: relay_outbox_drops,
    udp_send_failures: udp_send_failures,
  ))
}

proc absorb_connection(summary: ClientSummary, result: ConnectionResult, transport_name: Str) -> ClientSummary {
  var max_inbound = summary.max_inbound
  if result.max_inbound > max_inbound { max_inbound = result.max_inbound }
  var max_outbound = summary.max_outbound
  if result.max_outbound > max_outbound { max_outbound = result.max_outbound }
  var max_local = summary.max_local_pending
  if result.max_local_pending > max_local { max_local = result.max_local_pending }
  {...summary,
    outcome: result.outcome, reason: result.reason, detail: result.detail,
    transport: if transport_name == "" { summary.transport } else { transport_name },
    connects: summary.connects + 1,
    bytes_tx: summary.bytes_tx + result.bytes_tx,
    bytes_rx: summary.bytes_rx + result.bytes_rx,
    frames_sealed: summary.frames_sealed + result.frames_sealed,
    frames_received: summary.frames_received + result.frames_received,
    chunks_sent: summary.chunks_sent + result.chunks_sent,
    received_chunks: summary.received_chunks + result.received_chunks,
    retransmits: summary.retransmits + result.retransmits,
    duplicates: summary.duplicates + result.duplicates,
    drops: summary.drops + result.drops,
    acks_sent: summary.acks_sent + result.acks_sent,
    acks_received: summary.acks_received + result.acks_received,
    bad_records: summary.bad_records + result.bad_records,
    max_inbound: max_inbound, max_outbound: max_outbound, max_local_pending: max_local,
    relay_outbox_drops: summary.relay_outbox_drops + result.relay_outbox_drops,
    udp_send_failures: summary.udp_send_failures + result.udp_send_failures,
  }
}

## Runs the client: resolves the peer from local state, binds the local Unix
## socket (mode 0600), accepts application connections (one with `once`, else
## until stopped), opens one authenticated stream per connection over direct
## UDP or relay fallback, and bridges bytes with bounded buffers. Denials
## return a summary with `outcome=denied` and a stable `reason` token.
export proc run_client(config: ClientConfig, state_value: state.DeviceState) -> Result[ClientSummary, Error] {
  if !id.name_ok(config.service) {
    return Err(xerr.XnetError.Invalid(f"invalid service name {config.service}"))
  }
  if config.device != state_value.device {
    return Err(xerr.XnetError.Denied("sdk state belongs to another device"))
  }
  if config.transport != "auto" and config.transport != "direct" and config.transport != "relay" {
    return Err(xerr.XnetError.Invalid(f"invalid transport {config.transport}"))
  }
  let socket_text = config.socket_path ?? ""
  if socket_text.is_empty() {
    return Err(xerr.XnetError.Invalid("sdk connect needs --socket PATH for the local app"))
  }
  match unix.signal_setup(["INT", "TERM"]) {
    Ok(_) => ()
    Err(_) => ()
  }
  let socket_file = fp"{socket_text}"
  let listener = unix.listen_stream(socket_file)?
  defer {
    unix.close_fd(listener)
    let _ = socket_file.remove()
  }
  if let ready_text = config.ready_file {
    if !ready_text.is_empty() {
      lib.write_atomic_private(ready_text, bytes.from_text(f"socket={socket_text}\n"))?
    }
  }
  var summary = empty_summary()
  let started_ns = time.monotonic()?
  var watch = watch_new(state_value, if let fixed = config.now_ms { fixed } else { time.now() })
  var stop_path: Path? = null
  if let stop_text = config.stop_file {
    if !stop_text.is_empty() { stop_path = fp"{stop_text}" }
  }
  var running = true
  while running {
    # Wait for one local application connection while honouring stops.
    var app_fd = -1
    var accepted = false
    while !accepted {
      watch = watch_tick(watch, if let fixed = config.now_ms { fixed } else { time.now() }, time.monotonic() ?? 0)
      let ready = unix.poll_fds(entries: [{events: ["readable"], fd: listener}], timeout: 50ms)?
      if !ready.is_empty() {
        app_fd = unix.accept_stream(listener, 0ms)?
        accepted = true
      } else if should_stop(stop_path, started_ns, config.max_ms) {
        watch_persist(watch, config.now_ms ?? time.now())
        summary.outcome = "stopped"
        summary.reason = "stop"
        summary.detail = "client stopped before a local connection"
        return Ok(summary)
      }
    }
    let now_ms = if let fixed = config.now_ms { fixed } else { time.now() }
    watch = watch_tick(watch, now_ms, time.monotonic() ?? 0)
    let peer_result = state.active_peer(watch.state, config.peer, now_ms)
    let peer = match peer_result {
      Ok(found) => found
      Err(problem) => {
        unix.close_fd(app_fd)
        let token = denial_token(problem)
        summary.outcome = "denied"
        summary.reason = token
        summary.detail = f"denied: {token}"
        if config.once {
          watch_persist(watch, now_ms)
          return Ok(summary)
        }
        if should_stop(stop_path, started_ns, config.max_ms) {
          watch_persist(watch, now_ms)
          return Ok(summary)
        }
        # Skip the rest of this iteration and wait for the next connection.
        running = true
        let skipped = empty_connection("denied", token, summary.detail, false)
        summary = absorb_connection(summary, skipped, "")
        continue
      }
    }
    let opened = open_link(config, watch.state, peer, now_ms)?
    if let link = opened.link {
      summary.transport = link.transport
      let connection = bridge_connection(config, watch.state, link, app_fd)?
      close_link(link)
      summary = absorb_connection(summary, connection, link.transport)
      summary.ticks += 1
      if config.once {
        watch_persist(watch, config.now_ms ?? time.now())
        return Ok(summary)
      }
      if connection.stopped or connection.outcome == "stopped" or should_stop(stop_path, started_ns, config.max_ms) {
        watch_persist(watch, config.now_ms ?? time.now())
        return Ok(summary)
      }
    } else {
      unix.close_fd(app_fd)
      summary.outcome = if opened.denied { "denied" } else { "unreachable" }
      summary.reason = opened.reason
      summary.detail = opened.detail
      if config.once or should_stop(stop_path, started_ns, config.max_ms) {
        watch_persist(watch, now_ms)
        return Ok(summary)
      }
      let skipped = empty_connection(summary.outcome, opened.reason, opened.detail, false)
      summary = absorb_connection(summary, skipped, "")
    }
  }
  Ok(summary)
}
