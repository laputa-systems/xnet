##! TLS relay server: admits grants, binds devices, routes opaque payloads and
##! enforces framing bounds, expiry, quotas and bounded outbound queues.
##!
##! `serve` serves exactly `ServerConfig.connections` accepted connections with
##! logical time `ServerConfig.now_ms`; `serve_live` serves until `stop_file`
##! appears, a bounded connection budget finishes or the deadline passes, using
##! wall-clock time. Transport endpoints bound per device are synthetic metadata
##! from `ServerConfig.endpoints`, because the pinned runtime does not expose a
##! TCP peer address.
##!
##! Hardening rules: at most `max_connections` connections are served at once
##! and excess TCP accepts are closed at once; the pinned TLS accept has no
##! resumable nonblocking handshake and closes the connection on timeout, so
##! each accepted connection is handshaken with a bounded 250 ms slice and at
##! most one accept is processed per loop tick, with `handshake_timeout_ms`
##! closing connections that stay unauthenticated and `idle_timeout_ms`
##! closing idle bound ones. A Bind
##! failure is answered with one uniform rejection text; specific reasons are
##! only written to the header-only frame log. A second connection cannot
##! bind a device another live connection owns. Every bound Send accepted for
##! routing charges the sender's quota and counts its charged bytes, even when
##! backpressure drops the frame: a full target queue yields a non-closing
##! Rejected notification to the sender while counting the drop, and the sender
##! connection stays open. A Send whose destination has no live binding is
##! answered with a non-closing Rejected notification too: the sender's own
##! binding and connection stay intact while the peer is binding. Each tick
##! drains up to `SEND_BUDGET_BYTES` per
##! connection from its outbound queue, coalescing queued frames into batched
##! TLS writes, and polls for writability only on connections with queued
##! output so an idle relay does not busy-loop.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.relay as relay
use contracts.wire as wire
use net
use relay.engine as engine
use relay.frames as frames
use relay.queue as queue
use relay.session as session
use time
use unix

const MAX_BODY_BYTES = 3 + 2 * id.NAME_BYTES + wire.RELAY_BYTES
const HANDSHAKE_SLICE_MS = 250
const MAX_RX_BYTES = 4 + MAX_BODY_BYTES + 65536
const SEND_BUDGET_BYTES = 65536
const BIND_REJECTED = "relay bind rejected"

## Server configuration: grant key and relay identity, logical time, quotas,
## binding lifetime cap, queue bound, synthetic device endpoints, TLS files,
## connection cap and timeouts.
export type ServerConfig = {
  key: Bytes,
  relay: Str,
  now_ms: Int,
  capacity: Int,
  per_second: Int,
  queue_limit_bytes: Int,
  endpoints: Map[ctl.Endpoint],
  cert_chain: Path,
  key_file: Path,
  connections: Int,
  max_connections: Int,
  handshake_timeout_ms: Int,
  idle_timeout_ms: Int,
  deadline_ms: Int,
  binding_ms: Int,
}

## Counters reported after the relay stops. `forwarded_bytes` is the bytes
## charged to senders for accepted Sends, including frames dropped under
## backpressure; `forwarded_frames` counts only frames queued for delivery.
export type ServerSummary = {
  accepted: Int,
  binds: Int,
  rejections: Int,
  forwarded_frames: Int,
  forwarded_bytes: Int,
  backpressure: Int,
}

type ConnState = {
  conn: TcpConnection,
  device: Str?,
  rx: List[Bytes],
  rx_bytes: Int,
  out: queue.OutQueue,
  closing: Bool,
  dead: Bool,
  created_ms: Int,
  last_rx_ms: Int,
}

## Maps a relay failure to bounded rejection text.
export pure rejection_reason(failure: Error) -> Str {
  match failure {
    relay.RouteError.PayloadTooLarge { limit, received } => f"relay bound {limit} exceeded with {received}"
    relay.RouteError.SenderUnbound => "sender has no relay binding"
    relay.RouteError.SenderExpired => "sender binding expired"
    relay.RouteError.DestinationUnbound => "destination has no relay binding"
    relay.RouteError.DestinationExpired => "destination binding expired"
    xerr.XnetError.Denied { reason } => reason
    xerr.XnetError.Invalid { message } => message
    xerr.XnetError.Unsupported { message } => message
    xerr.XnetError.Expired { deadline_ms, now_ms } => f"relay grant expired at {deadline_ms} before {now_ms}"
    xerr.XnetError.Bounds { limit, received } => f"relay bound {limit} exceeded with {received}"
    xerr.XnetError.Stale { generation, current } => f"relay state is stale: {current} supersedes {generation}"
    else => failure.message
  }
}

pure make_conn(conn: TcpConnection, now_ms: Int) -> ConnState {
  ConnState(
    conn: conn, device: null, rx: [], rx_bytes: 0, out: queue.empty(), closing: false,
    dead: false, created_ms: now_ms, last_rx_ms: now_ms,
  )
}

pure set_rx_chunks(state: ConnState, rx: List[Bytes], rx_bytes: Int) -> ConnState {
  ConnState(
    conn: state.conn, device: state.device, rx:, rx_bytes:, out: state.out,
    closing: state.closing, dead: state.dead, created_ms: state.created_ms, last_rx_ms: state.last_rx_ms,
  )
}

pure set_out(state: ConnState, out: queue.OutQueue) -> ConnState {
  ConnState(
    conn: state.conn, device: state.device, rx: state.rx, rx_bytes: state.rx_bytes, out:,
    closing: state.closing, dead: state.dead, created_ms: state.created_ms, last_rx_ms: state.last_rx_ms,
  )
}

pure set_device(state: ConnState, device: Str) -> ConnState {
  ConnState(
    conn: state.conn, device:, rx: state.rx, rx_bytes: state.rx_bytes, out: state.out,
    closing: state.closing, dead: state.dead, created_ms: state.created_ms, last_rx_ms: state.last_rx_ms,
  )
}

pure set_closing(state: ConnState, closing: Bool) -> ConnState {
  ConnState(
    conn: state.conn, device: state.device, rx: state.rx, rx_bytes: state.rx_bytes, out: state.out,
    closing:, dead: state.dead, created_ms: state.created_ms, last_rx_ms: state.last_rx_ms,
  )
}

pure set_dead(state: ConnState, dead: Bool) -> ConnState {
  ConnState(
    conn: state.conn, device: state.device, rx: state.rx, rx_bytes: state.rx_bytes, out: state.out,
    closing: state.closing, dead:, created_ms: state.created_ms, last_rx_ms: state.last_rx_ms,
  )
}

pure touch(state: ConnState, now_ms: Int) -> ConnState {
  ConnState(
    conn: state.conn, device: state.device, rx: state.rx, rx_bytes: state.rx_bytes, out: state.out,
    closing: state.closing, dead: state.dead, created_ms: state.created_ms, last_rx_ms: now_ms,
  )
}

pure with_out(state: ConnState, chunk: Bytes, limit: Int) -> ConnState {
  if let Ok(out) = queue.push(state.out, chunk, limit) {
    set_out(state, out)
  } else {
    set_dead(state, true)
  }
}

# The device a rejection frame names: the connection's binding when it has one,
# otherwise the device the refused frame named, otherwise a placeholder.
pure reply_device(state: ConnState, offered: Str?) -> Str {
  if let bound = state.device { return bound }
  if let named = offered { return named }
  frames.UNKNOWN_DEVICE
}

pure reject(state: ConnState, device: Str, reason: Str, limit: Int) -> ConnState {
  let cleared = set_rx_chunks(state, [], 0)
  match frames.rejected_frame(device, reason) {
    Err(_) => set_dead(cleared, true)
    Ok(frame) => {
      if let Ok(out) = queue.push(cleared.out, frame, limit) {
        set_closing(set_out(cleared, out), true)
      } else {
        set_dead(cleared, true)
      }
    }
  }
}

pure notify(state: ConnState, device: Str, reason: Str, limit: Int) -> ConnState {
  match frames.rejected_frame(device, reason) {
    Err(_) => set_dead(state, true)
    Ok(frame) => {
      if let Ok(out) = queue.push(state.out, frame, limit) {
        set_out(state, out)
      } else {
        set_dead(state, true)
      }
    }
  }
}

pure owner_index(states: List[ConnState], device: Str) -> Int? {
  var index = 0
  while index < states.len() {
    let state = states[index]
    if !state.dead and !state.closing {
      if let bound = state.device {
        if bound == device { return index }
      }
    }
    index += 1
  }
  null
}

pure owns_binding(states: List[ConnState], index: Int) -> Bool {
  let state = states[index]
  if let device = state.device {
    var other = 0
    while other < states.len() {
      if other != index {
        if let bound = states[other].device {
          if bound == device { return false }
        }
      }
      other += 1
    }
    return true
  }
  false
}

pure config_ok(config: ServerConfig) -> Result[Unit, Error] {
  if config.relay.byte_len() > id.NAME_BYTES or !id.name_ok(config.relay) {
    return Err(xerr.XnetError.Invalid(f"invalid relay name {config.relay}"))
  }
  let _ = id.key_bytes(config.key)?
  if config.now_ms < 0 { return Err(xerr.XnetError.Invalid("relay logical time is not negative")) }
  if config.queue_limit_bytes < 1 { return Err(xerr.XnetError.Invalid("relay queue limit must be positive")) }
  if config.deadline_ms < 0 { return Err(xerr.XnetError.Invalid("relay deadline is not negative")) }
  if config.connections < 1 { return Err(xerr.XnetError.Invalid("relay must expect at least one connection")) }
  if config.max_connections < 1 { return Err(xerr.XnetError.Invalid("relay connection cap must be positive")) }
  if config.max_connections > relay.MAX_BINDINGS {
    return Err(xerr.XnetError.Bounds(limit: relay.MAX_BINDINGS, received: config.max_connections))
  }
  if config.handshake_timeout_ms < 1 or config.handshake_timeout_ms > 60000 {
    return Err(xerr.XnetError.Bounds(limit: 60000, received: config.handshake_timeout_ms))
  }
  if config.idle_timeout_ms < 1 or config.idle_timeout_ms > 3600000 {
    return Err(xerr.XnetError.Bounds(limit: 3600000, received: config.idle_timeout_ms))
  }
  if config.binding_ms < 1 or config.binding_ms > relay.MAX_BINDING_MS {
    return Err(xerr.XnetError.Bounds(limit: relay.MAX_BINDING_MS, received: config.binding_ms))
  }
  for {key: name, value: endpoint} in config.endpoints {
    if !id.name_ok(name) { return Err(xerr.XnetError.Invalid(f"invalid endpoint device {name}")) }
    let _ = ctl.validate_endpoint(endpoint)?
  }
  Ok(())
}

proc note(line: Str) {
  print $line
}

## Serves exactly `config.connections` accepted connections and returns counters.
export proc serve(listener: TcpListener, config: ServerConfig) -> Result[ServerSummary, Error] {
  run_relay(listener, config, config.connections, false, null, config.deadline_ms, false, false)
}

## Serves with wall-clock time until `stop_file` appears, `connection_budget`
## (when positive) connections have been served and closed, or the deadline
## passes. Frame-header logging is enabled by `log_headers`.
export proc serve_live(
  listener: TcpListener,
  config: ServerConfig,
  stop_file: Path?,
  connection_budget: Int,
  deadline_ms: Int,
  log_headers: Bool,
  stop_on_signal: Bool,
) -> Result[ServerSummary, Error] {
  run_relay(listener, config, connection_budget, true, stop_file, deadline_ms, log_headers, stop_on_signal)
}

proc run_relay(
  listener: TcpListener,
  config: ServerConfig,
  connection_budget: Int,
  live_clock: Bool,
  stop_file: Path?,
  deadline_ms: Int,
  log_headers: Bool,
  stop_on_signal: Bool,
) -> Result[ServerSummary, Error] {
  let _ = config_ok(config)?
  if connection_budget < 0 { return Err(xerr.XnetError.Invalid("relay connection budget is not negative")) }
  var core = session.open(config.capacity, config.per_second)?
  var states: List[ConnState] = []
  var accepted = 0
  var binds = 0
  var rejections = 0
  var forwarded_frames = 0
  var forwarded_bytes = 0
  var backpressure = 0
  let started = time.monotonic()?
  var stopped = false
  while !stopped {
    if let stop = stop_file {
      let kind = stop.kind()?
      if kind != null { stopped = true }
    }
    if stop_on_signal {
      let signals = unix.take_signals() ?? []
      if !signals.is_empty() { stopped = true }
    }
    if connection_budget > 0 and accepted >= connection_budget and states.is_empty() { stopped = true }
    if stopped { break }
    if deadline_ms > 0 and time.monotonic()? - started > deadline_ms * 1000000 {
      for state in states { let _ = state.conn.close() }
      return Err(xerr.XnetError.Denied("relay server deadline exceeded"))
    }
    let now_ms = if live_clock { time.now() } else { config.now_ms }
    let may_accept = connection_budget == 0 or accepted < connection_budget
    let conns = [state.conn for state in states]
    let pending = [state.conn for state in states if state.out.bytes > 0 and !state.dead]
    var listeners: List[TcpListener] = []
    if may_accept { listeners = [listener] }
    let ready = net.wait_ready(readable: conns, writable: pending, listeners: listeners, timeout: 50ms)?
    var accepted_this_tick = 0
    for _slot in ready.listeners {
      if accepted_this_tick >= 1 { break }
      let outcome = listener.accept(timeout: 0ms)
      match outcome {
        Ok(raw) => {
          accepted_this_tick += 1
          accepted += 1
          if states.len() >= config.max_connections {
            let _ = raw.close()
            rejections += 1
            if log_headers { note("relay connection result=OverCapacity") }
          } else {
            match raw.tls_accept(config.cert_chain, config.key_file, timeout: time.millis(HANDSHAKE_SLICE_MS)) {
              Ok(_) => {
                let created = if live_clock { time.now() } else { config.now_ms }
                states += [make_conn(raw, created)]
              }
              Err(_) => {
                let _ = raw.close()
                rejections += 1
                if log_headers { note("relay connection result=TlsRejected") }
              }
            }
          }
        }
        Err(NetError.Timeout {..}) => ()
        Err(_) => ()
      }
    }
    # Peer closures seen while reading are applied after this tick's parse and
    # drain, so buffered frames still route and queued replies still flush.
    var closed_idxs: List[Int] = []
    for idx in ready.readable {
      if idx >= conns.len() { continue }
      let current = states[idx]
      if current.dead or current.closing { continue }
      var work = current
      var reading = true
      var received = 0
      var peer_closed = false
      while reading and received < 65536 {
        let want = 65536 - received
        match work.conn.recv(want, timeout: 0ms) {
          Ok(chunk) => {
            if chunk.len() == 0 {
              peer_closed = true
              reading = false
            } else if work.rx_bytes + chunk.len() > MAX_RX_BYTES {
              let reason = "relay receive buffer exceeds bound"
              work = reject(touch(work, now_ms), reply_device(work, null), reason, config.queue_limit_bytes)
              rejections += 1
              if log_headers { note(f"relay frame result=Rejected reason={reason}") }
              reading = false
            } else {
              let touched = touch(work, now_ms)
              received += chunk.len()
              work = set_rx_chunks(touched, [@touched.rx, chunk], touched.rx_bytes + chunk.len())
            }
          }
          Err(NetError.Timeout {..}) => reading = false
          Err(_) => {
            peer_closed = true
            reading = false
          }
        }
      }
      states[idx] = work
      if peer_closed { closed_idxs = [@closed_idxs, idx] }
      let read_state = states[idx]
      if read_state.dead or read_state.closing or read_state.rx_bytes < 4 { continue }
      let flat = if read_state.rx.len() == 1 { read_state.rx[0] } else { bytes.concat(read_state.rx) }
      var pos = 0
      var parsing = true
      var touched = false
      while parsing {
        let state = states[idx]
        if state.dead or state.closing {
          parsing = false
        } else if flat.len() - pos < 4 {
          parsing = false
        } else {
          let declared = bytes.unpack_be(flat, 4, pos)?
          if declared < 3 or declared - 3 > 2 * id.NAME_BYTES + wire.RELAY_BYTES {
            let reason = if declared < 3 { "relay frame declares an empty body" } else { "relay frame exceeds RELAY_BYTES" }
            states[idx] = reject(state, reply_device(state, null), reason, config.queue_limit_bytes)
            rejections += 1
            if log_headers { note(f"relay frame result=Rejected reason={reason}") }
            parsing = false
          } else {
            let total = 4 + declared
            if flat.len() - pos < total {
              parsing = false
            } else {
              let raw_frame = flat.slice(pos, total)
              pos += total
              match wire.decode_relay(raw_frame) {
                Err(failure) => {
                  let reason = rejection_reason(failure)
                  states[idx] = reject(states[idx], reply_device(states[idx], null), reason, config.queue_limit_bytes)
                  rejections += 1
                  if log_headers { note(f"relay frame result=Rejected reason={reason}") }
                  parsing = false
                }
                Ok(frame) => {
                  if frame.kind == .Bind {
                    if let device = frame.device {
                      let existing_owner = owner_index(states, device)
                      var duplicate = false
                      if let owned = existing_owner {
                        if owned != idx { duplicate = true }
                      }
                      if duplicate {
                        states[idx] = reject(states[idx], reply_device(states[idx], frame.device), BIND_REJECTED, config.queue_limit_bytes)
                        rejections += 1
                        if log_headers { note(f"relay frame kind=Bind device={device} result=Rejected reason=device is already bound to another connection") }
                      } else {
                        match relay.admit_grant(config.key, config.relay, frame.payload, now_ms) {
                          Err(failure) => {
                            let detail = rejection_reason(failure)
                            states[idx] = reject(states[idx], reply_device(states[idx], frame.device), BIND_REJECTED, config.queue_limit_bytes)
                            rejections += 1
                            if log_headers { note(f"relay frame kind=Bind device={device} result=Rejected reason={detail}") }
                          }
                          Ok(verified) => {
                            if verified.device != device {
                              states[idx] = reject(states[idx], reply_device(states[idx], frame.device), BIND_REJECTED, config.queue_limit_bytes)
                              rejections += 1
                              if log_headers { note(f"relay frame kind=Bind device={device} result=Rejected reason=bind device does not match its grant") }
                            } else {
                              match config.endpoints.get(device) {
                                Err(_) => {
                                  states[idx] = reject(states[idx], reply_device(states[idx], frame.device), BIND_REJECTED, config.queue_limit_bytes)
                                  rejections += 1
                                  if log_headers { note(f"relay frame kind=Bind device={device} result=Rejected reason=relay has no endpoint for this device") }
                                }
                                Ok(endpoint) => {
                                  match engine.bind_for(core, states[idx].device, frame, endpoint, config.key, config.relay, config.binding_ms, now_ms) {
                                    Ok(effect) => {
                                      core = effect.core
                                      let bound = set_device(states[idx], effect.device)
                                      states[idx] = touch(with_out(bound, effect.ack, config.queue_limit_bytes), now_ms)
                                      binds += 1
                                      if log_headers { note(f"relay frame kind=Bind device={effect.device} grant_bytes={frame.payload.len()} result=BindAck") }
                                    }
                                    Err(failure) => {
                                      let detail = rejection_reason(failure)
                                      states[idx] = reject(states[idx], reply_device(states[idx], frame.device), BIND_REJECTED, config.queue_limit_bytes)
                                      rejections += 1
                                      if log_headers { note(f"relay frame kind=Bind device={device} result=Rejected reason={detail}") }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    } else {
                      states[idx] = reject(states[idx], reply_device(states[idx], null), BIND_REJECTED, config.queue_limit_bytes)
                      rejections += 1
                      if log_headers { note("relay frame kind=Bind result=Rejected reason=a bind needs a device") }
                    }
                  } else if frame.kind == .Send {
                    let offered_device = frame.device ?? frames.UNKNOWN_DEVICE
                    let offered_peer = frame.peer ?? frames.UNKNOWN_DEVICE
                    let payload_bytes = frame.payload.len()
                    match engine.send(core, states[idx].device, frame, now_ms) {
                      Err(failure) => {
                        let reason = rejection_reason(failure)
                        let reply = reply_device(states[idx], frame.device)
                        states[idx] = if relay.route_destination_unavailable(failure) {
                          notify(states[idx], reply, reason, config.queue_limit_bytes)
                        } else {
                          reject(states[idx], reply, reason, config.queue_limit_bytes)
                        }
                        rejections += 1
                        if log_headers { note(f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Rejected reason={reason}") }
                      }
                      Ok(effect) => {
                        core = effect.core
                        forwarded_bytes += effect.charged
                        let owner = owner_index(states, effect.target)
                        if let target = owner {
                          let target_state = states[target]
                          match queue.push(target_state.out, effect.frame, config.queue_limit_bytes) {
                            Ok(out) => {
                              states[target] = set_out(target_state, out)
                              forwarded_frames += 1
                              touched = true
                              if log_headers { note(f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Deliver") }
                              if log_headers { note(f"relay frame kind=Deliver device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Queued") }
                            }
                            Err(_) => {
                              let reason = "relay outbound queue is full"
                              states[idx] = notify(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                              rejections += 1
                              backpressure += 1
                              if log_headers { note(f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Rejected reason={reason}") }
                            }
                          }
                        } else {
                          let reason = "destination has no relay binding"
                          states[idx] = notify(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                          rejections += 1
                          if log_headers { note(f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Rejected reason={reason}") }
                        }
                      }
                    }
                  } else if frame.kind == .Keepalive {
                    let offered_device = frame.device ?? frames.UNKNOWN_DEVICE
                    match engine.keepalive(frame, states[idx].device) {
                      Ok(_) => {
                        touched = true
                        if log_headers { note(f"relay frame kind=Keepalive device={offered_device} result=Accepted") }
                      }
                      Err(failure) => {
                        let reason = rejection_reason(failure)
                        states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                        rejections += 1
                        if log_headers { note(f"relay frame kind=Keepalive device={offered_device} result=Rejected reason={reason}") }
                      }
                    }
                  } else {
                    let reason = "relay frame kind is not allowed from a client"
                    let offered_device = frame.device ?? frames.UNKNOWN_DEVICE
                    states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                    rejections += 1
                    if log_headers { note(f"relay frame kind={frame.kind} device={offered_device} result=Rejected reason={reason}") }
                  }
                }
              }
            }
          }
        }
      }
      if touched { states[idx] = touch(states[idx], now_ms) }
      if states[idx].dead or states[idx].closing {
        states[idx] = set_rx_chunks(states[idx], [], 0)
      } else {
        let rest_len = flat.len() - pos
        if rest_len > 0 {
          states[idx] = set_rx_chunks(states[idx], [flat.slice(pos, rest_len)], rest_len)
        } else {
          states[idx] = set_rx_chunks(states[idx], [], 0)
        }
      }
    }
    for idx in range(states.len()) {
      var state = states[idx]
      if state.dead or state.out.bytes == 0 { continue }
      var drained = 0
      var blocked = false
      while !blocked and drained < SEND_BUDGET_BYTES and state.out.bytes > 0 {
        let room = SEND_BUDGET_BYTES - drained
        let wanted = if room < state.out.bytes { room } else { state.out.bytes }
        let batch = queue.peek(state.out, wanted)
        match state.conn.send_some(batch, timeout: 0ms) {
          Ok(sent) => {
            if sent <= 0 {
              blocked = true
            } else {
              match queue.consume(state.out, sent) {
                Ok(out) => {
                  state = set_out(state, out)
                  drained += sent
                  if sent < batch.len() { blocked = true }
                }
                Err(_) => {
                  state = set_dead(state, true)
                  blocked = true
                }
              }
            }
          }
          Err(NetError.Timeout {..}) => blocked = true
          Err(_) => {
            state = set_dead(state, true)
            blocked = true
          }
        }
      }
      states[idx] = state
    }
    for idx in closed_idxs {
      states[idx] = set_dead(states[idx], true)
    }
    var remaining: List[ConnState] = []
    for idx in range(states.len()) {
      let state = states[idx]
      var drop = state.dead or (state.closing and state.out.bytes == 0)
      var timeout_label = ""
      if !drop {
        if state.device == null {
          if live_clock and now_ms > state.created_ms + config.handshake_timeout_ms {
            drop = true
            timeout_label = "UnauthenticatedTimeout"
          }
        } else {
          if live_clock and now_ms > state.last_rx_ms + config.idle_timeout_ms {
            drop = true
            timeout_label = "IdleTimeout"
          }
        }
      }
      if drop {
        let _ = state.conn.shutdown()
        let _ = state.conn.close()
        if !timeout_label.is_empty() and log_headers { note(f"relay connection result={timeout_label}") }
        if owns_binding(states, idx) {
          if let device = state.device { core = session.disconnect(core, device) }
        }
      } else {
        remaining += [state]
      }
    }
    states = remaining
  }
  for state in states {
    let _ = state.conn.shutdown()
    let _ = state.conn.close()
  }
  Ok(ServerSummary(
    accepted:, binds:, rejections:, forwarded_frames:, forwarded_bytes:, backpressure:,
  ))
}
