##! TLS relay server: admits grants, binds devices, routes opaque payloads and
##! enforces framing bounds, expiry, quotas and bounded outbound queues.
##!
##! `serve` serves exactly `ServerConfig.connections` accepted connections with
##! logical time `ServerConfig.now_ms`; `serve_live` serves 0 (unbounded) or more
##! connections with wall-clock time until `stop_file` appears, a bounded
##! connection count finishes, or the deadline passes. Transport endpoints
##! bound per device are synthetic metadata from `ServerConfig.endpoints`,
##! because the pinned runtime does not expose a TCP peer address.
##!
##! Backpressure policy: a Send whose Deliver frame does not fit the
##! destination's bounded outbound queue is refused with a Rejected frame to
##! the sender, the frame is dropped, its quota is not charged and the
##! `backpressure` counter increments. A connection whose own outbound queue
##! cannot accept a frame is closed. Frame-header logging prints only kind,
##! device names, payload length and outcome, never payload bytes.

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

## Server configuration: grant key and relay identity, logical time, quotas,
## binding lifetime cap, queue bound, synthetic device endpoints and TLS files.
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
  handshake_timeout: Duration,
  deadline_ms: Int,
  binding_ms: Int,
}

## Counters reported after the relay stops.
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
  rx: Bytes,
  out: queue.OutQueue,
  closing: Bool,
  dead: Bool,
}

## Maps a relay failure to bounded rejection text sent in a Rejected frame.
export pure rejection_reason(failure: Error) -> Str {
  match failure {
    xerr.XnetError.Denied { reason } => reason
    xerr.XnetError.Invalid { message } => message
    xerr.XnetError.Unsupported { message } => message
    xerr.XnetError.Expired { deadline_ms, now_ms } => f"relay grant expired at {deadline_ms} before {now_ms}"
    xerr.XnetError.Bounds { limit, received } => f"relay bound {limit} exceeded with {received}"
    xerr.XnetError.Stale { generation, current } => f"relay state is stale: {current} supersedes {generation}"
    else => failure.message
  }
}

pure empty_bytes() -> Bytes {
  bytes.zero(0) ?? bytes.from_text("")
}

pure set_rx(state: ConnState, rx: Bytes) -> ConnState {
  ConnState(conn: state.conn, device: state.device, rx:, out: state.out, closing: state.closing, dead: state.dead)
}

pure set_out(state: ConnState, out: queue.OutQueue) -> ConnState {
  ConnState(conn: state.conn, device: state.device, rx: state.rx, out:, closing: state.closing, dead: state.dead)
}

pure set_device(state: ConnState, device: Str) -> ConnState {
  ConnState(conn: state.conn, device:, rx: state.rx, out: state.out, closing: state.closing, dead: state.dead)
}

pure set_closing(state: ConnState, closing: Bool) -> ConnState {
  ConnState(conn: state.conn, device: state.device, rx: state.rx, out: state.out, closing:, dead: state.dead)
}

pure set_dead(state: ConnState, dead: Bool) -> ConnState {
  ConnState(conn: state.conn, device: state.device, rx: state.rx, out: state.out, closing: state.closing, dead:)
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
  let cleared = set_rx(state, empty_bytes())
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

pure config_ok(config: ServerConfig) -> Result[Unit, Error] {
  if config.relay.byte_len() > id.NAME_BYTES or !id.name_ok(config.relay) {
    return Err(xerr.XnetError.Invalid(f"invalid relay name {config.relay}"))
  }
  let _ = id.key_bytes(config.key)?
  if config.now_ms < 0 { return Err(xerr.XnetError.Invalid("relay logical time is not negative")) }
  if config.queue_limit_bytes < 1 { return Err(xerr.XnetError.Invalid("relay queue limit must be positive")) }
  if config.deadline_ms < 0 { return Err(xerr.XnetError.Invalid("relay deadline is not negative")) }
  if config.connections < 1 { return Err(xerr.XnetError.Invalid("relay must expect at least one connection")) }
  if config.binding_ms < 1 or config.binding_ms > relay.MAX_BINDING_MS {
    return Err(xerr.XnetError.Bounds(limit: relay.MAX_BINDING_MS, received: config.binding_ms))
  }
  for {key: name, value: endpoint} in config.endpoints {
    if !id.name_ok(name) { return Err(xerr.XnetError.Invalid(f"invalid endpoint device {name}")) }
    let _ = ctl.validate_endpoint(endpoint)?
  }
  Ok(())
}

proc note(log_headers: Bool, line: Str) {
  if log_headers { print $line }
}

## Serves exactly `config.connections` accepted connections and returns counters.
export proc serve(listener: TcpListener, config: ServerConfig) -> Result[ServerSummary, Error] {
  run_relay(listener, config, config.connections, false, null, config.deadline_ms, false, false)
}

## Serves with wall-clock time until `stop_file` appears, `max_connections`
## (when positive) connections have been served and closed, or the deadline
## passes. Frame-header logging is enabled by `log_headers`.
export proc serve_live(
  listener: TcpListener,
  config: ServerConfig,
  stop_file: Path?,
  max_connections: Int,
  deadline_ms: Int,
  log_headers: Bool,
  stop_on_signal: Bool,
) -> Result[ServerSummary, Error] {
  run_relay(listener, config, max_connections, true, stop_file, deadline_ms, log_headers, stop_on_signal)
}

proc run_relay(
  listener: TcpListener,
  config: ServerConfig,
  max_connections: Int,
  live_clock: Bool,
  stop_file: Path?,
  deadline_ms: Int,
  log_headers: Bool,
  stop_on_signal: Bool,
) -> Result[ServerSummary, Error] {
  let _ = config_ok(config)?
  if max_connections < 0 { return Err(xerr.XnetError.Invalid("relay connection limit is not negative")) }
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
    if max_connections > 0 and accepted >= max_connections and states.is_empty() { stopped = true }
    if stopped { break }
    if deadline_ms > 0 and time.monotonic()? - started > deadline_ms * 1000000 {
      for state in states { let _ = state.conn.close() }
      return Err(xerr.XnetError.Denied("relay server deadline exceeded"))
    }
    let now_ms = if live_clock { time.now() } else { config.now_ms }
    let may_accept = max_connections == 0 or accepted < max_connections
    let conns = [state.conn for state in states]
    var listeners: List[TcpListener] = []
    if may_accept { listeners = [listener] }
    let ready = net.wait_ready(readable: conns, writable: conns, listeners: listeners, timeout: 50ms)?
    for _slot in ready.listeners {
      let raw = listener.accept(timeout: 0ms)?
      accepted += 1
      match raw.tls_accept(config.cert_chain, config.key_file, timeout: config.handshake_timeout) {
        Ok(_) => {
          states += [ConnState(
            conn: raw, device: null, rx: empty_bytes(), out: queue.empty(), closing: false, dead: false,
          )]
        }
        Err(_) => {
          let _ = raw.close()
          rejections += 1
          note(log_headers, "relay connection result=TlsRejected")
        }
      }
    }
    for idx in ready.readable {
      if idx >= conns.len() { continue }
      if states[idx].dead or states[idx].closing { continue }
      match states[idx].conn.recv(65536, timeout: 0ms) {
        Ok(chunk) => {
          if chunk.len() == 0 {
            states[idx] = set_dead(states[idx], true)
          } else {
            states[idx] = set_rx(states[idx], bytes.concat([states[idx].rx, chunk]))
          }
        }
        Err(NetError.Timeout {..}) => ()
        Err(_) => states[idx] = set_dead(states[idx], true)
      }
      var parsing = true
      while parsing {
        let state = states[idx]
        if state.dead or state.rx.len() < 4 {
          parsing = false
        } else {
          let declared = bytes.unpack_be(state.rx, 4, 0)?
          if declared < 3 or declared - 3 > 2 * id.NAME_BYTES + wire.RELAY_BYTES {
            let reason = if declared < 3 { "relay frame declares an empty body" } else { "relay frame exceeds RELAY_BYTES" }
            states[idx] = reject(state, reply_device(state, null), reason, config.queue_limit_bytes)
            rejections += 1
            note(log_headers, f"relay frame result=Rejected reason={reason}")
            parsing = false
          } else {
            let total = 4 + declared
            if state.rx.len() < total {
              parsing = false
            } else {
              let raw_frame = state.rx.slice(0, total)
              let rest = state.rx.slice(total, state.rx.len() - total)
              states[idx] = set_rx(state, rest)
              match wire.decode_relay(raw_frame) {
                Err(failure) => {
                  let current = states[idx]
                  let reason = rejection_reason(failure)
                  states[idx] = reject(current, reply_device(current, null), reason, config.queue_limit_bytes)
                  rejections += 1
                  note(log_headers, f"relay frame result=Rejected reason={reason}")
                  parsing = false
                }
                Ok(frame) => {
                  if frame.kind == .Bind {
                    if let device = frame.device {
                      match config.endpoints.get(device) {
                        Ok(endpoint) => {
                          match engine.bind_for(core, states[idx].device, frame, endpoint, config.key, config.relay, config.binding_ms, now_ms) {
                            Ok(effect) => {
                              core = effect.core
                              states[idx] = set_device(states[idx], effect.device)
                              states[idx] = with_out(states[idx], effect.ack, config.queue_limit_bytes)
                              binds += 1
                              note(log_headers, f"relay frame kind=Bind device={effect.device} grant_bytes={frame.payload.len()} result=BindAck")
                            }
                            Err(failure) => {
                              let reason = rejection_reason(failure)
                              states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                              rejections += 1
                              note(log_headers, f"relay frame kind=Bind device={device} result=Rejected reason={reason}")
                            }
                          }
                        }
                        Err(_) => {
                          let reason = "relay has no endpoint for this device"
                          states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                          rejections += 1
                          note(log_headers, f"relay frame kind=Bind device={device} result=Rejected reason={reason}")
                        }
                      }
                    } else {
                      let reason = "a bind needs a device"
                      states[idx] = reject(states[idx], reply_device(states[idx], null), reason, config.queue_limit_bytes)
                      rejections += 1
                      note(log_headers, f"relay frame kind=Bind result=Rejected reason={reason}")
                    }
                  } else if frame.kind == .Send {
                    let offered_device = frame.device ?? frames.UNKNOWN_DEVICE
                    let offered_peer = frame.peer ?? frames.UNKNOWN_DEVICE
                    let payload_bytes = frame.payload.len()
                    match engine.send(core, states[idx].device, frame, now_ms) {
                      Err(failure) => {
                        let reason = rejection_reason(failure)
                        states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                        rejections += 1
                        note(log_headers, f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Rejected reason={reason}")
                      }
                      Ok(effect) => {
                        var target_index: Int? = null
                        for j in range(states.len()) {
                          if !states[j].dead and !states[j].closing {
                            if let bound = states[j].device {
                              if bound == effect.target { target_index = j }
                            }
                          }
                        }
                        if let target = target_index {
                          let target_state = states[target]
                          if queue.fits(target_state.out, effect.frame.len(), config.queue_limit_bytes) {
                            states[target] = with_out(target_state, effect.frame, config.queue_limit_bytes)
                            core = effect.core
                            forwarded_frames += 1
                            forwarded_bytes += effect.charged
                            note(log_headers, f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Deliver")
                            note(log_headers, f"relay frame kind=Deliver device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Queued")
                          } else {
                            let reason = "relay outbound queue is full"
                            states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                            rejections += 1
                            backpressure += 1
                            note(log_headers, f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Rejected reason={reason}")
                          }
                        } else {
                          let reason = "destination has no relay binding"
                          states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                          rejections += 1
                          note(log_headers, f"relay frame kind=Send device={offered_device} peer={offered_peer} payload_bytes={payload_bytes} result=Rejected reason={reason}")
                        }
                      }
                    }
                  } else if frame.kind == .Keepalive {
                    let offered_device = frame.device ?? frames.UNKNOWN_DEVICE
                    match engine.keepalive(frame, states[idx].device) {
                      Ok(_) => {
                        note(log_headers, f"relay frame kind=Keepalive device={offered_device} result=Accepted")
                      }
                      Err(failure) => {
                        let reason = rejection_reason(failure)
                        states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                        rejections += 1
                        note(log_headers, f"relay frame kind=Keepalive device={offered_device} result=Rejected reason={reason}")
                      }
                    }
                  } else {
                    let reason = "relay frame kind is not allowed from a client"
                    let offered_device = frame.device ?? frames.UNKNOWN_DEVICE
                    states[idx] = reject(states[idx], reply_device(states[idx], frame.device), reason, config.queue_limit_bytes)
                    rejections += 1
                    note(log_headers, f"relay frame kind={frame.kind} device={offered_device} result=Rejected reason={reason}")
                  }
                }
              }
            }
          }
        }
      }
    }
    for idx in range(states.len()) {
      let state = states[idx]
      if state.out.bytes > 0 and !state.dead {
        let head = state.out.chunks[0]
        match state.conn.send_some(head, timeout: 0ms) {
          Ok(sent) => {
            if sent > 0 {
              match queue.consume(state.out, sent) {
                Ok(out) => states[idx] = set_out(state, out)
                Err(_) => states[idx] = set_dead(state, true)
              }
            }
          }
          Err(NetError.Timeout {..}) => ()
          Err(_) => states[idx] = set_dead(state, true)
        }
      }
    }
    var remaining: List[ConnState] = []
    for state in states {
      if state.dead or (state.closing and state.out.bytes == 0) {
        let _ = state.conn.shutdown()
        let _ = state.conn.close()
        if let device = state.device { core = session.disconnect(core, device) }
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
