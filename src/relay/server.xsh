##! TLS relay server: admits grants, binds devices, routes opaque payloads and
##! enforces framing bounds, expiry, quotas and bounded outbound queues.
##!
##! The server runs a single-threaded readiness loop over the listener and all
##! connections. Logical time is supplied by `ServerConfig.now_ms`; a real
##! monotonic clock bounds only the liveness deadline.

use bytes
use contracts.error as xerr
use contracts.identity as id
use contracts.wire as wire
use net
use relay.engine as engine
use relay.frames as frames
use relay.queue as queue
use relay.session as session
use time

## Server configuration: grant key, logical time, quotas, queue bound and TLS files.
export type ServerConfig = {
  key: Bytes,
  now_ms: Int,
  capacity: Int,
  per_second: Int,
  queue_limit_bytes: Int,
  cert_chain: Path,
  key_file: Path,
  connections: Int,
  handshake_timeout: Duration,
  deadline_ms: Int,
}

## Counters reported after the expected connections are all served.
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

pure rejection_state(state: ConnState, reason: Str, limit: Int) -> Result[ConnState, Error] {
  let payload = frames.encode_rejected(reason)?
  let frame = wire.encode_relay(.Rejected, payload)?
  let empty = bytes.zero(0)?
  let cleared = set_rx(state, empty)
  match queue.push(cleared.out, frame, limit) {
    Ok(out) => Ok(set_closing(set_out(cleared, out), true))
    Err(_) => Ok(set_dead(cleared, true))
  }
}

## Serves exactly `config.connections` accepted connections and returns counters.
export proc serve(listener: TcpListener, config: ServerConfig) -> Result[ServerSummary, Error] {
  if config.connections < 1 { return Err(xerr.XnetError.Invalid("relay must expect at least one connection")) }
  if config.queue_limit_bytes < 1 { return Err(xerr.XnetError.Invalid("relay queue limit must be positive")) }
  if config.deadline_ms < 1 { return Err(xerr.XnetError.Invalid("relay deadline must be positive")) }
  let _ = id.key_bytes(config.key)?
  let opened = session.open(config.capacity, config.per_second)?
  var core = opened
  var states: List[ConnState] = []
  var accepted = 0
  var binds = 0
  var rejections = 0
  var forwarded_frames = 0
  var forwarded_bytes = 0
  var backpressure = 0
  let started = time.monotonic()?
  while accepted < config.connections or !states.is_empty() {
    if time.monotonic()? - started > config.deadline_ms * 1000000 {
      for state in states { let _ = state.conn.close() }
      return Err(xerr.XnetError.Denied("relay server deadline exceeded"))
    }
    let conns = [state.conn for state in states]
    var listeners: List[TcpListener] = []
    if accepted < config.connections { listeners = [listener] }
    let ready = net.wait_ready(readable: conns, writable: conns, listeners: listeners, timeout: 50ms)?
    for _slot in ready.listeners {
      let raw = listener.accept(timeout: 0ms)?
      accepted += 1
      match raw.tls_accept(config.cert_chain, config.key_file, timeout: config.handshake_timeout) {
        Ok(_) => {
          states += [ConnState(
            conn: raw, device: null, rx: bytes.zero(0)?, out: queue.empty(), closing: false, dead: false,
          )]
        }
        Err(_) => {
          let _ = raw.close()
          rejections += 1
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
            let rx = bytes.concat([states[idx].rx, chunk])
            states[idx] = set_rx(states[idx], rx)
          }
        }
        Err(NetError.Timeout {..}) => ()
        Err(_) => states[idx] = set_dead(states[idx], true)
      }
      var parsing = true
      while parsing {
        let state = states[idx]
        if state.dead or state.closing or state.rx.len() < 4 {
          parsing = false
        } else {
          let declared = bytes.unpack_be(state.rx, 4, 0)?
          if declared < 1 or declared - 1 > wire.RELAY_BYTES {
            let reason = if declared < 1 { "relay frame declares an empty body" } else { "relay frame exceeds RELAY_BYTES" }
            match rejection_state(state, reason, config.queue_limit_bytes) {
              Ok(rejected) => states[idx] = rejected
              Err(_) => states[idx] = set_dead(state, true)
            }
            rejections += 1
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
                  match rejection_state(states[idx], rejection_reason(failure), config.queue_limit_bytes) {
                    Ok(rejected) => states[idx] = rejected
                    Err(_) => states[idx] = set_dead(states[idx], true)
                  }
                  rejections += 1
                  parsing = false
                }
                Ok(frame) => {
                  if frame.kind == .Bind {
                    match engine.bind(core, states[idx].device, frame.payload, config.key, config.now_ms) {
                      Ok(effect) => {
                        core = effect.core
                        states[idx] = set_device(states[idx], effect.device)
                        match queue.push(states[idx].out, effect.ack, config.queue_limit_bytes) {
                          Ok(out) => states[idx] = set_out(states[idx], out)
                          Err(_) => states[idx] = set_dead(states[idx], true)
                        }
                        binds += 1
                      }
                      Err(failure) => {
                        match rejection_state(states[idx], rejection_reason(failure), config.queue_limit_bytes) {
                          Ok(rejected) => states[idx] = rejected
                          Err(_) => states[idx] = set_dead(states[idx], true)
                        }
                        rejections += 1
                      }
                    }
                  } else if frame.kind == .Send {
                    match engine.send(core, states[idx].device, frame.payload, config.now_ms) {
                      Ok(effect) => {
                        var target_index: Int? = null
                        for j in range(states.len()) {
                          if !states[j].dead {
                            if let device = states[j].device {
                              if device == effect.target { target_index = j }
                            }
                          }
                        }
                        if let target = target_index {
                          let target_state = states[target]
                          if queue.fits(target_state.out, effect.frame.len(), config.queue_limit_bytes) {
                            match queue.push(target_state.out, effect.frame, config.queue_limit_bytes) {
                              Ok(out) => {
                                states[target] = set_out(target_state, out)
                                core = effect.core
                                forwarded_frames += 1
                                forwarded_bytes += effect.charged
                              }
                              Err(_) => {
                                match rejection_state(states[idx], "relay outbound queue is full", config.queue_limit_bytes) {
                                  Ok(rejected) => states[idx] = rejected
                                  Err(_) => states[idx] = set_dead(states[idx], true)
                                }
                                rejections += 1
                                backpressure += 1
                              }
                            }
                          } else {
                            match rejection_state(states[idx], "relay outbound queue is full", config.queue_limit_bytes) {
                              Ok(rejected) => states[idx] = rejected
                              Err(_) => states[idx] = set_dead(states[idx], true)
                            }
                            rejections += 1
                            backpressure += 1
                          }
                        } else {
                          match rejection_state(states[idx], "destination has no relay binding", config.queue_limit_bytes) {
                            Ok(rejected) => states[idx] = rejected
                            Err(_) => states[idx] = set_dead(states[idx], true)
                          }
                          rejections += 1
                        }
                      }
                      Err(failure) => {
                        match rejection_state(states[idx], rejection_reason(failure), config.queue_limit_bytes) {
                          Ok(rejected) => states[idx] = rejected
                          Err(_) => states[idx] = set_dead(states[idx], true)
                        }
                        rejections += 1
                      }
                    }
                  } else if frame.kind == .Keepalive {
                    match engine.keepalive(frame.payload) {
                      Ok(_) => ()
                      Err(failure) => {
                        match rejection_state(states[idx], rejection_reason(failure), config.queue_limit_bytes) {
                          Ok(rejected) => states[idx] = rejected
                          Err(_) => states[idx] = set_dead(states[idx], true)
                        }
                        rejections += 1
                      }
                    }
                  } else {
                    match rejection_state(states[idx], "relay frame kind is not allowed from a client", config.queue_limit_bytes) {
                      Ok(rejected) => states[idx] = rejected
                      Err(_) => states[idx] = set_dead(states[idx], true)
                    }
                    rejections += 1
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
      if state.out.bytes > 0 {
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
  Ok(ServerSummary(
    accepted:, binds:, rejections:, forwarded_frames:, forwarded_bytes:, backpressure:,
  ))
}
