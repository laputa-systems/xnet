##! Bounded UDP DNS handler and serve loop for the mesh zone, split DNS and
##! upstream forwarding.
##!
##! Mesh names answer locally from the loaded zone; split and system names are
##! forwarded over a second bounded UDP socket with a two-second timeout and
##! replies never exceed 512 bytes. Configured forwarders must not point back
##! at this listener, preventing recursion loops.

use bytes
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use dns.resolver as resolver
use json
use net
use time
use unix

const READ_TIMEOUT = 2s
const POLL_TIMEOUT = 200ms
const MAX_JSON_BYTES = 4194304

## DNS daemon configuration.
export type ServerConfig = {
  zone: dnsx.Zone,
  split: List[dnsx.SplitRule],
  listen_host: Str,
  listen_port: Int,
  upstream: ctl.Endpoint?,
  stop_file: Str?,
  ready_file: Str?,
  max_queries: Int,
  handle_signals: Bool,
}

## Checks the loaded zone, split rules, listen endpoint, upstream and loop
## freedom.
export pure validate_config(config: ServerConfig) -> Result[ServerConfig, Error] {
  let _ = dnsx.validate_zone(config.zone)?
  let _ = dnsx.validate_split(config.split, config.zone)?
  guard id.ipv4_ok(config.listen_host) and id.canonical_ipv4(config.listen_host)? == config.listen_host else {
    return Err(xerr.XnetError.Invalid(f"invalid listen host {config.listen_host}"))
  }
  guard id.port_ok(config.listen_port) else {
    return Err(xerr.XnetError.Invalid(f"invalid listen port {config.listen_port}"))
  }
  if config.max_queries < 0 {
    return Err(xerr.XnetError.Invalid("max_queries is not negative"))
  }
  if let upstream = config.upstream {
    guard id.ipv4_ok(upstream.address) and id.canonical_ipv4(upstream.address)? == upstream.address else {
      return Err(xerr.XnetError.Invalid(f"invalid upstream address {upstream.address}"))
    }
    if !id.port_ok(upstream.port) {
      return Err(xerr.XnetError.Invalid(f"invalid upstream port {upstream.port}"))
    }
    if is_listener(upstream.address, upstream.port, config.listen_host, config.listen_port) {
      return Err(xerr.XnetError.Denied("upstream DNS server must not be the listener itself"))
    }
  }
  for rule in config.split {
    for server in rule.servers {
      if is_listener(server.address, server.port, config.listen_host, config.listen_port) {
        return Err(xerr.XnetError.Denied("split DNS server must not be the listener itself"))
      }
    }
  }
  Ok(config)
}

pure is_listener(
  address: Str,
  port: Int,
  listen_host: Str,
  listen_port: Int,
) -> Bool {
  if port != listen_port { return false }
  if address == listen_host { return true }
  if listen_host == "0.0.0.0" and (address == "127.0.0.1" or address == "0.0.0.0") { return true }
  if listen_host == "127.0.0.1" and address == "0.0.0.0" { return true }
  false
}

pure truncate_response(data: Bytes) -> Result[Bytes, Error] {
  if data.len() <= resolver.MAX_RESPONSE_BYTES { return Ok(data) }
  if data.len() < 12 { return Err(xerr.XnetError.Bounds(limit: resolver.MAX_RESPONSE_BYTES, received: data.len())) }
  let id = bytes.unpack_be(data, 2, 0)?
  let flags = bytes.unpack_be(data, 2, 2)?.bit_or(512)
  Ok(bytes.concat([
    bytes.pack_be(id, 2)?, bytes.pack_be(flags, 2)?, bytes.pack_be(0, 2)?,
    bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
  ]))
}

proc forward_query(query: Bytes, target: ctl.Endpoint, timeout: Duration) -> Result[Bytes, Error] {
  let bind_host = match target.family {
    id.V4 => "0.0.0.0"
    id.V6 => "::"
  }
  let socket = net.udp_bind(bind_host, 0)?
  defer { let _ = socket.close() }
  let _ = socket.send_to(query, target.address, target.port)
  let received = socket.recv_from(timeout: timeout)
  match received {
    Ok(packet) => {
      if packet.host == target.address and packet.port == target.port {
        return truncate_response(packet.data)
      }
      Err(xerr.XnetError.Denied(f"DNS upstream {target.address}:{target.port} replied from an unexpected source"))
    }
    Err(failure) => {
      Err(xerr.XnetError.Denied(f"DNS upstream {target.address}:{target.port} failed: {failure.message}"))
    }
  }
}

## Handles one UDP query datagram: answers mesh names locally, forwards split
## and system queries to the selected server, and returns the bounded reply.
export proc handle_udp(
  data: Bytes,
  zone: dnsx.Zone,
  split: List[dnsx.SplitRule],
  upstream: ctl.Endpoint?,
  timeout: Duration,
) -> Result[Bytes?, Error] {
  let outcome = resolver.answer(data, zone, split, upstream)?
  if let reply = outcome.reply { return Ok(reply) }
  if let target = outcome.forward_to {
    let forwarded = forward_query(data, target, timeout)?
    return Ok(forwarded)
  }
  Ok(null)
}

proc should_stop(config: ServerConfig, handled: Int) -> Result[Bool, Error] {
  if config.max_queries > 0 and handled >= config.max_queries { return Ok(true) }
  if let stop = config.stop_file {
    let kind = fp"{stop}".kind()?
    if kind != null { return Ok(true) }
  }
  if config.handle_signals {
    let pending = unix.take_signals()?
    if !pending.is_empty() { return Ok(true) }
  }
  Ok(false)
}

## Runs the UDP DNS loop until `max_queries` queries, the stop file or a
## signal arrives.
export proc serve(config: ServerConfig) -> Result[Unit, Error] {
  let checked = validate_config(config)?
  if checked.handle_signals {
    unix.signal_setup(["SIGINT", "SIGTERM"])?
  }
  let socket = net.udp_bind(checked.listen_host, checked.listen_port)?
  defer { let _ = socket.close() }
  print f"dns listening={checked.listen_host}:{checked.listen_port} zone={checked.zone.name}"
  if let ready = checked.ready_file {
    fp"{ready}".write("ready\n")?
  }
  var handled = 0
  var running = true
  while running {
    if should_stop(checked, handled)? {
      running = false
      break
    }
    match socket.recv_from(timeout: POLL_TIMEOUT) {
      Ok(packet) => {
        handled += 1
        let outcome = handle_udp(packet.data, checked.zone, checked.split, checked.upstream, READ_TIMEOUT)
        match outcome {
          Ok(reply_opt) => {
            if let reply = reply_opt {
              let _ = socket.send_to(reply, packet.host, packet.port)
            }
          }
          Err(_) => ()
        }
      }
      Err(NetError.Timeout {..}) => ()
      Err(failure) => {
        if should_stop(checked, handled)? {
          running = false
          break
        }
        return Err(xerr.XnetError.Denied(f"DNS receive failed: {failure.message}"))
      }
    }
  }
  Ok(())
}

