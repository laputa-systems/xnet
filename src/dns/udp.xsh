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

pure check_forward_address(family: id.IpFamily, address: Str, label: Str) -> Result[Unit, Error] {
  match family {
    id.V4 => {
      guard id.ipv4_ok(address) and id.canonical_ipv4(address)? == address else {
        return Err(xerr.XnetError.Invalid(f"invalid {label} address {address}"))
      }
    }
    id.V6 => {
      guard id.ipv6_ok(address) and id.canonical_ipv6(id.ipv6_bytes(address)?)? == address else {
        return Err(xerr.XnetError.Invalid(f"invalid {label} address {address}"))
      }
    }
  }
  guard id.host_address_ok(family, address) else {
    return Err(xerr.XnetError.Denied(f"{label} address {address} is not a unicast host"))
  }
  Ok(())
}

## Checks the loaded zone, split rules, listen endpoint, upstream and loop
## freedom. Forwarding targets must be canonical unicast host addresses; a
## wildcard listener cannot forward (any local address on that port could be
## the listener itself).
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
  if config.listen_host == "0.0.0.0" and (config.upstream != null or config.split.len() != 0) {
    return Err(xerr.XnetError.Denied("wildcard listener cannot forward"))
  }
  if let upstream = config.upstream {
    let _ = check_forward_address(upstream.family, upstream.address, "upstream DNS server")?
    if !id.port_ok(upstream.port) {
      return Err(xerr.XnetError.Invalid(f"invalid upstream port {upstream.port}"))
    }
    if is_listener(upstream.address, upstream.port, config.listen_host, config.listen_port) {
      return Err(xerr.XnetError.Denied("upstream DNS server must not be the listener itself"))
    }
  }
  for rule in config.split {
    for server in rule.servers {
      let _ = check_forward_address(server.family, server.address, "split DNS server")?
      if !id.port_ok(server.port) {
        return Err(xerr.XnetError.Invalid(f"invalid split DNS port {server.port}"))
      }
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
  if listen_host == "0.0.0.0" { return true }
  if address == listen_host { return true }
  if address == "0.0.0.0" { return true }
  false
}

pure servfail_response(query: Bytes) -> Result[Bytes, Error] {
  let id_value = if query.len() >= 2 { bytes.unpack_be(query, 2, 0) ?? 0 } else { 0 }
  let parsed = resolver.parse_query(query)
  match parsed {
    Ok(query_value) => {
      let flags = 32768.bit_or(128).bit_or(2).bit_or(query_value.flags.bit_and(256))
      let head = bytes.concat([
        bytes.pack_be(id_value, 2)?, bytes.pack_be(flags, 2)?, bytes.pack_be(1, 2)?,
        bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
      ])
      Ok(bytes.concat([head, query_value.question]))
    }
    Err(_) => {
      let flags = 32768.bit_or(128).bit_or(2)
      Ok(bytes.concat([
        bytes.pack_be(id_value, 2)?, bytes.pack_be(flags, 2)?, bytes.pack_be(0, 2)?,
        bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?, bytes.pack_be(0, 2)?,
      ]))
    }
  }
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
  if socket.send_to(query, target.address, target.port) is Err(_) {
    return servfail_response(query)
  }
  let received = socket.recv_from(timeout: timeout)
  match received {
    Ok(packet) => {
      if packet.host != target.address or packet.port != target.port {
        return servfail_response(query)
      }
      let data = packet.data
      if data.len() < 12 { return servfail_response(query) }
      let query_id = bytes.unpack_be(query, 2, 0) ?? -1
      let reply_id = bytes.unpack_be(data, 2, 0) ?? -1
      let flags = bytes.unpack_be(data, 2, 2) ?? 0
      if reply_id != query_id or flags.bit_and(32768) == 0 {
        return servfail_response(query)
      }
      truncate_response(data)
    }
    Err(_) => servfail_response(query),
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

