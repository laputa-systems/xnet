##! Rootless SDK authorization: evaluate a named service request with the same
##! default-deny policy contract the packet path uses.
##!
##! The request's `peer` is the transport-authenticated device identity from
##! the controller-validated peer map (never a claimed name), its source
##! address is that peer's map lease address, the destination is this device's
##! own map address and the destination port is the service's declared port.
##! Map, self lease and peer lease liveness follow `contracts.control`; the
##! decision itself is `contracts.policy.decide`, so first-match order, default
##! deny and any evaluation error produce the same answer as the mesh
##! firewall.

use contracts.control as ctl
use contracts.identity as id
use contracts.policy as pol
use node.apply as apply
use sdk.wire as wire

## A locally registered named service: its DNS-safe name and the declared
## destination port that policy rules match.
export type ServiceSpec = {name: Str, port: Int}

## Outcome of authorizing one named service request.
export type Decision = {accept: Bool, reason: wire.Reason, text: Str}

## Authorizes `peer_device` opening `service` on `self_device` at `now_ms`.
## Accepts only when the map and self lease are live, the peer is an active
## map peer and `contracts.policy.decide` accepts; every other path denies with
## a stable reason.
export pure authorize(
  map: ctl.PeerMap,
  policy: pol.Policy,
  self_device: Str,
  peer_device: Str,
  service: ServiceSpec,
  now_ms: Int,
) -> Decision {
  if !id.name_ok(service.name) or !id.port_ok(service.port) {
    return Decision(accept: false, reason: .BadRequest, text: "denied: malformed service")
  }
  if map.self.device != self_device {
    return Decision(accept: false, reason: .BadRequest, text: "denied: local device does not own the map")
  }
  if !ctl.map_live(map, now_ms) or !ctl.self_live(map, now_ms) {
    return Decision(accept: false, reason: .LeaseExpired, text: "denied: local map lease is not live")
  }
  let now = ctl.effective_now(map, now_ms)
  var peer: ctl.Peer? = null
  for candidate in ctl.active_peers(map, now_ms) {
    if candidate.device == peer_device { peer = candidate }
  }
  guard let found = peer else {
    if peer_device in map.peers {
      return Decision(accept: false, reason: .LeaseExpired, text: f"denied: peer {peer_device} lease has expired")
    }
    return Decision(accept: false, reason: .UnknownPeer, text: f"denied: peer {peer_device} is not in the peer map")
  }
  let _ = now
  let request = pol.Request(
    peer: found.device, src_addr: found.v4, dst_addr: map.self.v4,
    protocol: .Tcp, dst_port: service.port,
  )
  let devices = apply.devices_from_map(map, now_ms)
  match pol.decide(policy, request, devices) {
    Ok(action) => {
      if action == .Accept {
        Decision(accept: true, reason: .Accept, text: "")
      } else {
        Decision(
          accept: false, reason: .DeniedPolicy,
          text: f"denied: policy does not allow {found.device} to {service.name} port {service.port}",
        )
      }
    }
    Err(_) => Decision(accept: false, reason: .DeniedPolicy, text: "denied: policy evaluation refused"),
  }
}
