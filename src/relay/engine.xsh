##! Pure relay frame effects: bind admission, opaque forwarding and keepalive.
##!
##! The server applies returned effects to its connections; rejected input is an
##! `Err` and leaves the relay state unchanged.

use contracts.error as xerr
use contracts.wire as wire
use relay.frames as frames
use relay.session as session

## The state and reply a successful Bind frame produces.
export type BindEffect = {core: session.Core, device: Str, ack: Bytes}

## The next state and deliver frame a successful Send produces.
export type SendEffect = {core: session.Core, target: Str, frame: Bytes, charged: Int}

## Verifies a Bind payload, admits the grant and prepares its BindAck frame.
export pure bind(core: session.Core, current: Str?, payload: Bytes, key: Bytes, now_ms: Int) -> Result[BindEffect, Error] {
  let request = frames.decode_bind(payload)?
  let admitted = session.admit(core, key, request.grant, request.endpoint, now_ms)?
  var next = admitted.core
  if let old = current {
    if old != admitted.grant.device { next = session.disconnect(next, old) }
  }
  let ack_payload = frames.encode_bind_ack(admitted.grant.device, admitted.binding.expires_ms)?
  let ack = wire.encode_relay(.BindAck, ack_payload)?
  Ok(BindEffect(core: next, device: admitted.grant.device, ack:))
}

## Routes one Send payload from a bound sender and prepares its Deliver frame.
export pure send(core: session.Core, device: Str?, payload: Bytes, now_ms: Int) -> Result[SendEffect, Error] {
  if let from = device {
    let routed = frames.decode_send(payload)?
    let forwarded = session.forward(core, from, routed.peer, routed.payload, now_ms)?
    let frame = wire.encode_relay(.Deliver, forwarded.deliver)?
    Ok(SendEffect(core: forwarded.core, target: routed.peer, frame:, charged: forwarded.charged))
  } else {
    Err(xerr.XnetError.Denied("sender has no relay binding"))
  }
}

## A Keepalive frame carries no payload.
export pure keepalive(payload: Bytes) -> Result[Unit, Error] {
  if payload.len() != 0 { return Err(xerr.XnetError.Invalid("relay keepalive carries a payload")) }
  Ok(())
}
