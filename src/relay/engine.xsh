##! Pure relay frame effects: bind admission, opaque forwarding and keepalive.
##!
##! Frames arrive already decoded by `contracts.wire`. The connection's bound
##! device is the authenticated sender; a frame that names another device is
##! refused rather than trusted. Rejected input is an `Err` and leaves relay
##! state unchanged.

use contracts.control as ctl
use contracts.error as xerr
use contracts.relay as relay
use contracts.wire as wire
use relay.frames as frames
use relay.session as session

## The state and reply a successful Bind frame produces.
export type BindEffect = {core: session.Core, device: Str, ack: Bytes}

## The next state and deliver frame a successful Send produces.
export type SendEffect = {core: session.Core, target: Str, frame: Bytes, charged: Int}

## Verifies a Bind frame's grant, binds the device endpoint and prepares its BindAck.
export pure bind(core: session.Core, current: Str?, frame: wire.RelayFrame, endpoint: ctl.Endpoint, key: Bytes, relay_name: Str, now_ms: Int) -> Result[BindEffect, Error] {
  bind_for(core, current, frame, endpoint, key, relay_name, relay.MAX_BINDING_MS, now_ms)
}

## Like `bind` with an explicit binding lifetime cap in milliseconds.
export pure bind_for(core: session.Core, current: Str?, frame: wire.RelayFrame, endpoint: ctl.Endpoint, key: Bytes, relay_name: Str, binding_ms: Int, now_ms: Int) -> Result[BindEffect, Error] {
  if frame.kind != .Bind { return Err(xerr.XnetError.Invalid("relay frame is not a bind")) }
  guard let device = frame.device else { return Err(xerr.XnetError.Invalid("a bind needs a device")) }
  if let bound = current {
    if bound != device { return Err(xerr.XnetError.Denied("connection is already bound to another device")) }
  }
  let admitted = session.admit_for(core, key, relay_name, frame.payload, endpoint, binding_ms, now_ms)?
  if admitted.grant.device != device { return Err(xerr.XnetError.Denied("bind device does not match its grant")) }
  let ack = frames.bind_ack_frame(device)?
  Ok(BindEffect(core: admitted.core, device:, ack:))
}

## Routes one Send frame from the connection's bound device and prepares the
## Deliver frame for the destination.
export pure send(core: session.Core, device: Str?, frame: wire.RelayFrame, now_ms: Int) -> Result[SendEffect, Error] {
  if frame.kind != .Send { return Err(xerr.XnetError.Invalid("relay frame is not a send")) }
  guard let from = device else { return Err(xerr.XnetError.Denied("sender has no relay binding")) }
  guard let declared = frame.device else { return Err(xerr.XnetError.Invalid("a send needs a device")) }
  if declared != from { return Err(xerr.XnetError.Denied("send device does not match the connection's binding")) }
  guard let to = frame.peer else { return Err(xerr.XnetError.Invalid("a send needs a destination")) }
  let forwarded = session.forward(core, from, to, frame.payload, now_ms)?
  let deliver = wire.relay_deliver_envelope(frame.envelope)?
  Ok(SendEffect(core: forwarded.core, target: to, frame: deliver, charged: forwarded.charged))
}

## Accepts a Keepalive from the connection's bound device only.
export pure keepalive(frame: wire.RelayFrame, device: Str?) -> Result[Unit, Error] {
  if frame.kind != .Keepalive { return Err(xerr.XnetError.Invalid("relay frame is not a keepalive")) }
  guard let from = device else { return Err(xerr.XnetError.Denied("sender has no relay binding")) }
  guard let declared = frame.device else { return Err(xerr.XnetError.Invalid("a keepalive needs a device")) }
  if declared != from { return Err(xerr.XnetError.Denied("keepalive device does not match the connection's binding")) }
  Ok(())
}
