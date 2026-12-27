##! Thin relay frame constructors and accessors over `contracts.wire`.
##!
##! `contracts.wire` owns the relay envelope layout, bounds and kind-specific
##! field shapes. These helpers only name the frames the client and server send
##! and read back the typed fields a caller needs.

use bytes
use contracts.error as xerr
use contracts.wire as wire

## Device name used on a Rejected frame before a connection has bound a device.
export const UNKNOWN_DEVICE = "unknown"

## A decoded Deliver frame: the authenticated sender, the destination device and
## the opaque payload.
export type Delivery = {from: Str, to: Str, payload: Bytes}

## Encodes a Bind frame carrying a device name and grant token.
export pure bind_frame(device: Str, token: Bytes) -> Result[Bytes, Error] {
  wire.encode_relay(.Bind, device, null, token)
}

## Encodes a BindAck frame for one admitted device.
export pure bind_ack_frame(device: Str) -> Result[Bytes, Error] {
  wire.encode_relay(.BindAck, device, null, bytes.zero(0)?)
}

## Encodes a Send frame from `device` to `peer` around an opaque payload.
export pure send_frame(device: Str, peer: Str, payload: Bytes) -> Result[Bytes, Error] {
  wire.encode_relay(.Send, device, peer, payload)
}

## Encodes a Deliver frame carrying the sender and destination device names.
export pure deliver_frame(device: Str, peer: Str, payload: Bytes) -> Result[Bytes, Error] {
  wire.encode_relay(.Deliver, device, peer, payload)
}

## Encodes a Keepalive frame for one bound device.
export pure keepalive_frame(device: Str) -> Result[Bytes, Error] {
  wire.encode_relay(.Keepalive, device, null, bytes.zero(0)?)
}

## Encodes a Rejected frame carrying a bounded reason.
export pure rejected_frame(device: Str, reason: Str) -> Result[Bytes, Error] {
  let text = bytes.from_text(reason)
  if text.len() == 0 { return Err(xerr.XnetError.Invalid("a rejection needs a reason")) }
  if text.len() > 256 { return Err(xerr.XnetError.Bounds(limit: 256, received: text.len())) }
  wire.encode_relay(.Rejected, device, null, text)
}

## Reads the reason text of a decoded Rejected frame.
export pure rejected_text(frame: wire.RelayFrame) -> Result[Str, Error] {
  if frame.kind != .Rejected { return Err(xerr.XnetError.Invalid("relay frame is not a rejection")) }
  frame.payload.utf8()
}

## Reads the sender, destination and opaque payload of a decoded Deliver frame.
export pure delivery(frame: wire.RelayFrame) -> Result[Delivery, Error] {
  if frame.kind != .Deliver { return Err(xerr.XnetError.Invalid("relay frame is not a delivery")) }
  if let from = frame.device {
    if let to = frame.peer {
      return Ok(Delivery(from:, to:, payload: frame.payload))
    }
  }
  Err(xerr.XnetError.Invalid("a delivery needs a sender and destination"))
}
