##! Bounded typed codecs for the frozen xnet control protocol.
##!
##! Every message body is encoded as big-endian fields with explicit lengths
##! and decoded only after checking bounds, names, key sizes and exact lengths.
##! The decoders reject truncated, trailing and oversized input and return the
##! typed contract records so the controller and client share one wire shape.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.payloads as payloads
use contracts.policy as pol
use contracts.routes as rtx
use contracts.wire as wire
use json
use net

## Protocol body version.
export const BODY_VERSION = 1

## Exact Hello body size: version byte plus challenge.
export const HELLO_BYTES = 33

## Challenge size in bytes.
export const CHALLENGE_BYTES = 32

## Auth nonce size in bytes.
export const AUTH_NONCE_BYTES = 16

## Ed25519 signature and proof size in bytes.
export const SIGNATURE_BYTES = 64

## Longest refusal text in bytes.
export const REFUSAL_TEXT_BYTES = 255

## Most accepted invitation id bytes.
export const INVITATION_ID_BYTES = 64

## Refusal reason codes from the frozen protocol doc.
export enum RefusalReason: Str {
  Unauthenticated = "unauthenticated",
  Revoked = "revoked",
  Expired = "expired",
  Stale = "stale",
  Malformed = "malformed",
  Denied = "denied",
  Internal = "internal",
}

## Wire reason code for one refusal reason.
export pure reason_to_code(reason: RefusalReason) -> Int {
  match reason {
    Unauthenticated => 1
    Revoked => 2
    Expired => 3
    Stale => 4
    Malformed => 5
    Denied => 6
    Internal => 7
  }
}

## Refusal reason for one wire reason code, or null when unknown.
export pure code_to_reason(code: Int) -> RefusalReason? {
  match code {
    1 => .Unauthenticated
    2 => .Revoked
    3 => .Expired
    4 => .Stale
    5 => .Malformed
    6 => .Denied
    7 => .Internal
    else => null
  }
}

## Maps one controller failure to the bounded refusal it may send.
export pure refusal_reason(failure: Error) -> RefusalReason {
  match failure {
    xerr.XnetError.Invalid {..} => .Malformed
    xerr.XnetError.Unsupported {..} => .Malformed
    xerr.XnetError.Denied {..} => .Denied
    xerr.XnetError.Stale {..} => .Stale
    xerr.XnetError.Expired {..} => .Expired
    xerr.XnetError.Bounds {..} => .Malformed
    else => .Internal
  }
}

## A decoded Refused body.
export type Refusal = {reason: RefusalReason, text: Str}

## Encodes one Refused body. The code must be 1..7 and the text at most 255 bytes.
export pure encode_refused(reason_code: Int, text: Str) -> Result[Bytes, Error] {
  if reason_code < 1 or reason_code > 7 {
    return Err(xerr.XnetError.Invalid(f"invalid refusal reason code {reason_code}"))
  }
  let raw = bytes.from_text(text)
  if raw.len() > REFUSAL_TEXT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: REFUSAL_TEXT_BYTES, received: raw.len()))
  }
  Ok(bytes.concat([bytes.from_ints([reason_code, raw.len()])?, raw]))
}

## Decodes one Refused body with exact length and known reason code.
export pure decode_refused(body: Bytes) -> Result[Refusal, Error] {
  if body.len() < 2 { return Err(xerr.XnetError.Invalid("refused body is truncated")) }
  let code = u8(body, 0)?
  guard let reason = code_to_reason(code) else {
    return Err(xerr.XnetError.Invalid(f"unknown refusal reason code {code}"))
  }
  let length = u8(body, 1)?
  if body.len() != 2 + length {
    return Err(xerr.XnetError.Invalid("refused body length does not match its header"))
  }
  let text = body.slice(2, length).utf8()?
  Ok(Refusal(reason:, text:))
}

## Encodes the 33-byte server Hello with a fresh 32-byte challenge.
export pure encode_hello(challenge: Bytes) -> Result[Bytes, Error] {
  if challenge.len() != CHALLENGE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: CHALLENGE_BYTES, received: challenge.len()))
  }
  Ok(bytes.concat([bytes.from_ints([BODY_VERSION])?, challenge]))
}

## Decodes one Hello body and returns its challenge.
export pure decode_hello(body: Bytes) -> Result[Bytes, Error] {
  if body.len() != HELLO_BYTES {
    return Err(xerr.XnetError.Invalid(f"hello body has {body.len()} bytes, expected {HELLO_BYTES}"))
  }
  let version = u8(body, 0)?
  if version != BODY_VERSION { return Err(xerr.XnetError.Unsupported(f"control body version {version}")) }
  Ok(body.slice(1, CHALLENGE_BYTES))
}

## Canonical bytes a device signs with its control key to authenticate a
## challenge: `xnet-auth-v1`, zero, challenge, zero, nonce, zero, device.
export pure auth_message(challenge: Bytes, nonce: Bytes, device: Str) -> Result[Bytes, Error] {
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  if challenge.len() != CHALLENGE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: CHALLENGE_BYTES, received: challenge.len()))
  }
  if nonce.len() != AUTH_NONCE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: AUTH_NONCE_BYTES, received: nonce.len()))
  }
  Ok(bytes.concat([
    bytes.from_text("xnet-auth-v1"), bytes.from_ints([0])?, challenge, bytes.from_ints([0])?,
    nonce, bytes.from_ints([0])?, bytes.from_text(device),
  ]))
}

## Authenticated sync request carried by an Acknowledge body.
export type AuthRequest = {
  device: Str,
  nonce: Bytes,
  signature: Bytes,
  has_generation: Int,
}

## Encodes one Acknowledge body.
export pure encode_acknowledge(request: AuthRequest) -> Result[Bytes, Error] {
  guard id.name_ok(request.device) else {
    return Err(xerr.XnetError.Invalid(f"invalid device name {request.device}"))
  }
  if request.nonce.len() != AUTH_NONCE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: AUTH_NONCE_BYTES, received: request.nonce.len()))
  }
  if request.signature.len() != SIGNATURE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: SIGNATURE_BYTES, received: request.signature.len()))
  }
  if request.has_generation < 0 {
    return Err(xerr.XnetError.Invalid("has_generation is not negative"))
  }
  let name = bytes.from_text(request.device)
  Ok(bytes.concat([
    bytes.from_ints([BODY_VERSION, name.len()])?, name,
    bytes.from_ints([AUTH_NONCE_BYTES])?, request.nonce,
    bytes.from_ints([SIGNATURE_BYTES])?, request.signature,
    bytes.pack_be(request.has_generation, 8)?,
  ]))
}

## Decodes one Acknowledge body with exact length and valid name, nonce and
## signature sizes.
export pure decode_acknowledge(body: Bytes) -> Result[AuthRequest, Error] {
  if body.len() < 92 + 1 { return Err(xerr.XnetError.Invalid("acknowledge body is truncated")) }
  let version = u8(body, 0)?
  if version != BODY_VERSION { return Err(xerr.XnetError.Unsupported(f"control body version {version}")) }
  let name_len = u8(body, 1)?
  if name_len < 1 or name_len > id.NAME_BYTES {
    return Err(xerr.XnetError.Bounds(limit: id.NAME_BYTES, received: name_len))
  }
  let name = fixed(body, 2, name_len).utf8()?
  guard id.name_ok(name) else { return Err(xerr.XnetError.Invalid(f"invalid device name {name}")) }
  let at = 2 + name_len
  let nonce_len = u8(body, at)?
  if nonce_len != AUTH_NONCE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: AUTH_NONCE_BYTES, received: nonce_len))
  }
  let nonce = fixed(body, at + 1, AUTH_NONCE_BYTES)?
  let sig_len = u8(body, at + 1 + AUTH_NONCE_BYTES)?
  if sig_len != SIGNATURE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: SIGNATURE_BYTES, received: sig_len))
  }
  let signature = fixed(body, at + 2 + AUTH_NONCE_BYTES, SIGNATURE_BYTES)?
  let gen_at = at + 2 + AUTH_NONCE_BYTES + SIGNATURE_BYTES
  let has_generation = u64(body, gen_at)?
  if body.len() != gen_at + 8 {
    return Err(xerr.XnetError.Invalid("acknowledge body carries trailing or missing bytes"))
  }
  Ok(AuthRequest(device: name, nonce:, signature:, has_generation:))
}

## Enrollment request carried by an Enroll body.
export type EnrollRequest = {
  invitation_id: Str,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  enroll_proof: Bytes,
  auth_nonce: Bytes,
  auth_signature: Bytes,
}

## Encodes one Enroll body.
export pure encode_enroll(request: EnrollRequest) -> Result[Bytes, Error] {
  if request.invitation_id.is_empty() or request.invitation_id.byte_len() > INVITATION_ID_BYTES {
    return Err(xerr.XnetError.Invalid("invalid invitation id"))
  }
  guard id.name_ok(request.device) else {
    return Err(xerr.XnetError.Invalid(f"invalid device name {request.device}"))
  }
  let _ = id.key_bytes(request.control_key)?
  guard id.ed25519_public_ok(request.control_key) else {
    return Err(xerr.XnetError.Denied("control key is small-order or non-canonical"))
  }
  let _ = id.key_bytes(request.wg_key)?
  let _ = fixed_bytes(request.binding, SIGNATURE_BYTES, "binding")?
  let _ = fixed_bytes(request.enroll_proof, SIGNATURE_BYTES, "enrollment proof")?
  let _ = fixed_bytes(request.auth_nonce, AUTH_NONCE_BYTES, "auth nonce")?
  let _ = fixed_bytes(request.auth_signature, SIGNATURE_BYTES, "auth signature")?
  let invitation = bytes.from_text(request.invitation_id)
  let name = bytes.from_text(request.device)
  Ok(bytes.concat([
    bytes.from_ints([BODY_VERSION, invitation.len()])?, invitation,
    bytes.from_ints([name.len()])?, name,
    request.control_key, request.wg_key, request.binding, request.enroll_proof,
    request.auth_nonce, request.auth_signature,
  ]))
}

## Decodes one Enroll body with exact length, names, key sizes and canonical
## control key.
export pure decode_enroll(body: Bytes) -> Result[EnrollRequest, Error] {
  if body.len() < 275 + 2 { return Err(xerr.XnetError.Invalid("enroll body is truncated")) }
  let version = u8(body, 0)?
  if version != BODY_VERSION { return Err(xerr.XnetError.Unsupported(f"control body version {version}")) }
  let id_len = u8(body, 1)?
  if id_len < 1 or id_len > INVITATION_ID_BYTES {
    return Err(xerr.XnetError.Bounds(limit: INVITATION_ID_BYTES, received: id_len))
  }
  let invitation_id = fixed(body, 2, id_len).utf8()?
  if invitation_id.is_empty() or invitation_id.byte_len() > INVITATION_ID_BYTES {
    return Err(xerr.XnetError.Invalid("invalid invitation id"))
  }
  let name_len_at = 2 + id_len
  let name_len = u8(body, name_len_at)?
  if name_len < 1 or name_len > id.NAME_BYTES {
    return Err(xerr.XnetError.Bounds(limit: id.NAME_BYTES, received: name_len))
  }
  let device = fixed(body, name_len_at + 1, name_len).utf8()?
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let at = name_len_at + 1 + name_len
  let control_key = fixed(body, at, id.KEY_BYTES)?
  guard id.ed25519_public_ok(control_key) else {
    return Err(xerr.XnetError.Denied("control key is small-order or non-canonical"))
  }
  let wg_key = fixed(body, at + 32, id.KEY_BYTES)?
  let binding = fixed(body, at + 64, SIGNATURE_BYTES)?
  let enroll_proof = fixed(body, at + 128, SIGNATURE_BYTES)?
  let auth_nonce = fixed(body, at + 192, AUTH_NONCE_BYTES)?
  let auth_signature = fixed(body, at + 208, SIGNATURE_BYTES)?
  let end = at + 272
  if body.len() != end {
    return Err(xerr.XnetError.Invalid("enroll body carries trailing or missing bytes"))
  }
  Ok(EnrollRequest(
    invitation_id:, device:, control_key:, wg_key:, binding:, enroll_proof:, auth_nonce:, auth_signature:,
  ))
}

## Encodes an EnrollResult body (the enrollment snapshot).
export pure encode_enroll_result(snapshot: ctl.Snapshot) -> Result[Bytes, Error] {
  codecx.encode_snapshot(snapshot)
}

## Decodes an EnrollResult body.
export pure decode_enroll_result(body: Bytes) -> Result[ctl.Snapshot, Error] {
  codecx.decode_snapshot(body)
}

## Rotation request carried by a Rotate body.
export type RotateRequest = {
  device: Str,
  new_control_key: Bytes,
  new_wg_key: Bytes,
  new_binding: Bytes,
  rotation_proof: Bytes,
  nonce: Bytes,
  auth_signature: Bytes,
}

## Encodes one Rotate body.
export pure encode_rotate(request: RotateRequest) -> Result[Bytes, Error] {
  guard id.name_ok(request.device) else {
    return Err(xerr.XnetError.Invalid(f"invalid device name {request.device}"))
  }
  let _ = id.key_bytes(request.new_control_key)?
  guard id.ed25519_public_ok(request.new_control_key) else {
    return Err(xerr.XnetError.Denied("new control key is small-order or non-canonical"))
  }
  let _ = id.key_bytes(request.new_wg_key)?
  let _ = fixed_bytes(request.new_binding, SIGNATURE_BYTES, "new binding")?
  let _ = fixed_bytes(request.rotation_proof, SIGNATURE_BYTES, "rotation proof")?
  let _ = fixed_bytes(request.nonce, AUTH_NONCE_BYTES, "auth nonce")?
  let _ = fixed_bytes(request.auth_signature, SIGNATURE_BYTES, "auth signature")?
  let name = bytes.from_text(request.device)
  Ok(bytes.concat([
    bytes.from_ints([BODY_VERSION, name.len()])?, name,
    request.new_control_key, request.new_wg_key, request.new_binding,
    request.rotation_proof, request.nonce, request.auth_signature,
  ]))
}

## Decodes one Rotate body with exact length, name and key hygiene.
export pure decode_rotate(body: Bytes) -> Result[RotateRequest, Error] {
  if body.len() < 274 + 1 { return Err(xerr.XnetError.Invalid("rotate body is truncated")) }
  let version = u8(body, 0)?
  if version != BODY_VERSION { return Err(xerr.XnetError.Unsupported(f"control body version {version}")) }
  let name_len = u8(body, 1)?
  if name_len < 1 or name_len > id.NAME_BYTES {
    return Err(xerr.XnetError.Bounds(limit: id.NAME_BYTES, received: name_len))
  }
  let device = fixed(body, 2, name_len).utf8()?
  guard id.name_ok(device) else { return Err(xerr.XnetError.Invalid(f"invalid device name {device}")) }
  let at = 2 + name_len
  let new_control_key = fixed(body, at, id.KEY_BYTES)?
  guard id.ed25519_public_ok(new_control_key) else {
    return Err(xerr.XnetError.Denied("new control key is small-order or non-canonical"))
  }
  let new_wg_key = fixed(body, at + 32, id.KEY_BYTES)?
  let new_binding = fixed(body, at + 64, SIGNATURE_BYTES)?
  let rotation_proof = fixed(body, at + 128, SIGNATURE_BYTES)?
  let nonce = fixed(body, at + 192, AUTH_NONCE_BYTES)?
  let auth_signature = fixed(body, at + 208, SIGNATURE_BYTES)?
  if body.len() != at + 272 {
    return Err(xerr.XnetError.Invalid("rotate body carries trailing or missing bytes"))
  }
  Ok(RotateRequest(
    device:, new_control_key:, new_wg_key:, new_binding:, rotation_proof:, nonce:, auth_signature:,
  ))
}

## The three shapes of a map response body.
export enum MapStatus: Str { Snapshot = "snapshot", Delta = "delta", UpToDate = "up-to-date" }

## Status byte for one map response status.
export pure status_code(status: MapStatus) -> Int {
  match status {
    Snapshot => 0
    Delta => 1
    UpToDate => 2
  }
}

## Map response status for one status byte, or null when unknown.
export pure code_status(code: Int) -> MapStatus? {
  match code {
    0 => .Snapshot
    1 => .Delta
    2 => .UpToDate
    else => null
  }
}

## Control frame kind that carries one map response status.
export pure map_kind(status: MapStatus) -> wire.ControlKind {
  match status {
    Snapshot => .MapSnapshot
    Delta => .MapDelta
    UpToDate => .Acknowledge
  }
}

## Map response status carried by one control frame kind, or null.
export pure kind_status(kind: wire.ControlKind) -> MapStatus? {
  match kind {
    wire.MapSnapshot => .Snapshot
    wire.MapDelta => .Delta
    wire.Acknowledge => .UpToDate
    else => null
  }
}

## Payload fields carried by every map response.
export type Payloads = {
  policy: pol.Policy?,
  zone: dnsx.Zone?,
  split: List[dnsx.SplitRule]?,
  routes: List[rtx.Route]?,
}

## Controller relay offer carried by a map response.
export type RelayOffer = {
  name: Str,
  endpoint: ctl.Endpoint,
  ca_sha256: Bytes,
  grant: Bytes,
}

## One decoded map response body.
export type MapResponse = {
  status: MapStatus,
  generation: Int,
  update: ctl.Update?,
  payloads: Payloads,
  relay: RelayOffer?,
}

type BytesPart = {value: Bytes, next: Int}
type RelayPart = {value: RelayOffer, next: Int}

## Encodes one relay offer in the frozen binary layout.
export pure encode_relay_offer(offer: RelayOffer) -> Result[Bytes, Error] {
  guard id.name_ok(offer.name) else { return Err(xerr.XnetError.Invalid(f"invalid relay name {offer.name}")) }
  if offer.endpoint.family != .V4 {
    return Err(xerr.XnetError.Invalid("relay offer endpoint must be IPv4"))
  }
  let _ = ctl.validate_endpoint(offer.endpoint)?
  let raw = id.ipv4_bytes(offer.endpoint.address)?
  if offer.ca_sha256.len() != 32 {
    return Err(xerr.XnetError.Bounds(limit: 32, received: offer.ca_sha256.len()))
  }
  if offer.grant.len() == 0 { return Err(xerr.XnetError.Invalid("relay grant is empty")) }
  if offer.grant.len() > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: offer.grant.len()))
  }
  let name = bytes.from_text(offer.name)
  Ok(bytes.concat([
    bytes.from_ints([name.len()])?, name, bytes.from_ints([4])?, raw,
    bytes.pack_be(offer.endpoint.port, 2)?, offer.ca_sha256,
    bytes.pack_be(offer.grant.len(), 4)?, offer.grant,
  ]))
}

## Decodes one relay offer at `at`, returning its value and the next offset.
export pure decode_relay_offer_at(data: Bytes, at: Int) -> Result[RelayPart, Error] {
  let name_len = u8(data, at)?
  if name_len < 1 or name_len > id.NAME_BYTES {
    return Err(xerr.XnetError.Bounds(limit: id.NAME_BYTES, received: name_len))
  }
  let name = fixed(data, at + 1, name_len).utf8()?
  guard id.name_ok(name) else { return Err(xerr.XnetError.Invalid(f"invalid relay name {name}")) }
  let pos = at + 1 + name_len
  let family = u8(data, pos)?
  if family != 4 { return Err(xerr.XnetError.Invalid(f"relay offer family is {family}, expected 4")) }
  let raw = fixed(data, pos + 1, 4)?
  let port = u16(data, pos + 5)?
  let endpoint = ctl.Endpoint(address: id.ipv4_text(raw)?, port: port, family: .V4)
  let _ = ctl.validate_endpoint(endpoint)?
  let ca = fixed(data, pos + 7, 32)?
  let grant_len = u32(data, pos + 39)?
  if grant_len < 1 or grant_len > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: grant_len))
  }
  let grant = fixed(data, pos + 43, grant_len)?
  Ok(RelayPart(
    value: RelayOffer(name:, endpoint:, ca_sha256: ca, grant:),
    next: pos + 43 + grant_len,
  ))
}

## Decodes one complete relay offer with no trailing bytes.
export pure decode_relay_offer(data: Bytes) -> Result[RelayOffer, Error] {
  let part = decode_relay_offer_at(data, 0)?
  if part.next != data.len() { return Err(xerr.XnetError.Invalid("relay offer carries trailing bytes")) }
  Ok(part.value)
}

## Encodes one map response body. `addresses` and `active_devices` are the
## registry's mesh addresses and active device names used to validate routes.
export pure encode_map_response(
  response: MapResponse,
  addresses: List[Str],
  active_devices: List[Str],
) -> Result[Bytes, Error] {
  if response.generation < 0 { return Err(xerr.XnetError.Invalid("response generation is not negative")) }
  var update_bytes = bytes.zero(0)?
  match response.status {
    Snapshot => {
      guard let update = response.update else { return Err(xerr.XnetError.Invalid("snapshot response needs a full update")) }
      match update {
        ctl.Full(snapshot) => {
          if snapshot.generation != response.generation {
            return Err(xerr.XnetError.Invalid("snapshot generation does not match its response"))
          }
          update_bytes = codecx.encode_snapshot(snapshot)?
        }
        ctl.Incremental(delta) => {
          let _ = delta
          return Err(xerr.XnetError.Invalid("snapshot response needs a full update"))
        }
      }
    }
    Delta => {
      guard let update = response.update else { return Err(xerr.XnetError.Invalid("delta response needs an incremental update")) }
      match update {
        ctl.Incremental(delta) => {
          if delta.generation != response.generation {
            return Err(xerr.XnetError.Invalid("delta generation does not match its response"))
          }
          update_bytes = codecx.encode_delta(delta)?
        }
        ctl.Full(snapshot) => {
          let _ = snapshot
          return Err(xerr.XnetError.Invalid("delta response needs an incremental update"))
        }
      }
    }
    UpToDate => {
      if response.update != null { return Err(xerr.XnetError.Invalid("up-to-date response cannot carry an update")) }
    }
  }
  var policy_bytes = bytes.zero(0)?
  if let policy = response.payloads.policy { policy_bytes = payloads.encode_policy(policy)? }
  var zone_bytes = bytes.zero(0)?
  if let zone = response.payloads.zone { zone_bytes = payloads.encode_zone(zone)? }
  var split_bytes = bytes.zero(0)?
  if let split = response.payloads.split {
    guard let zone = response.payloads.zone else {
      return Err(xerr.XnetError.Invalid("split payload requires a zone payload"))
    }
    split_bytes = payloads.encode_split(split, zone)?
  }
  var routes_bytes = bytes.zero(0)?
  if let route_list = response.payloads.routes {
    routes_bytes = payloads.encode_routes(route_list, addresses, active_devices)?
  }
  var relay_bytes = bytes.zero(0)?
  if let offer = response.relay { relay_bytes = encode_relay_offer(offer)? }
  var chunks: List[Bytes] = [
    bytes.from_ints([status_code(response.status)])?,
    bytes.pack_be(response.generation, 8)?,
    bytes.pack_be(update_bytes.len(), 4)?, update_bytes,
    bytes.pack_be(policy_bytes.len(), 4)?, policy_bytes,
    bytes.pack_be(zone_bytes.len(), 4)?, zone_bytes,
    bytes.pack_be(split_bytes.len(), 4)?, split_bytes,
    bytes.pack_be(routes_bytes.len(), 4)?, routes_bytes,
    bytes.pack_be(relay_bytes.len(), 4)?, relay_bytes,
  ]
  let _ = chunks
  let body = bytes.concat(chunks)
  if body.len() > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: body.len()))
  }
  Ok(body)
}

## Decodes one map response body. The control frame kind must match the body
## status; split rules are validated against the sent zone and routes against
## the supplied mesh addresses and active devices.
export pure decode_map_response(
  kind: wire.ControlKind,
  body: Bytes,
  addresses: List[Str],
  active_devices: List[Str],
) -> Result[MapResponse, Error] {
  decode_map_response_common(kind, body, addresses, active_devices, false)
}

## Decodes one map response whose routes payload is validated structurally
## against its own owner names, for callers that do not hold the active device
## list (up-to-date and rotation responses). The controller already validated
## the routes against its registry before sending.
export pure decode_map_response_relaxed(
  kind: wire.ControlKind,
  body: Bytes,
) -> Result[MapResponse, Error] {
  decode_map_response_common(kind, body, [], [], true)
}

pure decode_map_response_common(
  kind: wire.ControlKind,
  body: Bytes,
  addresses: List[Str],
  active_devices: List[Str],
  relaxed_routes: Bool,
) -> Result[MapResponse, Error] {
  if body.len() > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: body.len()))
  }
  let status_byte = u8(body, 0)?
  guard let status = code_status(status_byte) else {
    return Err(xerr.XnetError.Invalid(f"unknown map response status {status_byte}"))
  }
  guard let expected = kind_status(kind) else {
    return Err(xerr.XnetError.Invalid("frame kind does not carry a map response"))
  }
  if expected != status {
    return Err(xerr.XnetError.Invalid("map response status does not match its frame kind"))
  }
  let generation = u64(body, 1)?
  let update_field = read_field(body, 9)?
  var update: ctl.Update? = null
  match status {
    Snapshot => {
      if update_field.value.len() == 0 {
        return Err(xerr.XnetError.Invalid("snapshot response carries no update"))
      }
      let snapshot = codecx.decode_snapshot(update_field.value)?
      if snapshot.generation != generation {
        return Err(xerr.XnetError.Invalid("snapshot generation does not match its response"))
      }
      let full: ctl.Update = .Full(snapshot)
      update = full
    }
    Delta => {
      if update_field.value.len() == 0 {
        return Err(xerr.XnetError.Invalid("delta response carries no update"))
      }
      let delta = codecx.decode_delta(update_field.value)?
      if delta.generation != generation {
        return Err(xerr.XnetError.Invalid("delta generation does not match its response"))
      }
      let incremental: ctl.Update = .Incremental(delta)
      update = incremental
    }
    UpToDate => {
      if update_field.value.len() != 0 {
        return Err(xerr.XnetError.Invalid("up-to-date response carries an update"))
      }
    }
  }
  let policy_field = read_field(body, update_field.next)?
  var policy: pol.Policy? = null
  if policy_field.value.len() > 0 { policy = payloads.decode_policy(policy_field.value)? }
  let zone_field = read_field(body, policy_field.next)?
  var zone: dnsx.Zone? = null
  if zone_field.value.len() > 0 { zone = payloads.decode_zone(zone_field.value)? }
  let split_field = read_field(body, zone_field.next)?
  var split: List[dnsx.SplitRule]? = null
  if split_field.value.len() > 0 {
    guard let known_zone = zone else {
      return Err(xerr.XnetError.Invalid("split payload arrives without a zone payload"))
    }
    split = payloads.decode_split(split_field.value, known_zone)?
  }
  let routes_field = read_field(body, split_field.next)?
  var route_list: List[rtx.Route]? = null
  if routes_field.value.len() > 0 {
    if relaxed_routes {
      let parsed = json.decode(routes_field.value.utf8()?)?.require(List[rtx.Route])?
      var owners: List[Str] = []
      for route in parsed {
        if !(route.device in owners) { owners = [@owners, route.device] }
      }
      route_list = payloads.decode_routes(routes_field.value, [], owners)?
    } else {
      route_list = payloads.decode_routes(routes_field.value, addresses, active_devices)?
    }
  }
  let relay_field = read_field(body, routes_field.next)?
  var relay: RelayOffer? = null
  if relay_field.value.len() > 0 {
    relay = decode_relay_offer(relay_field.value)?
  }
  if relay_field.next != body.len() {
    return Err(xerr.XnetError.Invalid("map response carries trailing bytes"))
  }
  Ok(MapResponse(
    status:, generation:, update:,
    payloads: Payloads(policy:, zone:, split:, routes: route_list),
    relay:,
  ))
}

## Headroom reserved in every map response for the update field, relay offer
## and framing headers when a controller setter checks payload size.
export const PAYLOAD_HEADROOM_BYTES = 4096

## Returns the encoded size of all payload fields plus the map response
## header, status and length prefixes.
export pure payload_wire_size(
  policy: pol.Policy?,
  zone: dnsx.Zone?,
  split: List[dnsx.SplitRule]?,
  routes_list: List[rtx.Route]?,
  addresses: List[Str],
  active_devices: List[Str],
) -> Result[Int, Error] {
  var total = 1 + 8 + 6 * 4
  if let policy_value = policy {
    total += 4 + payloads.encode_policy(policy_value)?.len()
  }
  if let zone_value = zone {
    total += 4 + payloads.encode_zone(zone_value)?.len()
  }
  if let split_value = split {
    guard let zone_value = zone else {
      return Err(xerr.XnetError.Invalid("split payload requires a zone payload"))
    }
    total += 4 + payloads.encode_split(split_value, zone_value)?.len()
  }
  if let routes_value = routes_list {
    total += 4 + payloads.encode_routes(routes_value, addresses, active_devices)?.len()
  }
  Ok(total)
}

## Checks all payload fields encoded together against an explicit byte limit.
export pure check_payload_budget_with_limit(
  policy: pol.Policy?,
  zone: dnsx.Zone?,
  split: List[dnsx.SplitRule]?,
  routes_list: List[rtx.Route]?,
  addresses: List[Str],
  active_devices: List[Str],
  limit: Int,
) -> Result[Unit, Error] {
  if limit < 0 or limit > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Invalid(f"payload budget limit {limit} is out of range"))
  }
  let total = payload_wire_size(policy, zone, split, routes_list, addresses, active_devices)?
  if total > limit {
    return Err(xerr.XnetError.Bounds(limit:, received: total))
  }
  Ok(())
}

## Checks that all payload fields encoded together fit inside a control
## response with payload headroom to spare.
export pure check_payload_budget(
  policy: pol.Policy?,
  zone: dnsx.Zone?,
  split: List[dnsx.SplitRule]?,
  routes_list: List[rtx.Route]?,
  addresses: List[Str],
  active_devices: List[Str],
) -> Result[Unit, Error] {
  check_payload_budget_with_limit(
    policy, zone, split, routes_list, addresses, active_devices,
    wire.CONTROL_BYTES - PAYLOAD_HEADROOM_BYTES,
  )
}

pure read_field(data: Bytes, at: Int) -> Result[BytesPart, Error] {
  let length = u32(data, at)?
  if length < 0 or length > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: length))
  }
  let raw = fixed(data, at + 4, length)?
  Ok(BytesPart(value: raw, next: at + 4 + length))
}

## Reads exactly `count` bytes from a control connection; an empty read means
## the peer closed the connection.
export proc recv_exact(conn: TcpConnection, count: Int, timeout: Duration) -> Result[Bytes, Error] {
  if count < 0 or count > wire.CONTROL_BYTES + 6 {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES + 6, received: count))
  }
  if count == 0 { return bytes.zero(0) }
  var parts: List[Bytes] = []
  var have = 0
  while have < count {
    let chunk = match conn.recv(max_bytes: count - have, timeout: timeout) {
      Ok(data) => Ok(data)
      Err(failure) => Err(xerr.XnetError.Denied(f"control read failed: {failure.message}"))
    }
    match chunk {
      Ok(data) => {
        if data.len() == 0 { return Err(xerr.XnetError.Denied("control connection closed")) }
        parts += [data]
        have += data.len()
      }
      Err(failure) => return Err(failure)
    }
  }
  Ok(bytes.concat(parts))
}

## Reads one bounded, complete control frame from a TLS connection.
export proc read_frame(conn: TcpConnection, timeout: Duration) -> Result[wire.ControlFrame, Error] {
  let header = recv_exact(conn, 6, timeout)?
  let version = header.byte_at(0) ?? 0
  if version != wire.VERSION {
    return Err(xerr.XnetError.Unsupported(f"control frame version {version}"))
  }
  let declared = bytes.unpack_be(header, 4, 2)?
  if declared < 0 { return Err(xerr.XnetError.Invalid("control frame length is out of range")) }
  if declared > wire.CONTROL_BYTES {
    return Err(xerr.XnetError.Bounds(limit: wire.CONTROL_BYTES, received: declared))
  }
  let body = recv_exact(conn, declared, timeout)?
  wire.decode_control(bytes.concat([header, body]))
}

## Sends one bounded control frame on a TLS connection.
export proc send_frame(
  conn: TcpConnection,
  kind: wire.ControlKind,
  body: Bytes,
  timeout: Duration,
) -> Result[Unit, Error] {
  let frame = wire.encode_control(kind, body)?
  match conn.send(frame, timeout: timeout) {
    Ok(_) => Ok(())
    Err(failure) => Err(xerr.XnetError.Denied(f"control write failed: {failure.message}"))
  }
}

pure need(data: Bytes, at: Int, count: Int) -> Result[Unit, Error] {
  if at < 0 or count < 0 or at + count > data.len() {
    return Err(xerr.XnetError.Invalid("control body is truncated"))
  }
  Ok(())
}

pure u8(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 1)?
  data.byte_at(at) ?? 0
}

pure u16(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 2)?
  bytes.unpack_be(data, 2, at)
}

pure u32(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 4)?
  bytes.unpack_be(data, 4, at)
}

pure u64(data: Bytes, at: Int) -> Result[Int, Error] {
  let _ = need(data, at, 8)?
  let value = bytes.unpack_be(data, 8, at)?
  if value < 0 { return Err(xerr.XnetError.Invalid("encoded time is out of range")) }
  Ok(value)
}

pure fixed(data: Bytes, at: Int, count: Int) -> Result[Bytes, Error] {
  let _ = need(data, at, count)?
  Ok(data.slice(at, count))
}

pure fixed_bytes(raw: Bytes, count: Int, label: Str) -> Result[Bytes, Error] {
  if raw.len() != count {
    return Err(xerr.XnetError.Bounds(limit: count, received: raw.len()))
  }
  let _ = label
  Ok(raw)
}
