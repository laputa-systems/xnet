##! Bounded wire formats for the rootless xnet SDK: signed handshake
##! messages, AEAD record headers and reliable stream frames.
##!
##! Every decoder enforces exact lengths and explicit bounds before slicing or
##! allocating: names are DNS-safe device names, keys are 32 bytes, reasons are
##! closed enums, sequence numbers and counters stay below `MAX_SEQ`, and
##! flow-control windows never exceed `RECV_WINDOW_BYTES`. Application data is
##! carried only inside encrypted frames; handshake bodies carry public keys,
##! device and service names and signatures.

use bytes
use contracts.error as xerr
use contracts.identity as id

## Protocol version of every handshake, record and frame.
export const VERSION = 1

## Size of a session id in bytes.
export const SID_BYTES = 16

## Size of an X25519 or Ed25519 key in bytes.
export const KEY_BYTES = 32

## Size of an Ed25519 signature in bytes.
export const SIG_BYTES = 64

## Size of a ChaCha20-Poly1305 authentication tag in bytes.
export const TAG_BYTES = 16

## Size of a ChaCha20-Poly1305 nonce in bytes.
export const NONCE_BYTES = 12

## Longest device or service name in bytes.
export const MAX_NAME_BYTES = id.NAME_BYTES

## Longest handshake reason text in bytes.
export const MAX_REASON_BYTES = 96

## Longest reset reason text in bytes.
export const MAX_RESET_TEXT_BYTES = 96

## Largest accepted handshake message in bytes.
export const MAX_HANDSHAKE_BYTES = 320

## Application bytes carried by one data chunk.
export const CHUNK_BYTES = 1024

## Largest accepted stream sequence number or record counter.
export const MAX_SEQ = 1099511627776

## Largest flow-control window a peer may advertise, and the receive buffer cap.
export const RECV_WINDOW_BYTES = 65536

## Fixed stream frame header size: kind, seq, ack, window and data length.
export const FRAME_HEADER_BYTES = 23

## Largest encoded stream frame.
export const MAX_FRAME_BYTES = FRAME_HEADER_BYTES + CHUNK_BYTES

## Record header size: version, session id and record counter.
export const RECORD_HEADER_BYTES = 1 + SID_BYTES + 8

## Largest accepted encrypted record.
export const MAX_RECORD_BYTES = RECORD_HEADER_BYTES + MAX_FRAME_BYTES + TAG_BYTES

## Domain separator of the client Hello signature.
export const HELLO_DOMAIN = "xnet-sdk-hello-v1"

## Domain separator of the server Reply signature.
export const REPLY_DOMAIN = "xnet-sdk-reply-v1"

## Domain separator of the session key derivation.
export const KEY_DOMAIN = "xnet-sdk-keys-v1"

## Handshake outcome reason; the wire code is stable across versions.
export enum Reason: Str {
  Accept = "accept", DeniedPolicy = "policy", UnknownPeer = "unknown-peer",
  ServiceNotFound = "unknown-service", Unauthenticated = "unauthenticated",
  Capacity = "backpressure", LeaseExpired = "map-expired", BadRequest = "bad-request",
}

## Stream reset reason; the wire code is stable across versions.
export enum ResetReason: Str {
  Denied = "denied", UnknownService = "unknown-service", MapExpired = "map-expired",
  Backpressure = "backpressure", Protocol = "protocol", Closed = "closed",
  PeerUnknown = "unknown-peer",
}

## Stream frame family.
export enum FrameType: Str { Data = "data", Ack = "ack", Fin = "fin", Reset = "reset" }

## A client Hello: sid, ephemeral key, claimed device and requested service.
export type Hello = {sid: Bytes, ephemeral: Bytes, device: Str, service: Str, auth: Bytes}

## Unsigned Hello fields.
export type HelloFields = {sid: Bytes, ephemeral: Bytes, device: Str, service: Str}

## A server Reply: sid, ephemeral key, outcome reason, server device and text.
export type Reply = {sid: Bytes, ephemeral: Bytes, reason: Reason, device: Str, text: Str, auth: Bytes}

## Unsigned Reply fields.
export type ReplyFields = {sid: Bytes, ephemeral: Bytes, reason: Reason, device: Str, text: Str}

## One stream frame; `data` is empty for Ack and Fin and carries the encoded
## reset reason for Reset.
export type Frame = {kind: FrameType, seq: Int, ack: Int, window: Int, data: Bytes}

## A decoded stream reset reason and bounded text.
export type ResetInfo = {reason: ResetReason, text: Str}

## Decoded record parts: the AAD header, the opaque counter and the sealed body.
export type RecordParts = {sid: Bytes, counter: Int, header: Bytes, sealed: Bytes}

# A decoded name and the offset after it.
type NamedPart = {value: Str, next: Int}

## A decoded Hello with its signed body.
export type DecodedHello = {hello: Hello, body: Bytes}

## A decoded Reply with its signed body.
export type DecodedReply = {reply: Reply, body: Bytes}

## Wire reason code of a handshake outcome.
export pure reason_code(reason: Reason) -> Int {
  match reason {
    Accept => 0
    DeniedPolicy => 1
    UnknownPeer => 2
    ServiceNotFound => 3
    Unauthenticated => 4
    Capacity => 5
    LeaseExpired => 6
    BadRequest => 7
  }
}

## Handshake outcome for a wire reason code, or null when unknown.
export pure reason_from_code(code: Int) -> Reason? {
  match code {
    0 => .Accept
    1 => .DeniedPolicy
    2 => .UnknownPeer
    3 => .ServiceNotFound
    4 => .Unauthenticated
    5 => .Capacity
    6 => .LeaseExpired
    7 => .BadRequest
    else => null
  }
}

## Stable token of a handshake reason.
export pure reason_token(reason: Reason) -> Str {
  match reason {
    Accept => "accept"
    DeniedPolicy => "policy"
    UnknownPeer => "unknown-peer"
    ServiceNotFound => "unknown-service"
    Unauthenticated => "unauthenticated"
    Capacity => "backpressure"
    LeaseExpired => "map-expired"
    BadRequest => "bad-request"
  }
}

## Wire code of a reset reason.
export pure reset_code(reason: ResetReason) -> Int {
  match reason {
    Denied => 1
    UnknownService => 2
    MapExpired => 3
    Backpressure => 4
    Protocol => 5
    Closed => 6
    PeerUnknown => 7
  }
}

## Reset reason for a wire code, or null when unknown.
export pure reset_from_code(code: Int) -> ResetReason? {
  match code {
    1 => .Denied
    2 => .UnknownService
    3 => .MapExpired
    4 => .Backpressure
    5 => .Protocol
    6 => .Closed
    7 => .PeerUnknown
    else => null
  }
}

## Stable token of a reset reason.
export pure reset_token(reason: ResetReason) -> Str {
  match reason {
    Denied => "denied"
    UnknownService => "unknown-service"
    MapExpired => "map-expired"
    Backpressure => "backpressure"
    Protocol => "protocol"
    Closed => "closed"
    PeerUnknown => "unknown-peer"
  }
}

## Wire code of a frame kind.
export pure frame_code(kind: FrameType) -> Int {
  match kind {
    Data => 1
    Ack => 2
    Fin => 3
    Reset => 4
  }
}

## Frame kind for a wire code, or null when unknown.
export pure frame_from_code(code: Int) -> FrameType? {
  match code {
    1 => .Data
    2 => .Ack
    3 => .Fin
    4 => .Reset
    else => null
  }
}

pure need(data: Bytes, at: Int, count: Int) -> Result[Unit, Error] {
  if at < 0 or count < 0 or at + count > data.len() {
    return Err(xerr.XnetError.Invalid("sdk wire payload is truncated"))
  }
  Ok(())
}

pure read_name(data: Bytes, at: Int) -> Result[NamedPart, Error] {
  let _ = need(data, at, 1)?
  let length = data.byte_at(at) ?? 0
  if length == 0 or length > MAX_NAME_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_NAME_BYTES, received: length))
  }
  let _ = need(data, at + 1, length)?
  let text = data.slice(at + 1, length).utf8()?
  guard id.name_ok(text) else {
    return Err(xerr.XnetError.Invalid(f"invalid sdk name {text}"))
  }
  Ok({value: text, next: at + 1 + length})
}

pure name_field(text: Str) -> Result[Bytes, Error] {
  guard id.name_ok(text) else { return Err(xerr.XnetError.Invalid(f"invalid sdk name {text}")) }
  let raw = bytes.from_text(text)
  Ok(bytes.concat([bytes.from_ints([raw.len()])?, raw]))
}

## Encodes the signed-body fields of a Hello.
export pure encode_hello_fields(fields: HelloFields) -> Result[Bytes, Error] {
  if fields.sid.len() != SID_BYTES {
    return Err(xerr.XnetError.Invalid(f"session id has {fields.sid.len()} bytes, expected {SID_BYTES}"))
  }
  if fields.ephemeral.len() != KEY_BYTES {
    return Err(xerr.XnetError.Invalid(f"ephemeral key has {fields.ephemeral.len()} bytes, expected {KEY_BYTES}"))
  }
  let device = name_field(fields.device)?
  let service = name_field(fields.service)?
  Ok(bytes.concat([
    bytes.from_ints([VERSION])?, fields.sid, fields.ephemeral, device, service,
  ]))
}

## Decodes one Hello body exactly; trailing or truncated bytes are refused.
export pure decode_hello_fields(body: Bytes) -> Result[HelloFields, Error] {
  if body.len() > MAX_HANDSHAKE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_HANDSHAKE_BYTES, received: body.len()))
  }
  let _ = need(body, 0, 1 + SID_BYTES + KEY_BYTES)?
  let version = body.byte_at(0) ?? 0
  if version != VERSION {
    return Err(xerr.XnetError.Unsupported(f"sdk handshake version {version}"))
  }
  let sid = body.slice(1, SID_BYTES)
  let ephemeral = body.slice(1 + SID_BYTES, KEY_BYTES)
  let device = read_name(body, 1 + SID_BYTES + KEY_BYTES)?
  let service = read_name(body, device.next)?
  if service.next != body.len() {
    return Err(xerr.XnetError.Invalid("sdk hello body has trailing bytes"))
  }
  Ok(HelloFields(sid: sid, ephemeral: ephemeral, device: device.value, service: service.value))
}

## Encodes one complete Hello.
export pure encode_hello(hello: Hello) -> Result[Bytes, Error] {
  if hello.auth.len() != SIG_BYTES {
    return Err(xerr.XnetError.Bounds(limit: SIG_BYTES, received: hello.auth.len()))
  }
  let body = encode_hello_fields(HelloFields(
    sid: hello.sid, ephemeral: hello.ephemeral, device: hello.device, service: hello.service,
  ))?
  let encoded = bytes.concat([body, hello.auth])
  if encoded.len() > MAX_HANDSHAKE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_HANDSHAKE_BYTES, received: encoded.len()))
  }
  Ok(encoded)
}

## Decodes one complete Hello, returning its signed body and fields.
export pure decode_hello(data: Bytes) -> Result[DecodedHello, Error] {
  if data.len() > MAX_HANDSHAKE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_HANDSHAKE_BYTES, received: data.len()))
  }
  if data.len() <= SIG_BYTES {
    return Err(xerr.XnetError.Invalid("sdk hello is shorter than its signature"))
  }
  let body = data.slice(0, data.len() - SIG_BYTES)
  let auth = data.slice(data.len() - SIG_BYTES, SIG_BYTES)
  let fields = decode_hello_fields(body)?
  Ok(DecodedHello(hello: Hello(sid: fields.sid, ephemeral: fields.ephemeral, device: fields.device, service: fields.service, auth: auth), body: body))
}

## Encodes the signed-body fields of a Reply.
export pure encode_reply_fields(fields: ReplyFields) -> Result[Bytes, Error] {
  if fields.sid.len() != SID_BYTES {
    return Err(xerr.XnetError.Invalid(f"session id has {fields.sid.len()} bytes, expected {SID_BYTES}"))
  }
  if fields.ephemeral.len() != KEY_BYTES {
    return Err(xerr.XnetError.Invalid(f"ephemeral key has {fields.ephemeral.len()} bytes, expected {KEY_BYTES}"))
  }
  let text_raw = bytes.from_text(fields.text)
  if text_raw.len() > MAX_REASON_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_REASON_BYTES, received: text_raw.len()))
  }
  let device = name_field(fields.device)?
  Ok(bytes.concat([
    bytes.from_ints([VERSION])?, fields.sid, fields.ephemeral,
    bytes.from_ints([reason_code(fields.reason)])?, device,
    bytes.from_ints([text_raw.len()])?, text_raw,
  ]))
}

## Decodes one Reply body exactly; trailing or truncated bytes are refused.
export pure decode_reply_fields(body: Bytes) -> Result[ReplyFields, Error] {
  if body.len() > MAX_HANDSHAKE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_HANDSHAKE_BYTES, received: body.len()))
  }
  let _ = need(body, 0, 1 + SID_BYTES + KEY_BYTES + 1)?
  let version = body.byte_at(0) ?? 0
  if version != VERSION {
    return Err(xerr.XnetError.Unsupported(f"sdk handshake version {version}"))
  }
  let sid = body.slice(1, SID_BYTES)
  let ephemeral = body.slice(1 + SID_BYTES, KEY_BYTES)
  let code_at = 1 + SID_BYTES + KEY_BYTES
  let code = body.byte_at(code_at) ?? -1
  guard let reason = reason_from_code(code) else {
    return Err(xerr.XnetError.Invalid(f"unknown sdk handshake reason code {code}"))
  }
  let device = read_name(body, code_at + 1)?
  let _ = need(body, device.next, 1)?
  let text_len = body.byte_at(device.next) ?? 0
  if text_len > MAX_REASON_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_REASON_BYTES, received: text_len))
  }
  let text_at = device.next + 1
  let _ = need(body, text_at, text_len)?
  if text_at + text_len != body.len() {
    return Err(xerr.XnetError.Invalid("sdk reply body has trailing bytes"))
  }
  let text = body.slice(text_at, text_len).utf8()?
  Ok(ReplyFields(sid: sid, ephemeral: ephemeral, reason: reason, device: device.value, text: text))
}

## Encodes one complete Reply.
export pure encode_reply(reply: Reply) -> Result[Bytes, Error] {
  if reply.auth.len() != SIG_BYTES {
    return Err(xerr.XnetError.Bounds(limit: SIG_BYTES, received: reply.auth.len()))
  }
  let body = encode_reply_fields(ReplyFields(
    sid: reply.sid, ephemeral: reply.ephemeral, reason: reply.reason, device: reply.device, text: reply.text,
  ))?
  let encoded = bytes.concat([body, reply.auth])
  if encoded.len() > MAX_HANDSHAKE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_HANDSHAKE_BYTES, received: encoded.len()))
  }
  Ok(encoded)
}

## Decodes one complete Reply, returning its signed body and fields.
export pure decode_reply(data: Bytes) -> Result[DecodedReply, Error] {
  if data.len() > MAX_HANDSHAKE_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_HANDSHAKE_BYTES, received: data.len()))
  }
  if data.len() <= SIG_BYTES {
    return Err(xerr.XnetError.Invalid("sdk reply is shorter than its signature"))
  }
  let body = data.slice(0, data.len() - SIG_BYTES)
  let auth = data.slice(data.len() - SIG_BYTES, SIG_BYTES)
  let fields = decode_reply_fields(body)?
  Ok(DecodedReply(reply: Reply(sid: fields.sid, ephemeral: fields.ephemeral, reason: fields.reason, device: fields.device, text: fields.text, auth: auth), body: body))
}

## Encodes the payload of a Reset frame.
export pure encode_reset_data(info: ResetInfo) -> Result[Bytes, Error] {
  let text_raw = bytes.from_text(info.text)
  if text_raw.len() > MAX_RESET_TEXT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_RESET_TEXT_BYTES, received: text_raw.len()))
  }
  Ok(bytes.concat([
    bytes.from_ints([reset_code(info.reason), text_raw.len()])?, text_raw,
  ]))
}

## Decodes the payload of a Reset frame.
export pure decode_reset_data(data: Bytes) -> Result[ResetInfo, Error] {
  if data.len() < 2 or data.len() > 2 + MAX_RESET_TEXT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: 2 + MAX_RESET_TEXT_BYTES, received: data.len()))
  }
  let code = data.byte_at(0) ?? -1
  guard let reason = reset_from_code(code) else {
    return Err(xerr.XnetError.Invalid(f"unknown sdk reset reason code {code}"))
  }
  let text_len = data.byte_at(1) ?? 0
  if text_len > MAX_RESET_TEXT_BYTES or data.len() != 2 + text_len {
    return Err(xerr.XnetError.Invalid("sdk reset reason is truncated or has trailing bytes"))
  }
  Ok(ResetInfo(reason: reason, text: data.slice(2, text_len).utf8()?))
}

## Encodes one stream frame.
export pure encode_frame(frame: Frame) -> Result[Bytes, Error] {
  let _ = validate_frame(frame)?
  let head = bytes.concat([
    bytes.from_ints([frame_code(frame.kind)])?,
    bytes.pack_be(frame.seq, 8)?,
    bytes.pack_be(frame.ack, 8)?,
    bytes.pack_be(frame.window, 4)?,
    bytes.pack_be(frame.data.len(), 2)?,
  ])
  Ok(bytes.concat([head, frame.data]))
}

pure validate_frame(frame: Frame) -> Result[Unit, Error] {
  if frame.seq < 0 or frame.seq > MAX_SEQ {
    return Err(xerr.XnetError.Bounds(limit: MAX_SEQ, received: frame.seq))
  }
  if frame.ack < 0 or frame.ack > MAX_SEQ {
    return Err(xerr.XnetError.Bounds(limit: MAX_SEQ, received: frame.ack))
  }
  if frame.window < 0 or frame.window > RECV_WINDOW_BYTES {
    return Err(xerr.XnetError.Bounds(limit: RECV_WINDOW_BYTES, received: frame.window))
  }
  if frame.data.len() > CHUNK_BYTES {
    return Err(xerr.XnetError.Bounds(limit: CHUNK_BYTES, received: frame.data.len()))
  }
  match frame.kind {
    Data => {
      if frame.data.len() == 0 {
        return Err(xerr.XnetError.Invalid("a data frame carries at least one byte"))
      }
    }
    Ack => {
      if frame.seq != 0 or frame.data.len() != 0 {
        return Err(xerr.XnetError.Invalid("an ack frame carries no sequence or data"))
      }
    }
    Fin => {
      if frame.data.len() != 0 {
        return Err(xerr.XnetError.Invalid("a fin frame carries no data"))
      }
    }
    Reset => {
      if frame.seq != 0 or frame.ack != 0 or frame.window != 0 {
        return Err(xerr.XnetError.Invalid("a reset frame carries no sequence or window"))
      }
      let _ = decode_reset_data(frame.data)?
    }
  }
  Ok(())
}

## Decodes one complete stream frame; trailing or truncated bytes are refused.
export pure decode_frame(plain: Bytes) -> Result[Frame, Error] {
  if plain.len() > MAX_FRAME_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_FRAME_BYTES, received: plain.len()))
  }
  let _ = need(plain, 0, FRAME_HEADER_BYTES)?
  let code = plain.byte_at(0) ?? -1
  guard let kind = frame_from_code(code) else {
    return Err(xerr.XnetError.Invalid(f"unknown sdk frame kind {code}"))
  }
  let seq = bytes.unpack_be(plain, 8, 1)?
  let ack = bytes.unpack_be(plain, 8, 9)?
  let window = bytes.unpack_be(plain, 4, 17)?
  let length = bytes.unpack_be(plain, 2, 21)?
  if length < 0 or length > CHUNK_BYTES {
    return Err(xerr.XnetError.Bounds(limit: CHUNK_BYTES, received: length))
  }
  if plain.len() != FRAME_HEADER_BYTES + length {
    return Err(xerr.XnetError.Invalid(f"sdk frame declares {length} data bytes, carries {plain.len() - FRAME_HEADER_BYTES}"))
  }
  let frame = Frame(kind: kind, seq: seq, ack: ack, window: window, data: plain.slice(FRAME_HEADER_BYTES, length))
  let _ = validate_frame(frame)?
  Ok(frame)
}

## ChaCha20-Poly1305 nonce for one record counter: four zero bytes followed by
## the big-endian counter.
export pure counter_nonce(counter: Int) -> Result[Bytes, Error] {
  if counter < 0 or counter > MAX_SEQ {
    return Err(xerr.XnetError.Bounds(limit: MAX_SEQ, received: counter))
  }
  Ok(bytes.concat([bytes.zero(4)?, bytes.pack_be(counter, 8)?]))
}

## Authenticated (AAD) record header: version, session id and counter.
export pure record_header(sid: Bytes, counter: Int) -> Result[Bytes, Error] {
  if sid.len() != SID_BYTES {
    return Err(xerr.XnetError.Invalid(f"session id has {sid.len()} bytes, expected {SID_BYTES}"))
  }
  if counter < 0 or counter > MAX_SEQ {
    return Err(xerr.XnetError.Bounds(limit: MAX_SEQ, received: counter))
  }
  Ok(bytes.concat([bytes.from_ints([VERSION])?, sid, bytes.pack_be(counter, 8)?]))
}

## Joins an authenticated header and sealed body into one record.
export pure encode_record(header: Bytes, sealed: Bytes) -> Result[Bytes, Error] {
  if header.len() != RECORD_HEADER_BYTES {
    return Err(xerr.XnetError.Invalid(f"record header has {header.len()} bytes, expected {RECORD_HEADER_BYTES}"))
  }
  if sealed.len() < FRAME_HEADER_BYTES + TAG_BYTES {
    return Err(xerr.XnetError.Invalid("record sealed body is shorter than a frame"))
  }
  let record = bytes.concat([header, sealed])
  if record.len() > MAX_RECORD_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_RECORD_BYTES, received: record.len()))
  }
  Ok(record)
}

## Splits one record into its authenticated header, session id, counter and
## sealed body, enforcing the record bound before any decryption.
export pure decode_record_parts(record: Bytes) -> Result[RecordParts, Error] {
  if record.len() > MAX_RECORD_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_RECORD_BYTES, received: record.len()))
  }
  if record.len() < RECORD_HEADER_BYTES + FRAME_HEADER_BYTES + TAG_BYTES {
    return Err(xerr.XnetError.Invalid("sdk record is shorter than its header and tag"))
  }
  let version = record.byte_at(0) ?? 0
  if version != VERSION {
    return Err(xerr.XnetError.Unsupported(f"sdk record version {version}"))
  }
  let sid = record.slice(1, SID_BYTES)
  let counter = bytes.unpack_be(record, 8, 1 + SID_BYTES)?
  if counter < 0 or counter > MAX_SEQ {
    return Err(xerr.XnetError.Bounds(limit: MAX_SEQ, received: counter))
  }
  let header = record.slice(0, RECORD_HEADER_BYTES)
  let sealed = record.slice(RECORD_HEADER_BYTES, record.len() - RECORD_HEADER_BYTES)
  Ok(RecordParts(sid: sid, counter: counter, header: header, sealed: sealed))
}
