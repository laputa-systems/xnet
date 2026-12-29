##! Pure adapter-loop model for the XSH transport loop: endpoint parsing, path
##! file token mapping, state file text in the native adapter's key order,
##! relay retry backoff and streaming relay-frame decoding over the
##! `contracts.wire` codec. No socket, file, process or clock effects live here.

use bytes
use contracts.error as xerr
use contracts.identity as id
use contracts.wire as wire

## Largest opaque relay payload, matching `contracts.wire.RELAY_BYTES`.
export const RELAY_BYTES = wire.RELAY_BYTES

## Longest relay device name, matching `contracts.identity.NAME_BYTES`.
export const NAME_BYTES = id.NAME_BYTES

## Largest relay frame body: kind, two name lengths and names plus payload.
export const MAX_BODY_BYTES = 3 + 2 * NAME_BYTES + RELAY_BYTES

## Largest complete relay frame: four length bytes plus the body.
export const MAX_FRAME_BYTES = 4 + MAX_BODY_BYTES

## Bound on the unparsed relay receive buffer: two maximum frames.
export const RX_CAPACITY = 2 * MAX_FRAME_BYTES

## Largest accepted grant token file.
export const GRANT_MAX_BYTES = 1024

## Largest accepted path file.
export const PATH_FILE_MAX_BYTES = 4096

## Path file polling interval in milliseconds.
export const PATH_POLL_MS = 100

## First relay reconnect delay after a failure.
export const RELAY_RETRY_MIN_MS = 200

## Longest relay reconnect delay.
export const RELAY_RETRY_MAX_MS = 2000

## A dirty state file is written at most this often, in milliseconds.
export const STATE_WRITE_MS = 5000

## Datagrams drained from one socket before yielding to the other events.
export const DRAIN_BUDGET = 64

## Relay connect, handshake and bind deadline, matching `xnet-adapter`.
export const RELAY_TIMEOUT_MS = 5000

## Adapter data-path mode selected by the `--mode` option and path file.
export enum Mode: Str { Direct = "direct", Relay = "relay", None = "none" }

## One IPv4 `host:port` endpoint with canonical dotted-quad text.
export type Endpoint = {host: Str, port: Int}

## Adapter counters in state file order.
export type Counters = {
  from_wg_pkts: Int,
  from_wg_bytes: Int,
  from_underlay_pkts: Int,
  from_underlay_bytes: Int,
  drops: Int,
  oversized: Int,
  relay_connects: Int,
  relay_errors: Int,
  relay_frames_tx: Int,
  relay_frames_rx: Int,
}

## Relay reconnect backoff state.
export type Backoff = {delay_ms: Int, next_attempt_ms: Int}

## Where the adapter sends WireGuard traffic and where direct packets go.
export type PathState = {mode: Mode, peer: Endpoint?}

## Outcome class of one streaming decode attempt.
export enum DecodeOutcome: Str { Incomplete = "incomplete", BadLength = "bad-length", BadFrame = "bad-frame", Complete = "complete" }

## One streaming decode attempt: `consume` bytes belong to the frame or, for a
## bad frame, are dropped; `Incomplete` consumes nothing.
export type StreamFrame = {outcome: DecodeOutcome, frame: wire.RelayFrame?, consume: Int}

## Connection phase of the relay session.
export enum RelayPhase: Str { Idle = "idle", Binding = "binding", Bound = "bound" }

## What the loop does with one decoded relay frame.
export enum FrameAction: Str { Drop = "drop", AckBind = "ack-bind", CountRx = "count-rx", Deliver = "deliver", Fail = "fail" }

## Counters a frame moves before its action runs. A Deliver frame counts
## `relay_frames_rx` only after its datagram reaches the WireGuard socket.
export type FrameDecision = {action: FrameAction, drops: Int, relay_frames_rx: Int}

## All-zero adapter counters.
export pure zero_counters() -> Counters {
  Counters(
    from_wg_pkts: 0, from_wg_bytes: 0, from_underlay_pkts: 0, from_underlay_bytes: 0,
    drops: 0, oversized: 0, relay_connects: 0, relay_errors: 0,
    relay_frames_tx: 0, relay_frames_rx: 0,
  )
}

## Backoff before any relay failure: attempt at once.
export pure backoff_start() -> Backoff { Backoff(delay_ms: 0, next_attempt_ms: 0) }

## Backoff after a bound session: the next failure starts at the minimum delay.
export pure backoff_bound() -> Backoff { backoff_start() }

## Backoff after a relay failure at `now_ms`: 200 ms doubled to 2000 ms.
export pure backoff_failed(previous: Backoff, now_ms: Int) -> Backoff {
  var delay = previous.delay_ms
  if delay <= 0 {
    delay = RELAY_RETRY_MIN_MS
  } else if delay < RELAY_RETRY_MAX_MS {
    delay *= 2
    if delay > RELAY_RETRY_MAX_MS { delay = RELAY_RETRY_MAX_MS }
  }
  Backoff(delay_ms: delay, next_attempt_ms: now_ms + delay)
}

## Parses a canonical IPv4 `host:port` endpoint with a decimal port in 1..65535.
export pure parse_endpoint(text: Str) -> Result[Endpoint, Error] {
  let marker = text.find(":") ?? -1
  if marker <= 0 { return Err(xerr.XnetError.Invalid(f"invalid endpoint {text}")) }
  if text.find(":", marker + 1) != null { return Err(xerr.XnetError.Invalid(f"invalid endpoint {text}")) }
  let host_text = text[0..marker]
  let port_text = text[marker + 1..text.byte_len()]
  if host_text.is_empty() or port_text.is_empty() or port_text.byte_len() > 5 {
    return Err(xerr.XnetError.Invalid(f"invalid endpoint {text}"))
  }
  let host = id.canonical_ipv4(host_text)?
  if host != host_text { return Err(xerr.XnetError.Invalid(f"endpoint host {host_text} is not canonical")) }
  for index in range(port_text.count_chars()) {
    let ch = port_text[index..index + 1]
    if "0123456789".find(ch) == null { return Err(xerr.XnetError.Invalid(f"invalid endpoint port in {text}")) }
  }
  let port = port_text.parse_int() ?? -1
  if port < 1 or port > 65535 or port_text != f"{port}" {
    return Err(xerr.XnetError.Invalid(f"invalid endpoint port in {text}"))
  }
  Ok(Endpoint(host:, port:))
}

## Canonical `host:port` text for an endpoint.
export pure format_endpoint(endpoint: Endpoint) -> Str { f"{endpoint.host}:{endpoint.port}" }

## Maps path file content onto mode and peer. Tokens are space or tab
## separated; `mode=direct|relay|none` selects the mode (`mode=relay` is ignored
## when no relay options are configured) and `peer=host:port` updates the direct
## peer when it parses. Other or invalid tokens are ignored, keeping the
## previous value.
export pure parse_path_text(text: Str, relay_configured: Bool, current: PathState) -> PathState {
  var mode = current.mode
  var peer = current.peer
  for line in text.split("\n") {
    for raw_token in line.replace("\t", with: " ").split(" ") {
      var token = raw_token
      if token.ends_with("\r") { token = token[0..token.byte_len() - 1] }
      if token.is_empty() or token.byte_len() >= 160 { continue }
      if token.starts_with("mode=") {
        let value = token[5..token.byte_len()]
        if value == "direct" {
          mode = .Direct
        } else if value == "none" {
          mode = .None
        } else if value == "relay" and relay_configured {
          mode = .Relay
        }
      } else if token.starts_with("peer=") {
        match parse_endpoint(token[5..token.byte_len()]) {
          Ok(parsed) => { peer = parsed }
          Err(_) => ()
        }
      }
    }
  }
  PathState(mode:, peer:)
}

## Mode word written to the state file.
export pure mode_text(mode: Mode) -> Str {
  match mode {
    Direct => "direct"
    Relay => "relay"
    None => "none"
  }
}

## State file text in the native adapter's exact key order; `peer` is empty
## when no underlay peer is known.
export pure state_text(counters: Counters, mode: Mode, peer: Endpoint?) -> Str {
  var peer_text = ""
  if let endpoint = peer { peer_text = format_endpoint(endpoint) }
  (
    f"from_wg_pkts={counters.from_wg_pkts}\n"
    + f"from_wg_bytes={counters.from_wg_bytes}\n"
    + f"from_underlay_pkts={counters.from_underlay_pkts}\n"
    + f"from_underlay_bytes={counters.from_underlay_bytes}\n"
    + f"drops={counters.drops}\n"
    + f"oversized={counters.oversized}\n"
    + f"relay_connects={counters.relay_connects}\n"
    + f"relay_errors={counters.relay_errors}\n"
    + f"relay_frames_tx={counters.relay_frames_tx}\n"
    + f"relay_frames_rx={counters.relay_frames_rx}\n"
    + f"mode={mode_text(mode)}\n"
    + f"peer={peer_text}\n"
  )
}

## Encodes a Bind frame carrying the device name and grant token.
export pure encode_bind(device: Str, token: Bytes) -> Result[Bytes, Error] {
  wire.encode_relay(.Bind, device, null, token)
}

## Encodes a Send frame from `device` to `peer` around an opaque datagram.
export pure encode_send(device: Str, peer: Str, payload: Bytes) -> Result[Bytes, Error] {
  wire.encode_relay(.Send, device, peer, payload)
}

## Decodes one frame from the front of a relay receive buffer. The four-byte
## length prefix bounds the frame before `contracts.wire.decode_relay` checks
## the kind, names and payload:
## - fewer than four bytes, or fewer than the declared frame: Incomplete;
## - a declared body outside `3..=2*NAME_BYTES+RELAY_BYTES`: BadLength;
## - a complete frame the wire codec refuses: BadFrame, consuming the frame;
## - otherwise Ok with the codec's frame.
export pure decode_stream(data: Bytes) -> StreamFrame {
  if data.len() < 4 { return StreamFrame(outcome: .Incomplete, frame: null, consume: 0) }
  let declared = bytes.unpack_be(data, 4, 0) ?? -1
  if declared < 3 or declared - 3 > 2 * NAME_BYTES + RELAY_BYTES {
    return StreamFrame(outcome: .BadLength, frame: null, consume: 0)
  }
  let total = 4 + declared
  if data.len() < total {
    return StreamFrame(outcome: .Incomplete, frame: null, consume: 0)
  }
  let prefix = data.slice(0, total)
  match wire.decode_relay(prefix) {
    Ok(frame) => StreamFrame(outcome: .Complete, frame:, consume: total)
    Err(_) => StreamFrame(outcome: .BadFrame, frame: null, consume: total)
  }
}

## Decides what a decoded frame does in the adapter's relay state. A bound
## Rejected is the relay shedding one Send: counted as a dropped frame and a
## received frame while the session stays bound. A Rejected before binding is
## fatal. Deliver is forwarded only while bound in relay mode for this device
## from the configured peer device. Bind and Send frames from the relay, and
## anything unexpected, are dropped.
export pure frame_decision(
  phase: RelayPhase,
  mode: Mode,
  frame: wire.RelayFrame,
  device: Str,
  peer_device: Str,
) -> FrameDecision {
  if frame.kind == .BindAck {
    if frame.device != device {
      return FrameDecision(action: .Drop, drops: 1, relay_frames_rx: 0)
    }
    if phase == .Binding {
      return FrameDecision(action: .AckBind, drops: 0, relay_frames_rx: 1)
    }
    if phase == .Bound {
      return FrameDecision(action: .CountRx, drops: 0, relay_frames_rx: 1)
    }
    return FrameDecision(action: .Drop, drops: 1, relay_frames_rx: 0)
  }
  if frame.kind == .Deliver {
    let valid = phase == .Bound and mode == .Relay
      and frame.peer == device and frame.device == peer_device
    if valid {
      return FrameDecision(action: .Deliver, drops: 0, relay_frames_rx: 0)
    }
    return FrameDecision(action: .Drop, drops: 1, relay_frames_rx: 0)
  }
  if frame.kind == .Keepalive {
    if phase == .Bound {
      return FrameDecision(action: .CountRx, drops: 0, relay_frames_rx: 1)
    }
    return FrameDecision(action: .Drop, drops: 1, relay_frames_rx: 0)
  }
  if frame.kind == .Rejected {
    if phase == .Bound {
      return FrameDecision(action: .Drop, drops: 1, relay_frames_rx: 1)
    }
    return FrameDecision(action: .Fail, drops: 0, relay_frames_rx: 1)
  }
  FrameDecision(action: .Drop, drops: 1, relay_frames_rx: 0)
}
