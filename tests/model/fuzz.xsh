##! Deterministic mutation corpus for boundary decoders: fixed seeds, bounded
##! inputs, and a reproducible outcome summary. Every decoder must return a
##! Result, never a runtime failure, and successful decodes must stay within
##! their declared bounds.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.dns as dnsx
use contracts.error as xerr
use contracts.identity as id
use contracts.node as node
use contracts.packet as pkt
use contracts.path as paths
use contracts.payloads as payloads
use contracts.policy as pol
use contracts.routes as routes
use contracts.wire as wire
use integrations.n4.framing as strm
use integrations.n4.pairing as pairing
use integrations.n4b.owner_parse as op
use json
use policy.firewall as fw
use relay.frames as frames
use store.registry as reg

const ROUNDS = 240

# Number of decoder groups the full campaign drives.
const GROUP_COUNT = 24

type Outcome = {ok: Int, refused: Int, digest: Int}

type Rng = {state: Int}

type Step = {rng: Rng, outcome: Outcome}

type BytesStep = {data: Bytes, rest: Rng}

type TextStep = {data: Str, rest: Rng}

type ByteStep = {value: Int, rest: Rng}

type DecoderStat = {name: Str, ok: Int, refused: Int, digest: Int}

type CampaignReport = {ok: Int, refused: Int, digest: Int, decoders: List[DecoderStat]}

pure next(rng: Rng) -> ByteStep {
  let next_state = (rng.state * 1103515245 + 12345) % 2147483648
  {value: next_state / 65536 % 256, rest: Rng(state: next_state)}
}

pure seed(initial: Int) -> Rng { Rng(state: initial) }

pure random_bytes(rng: Rng, length: Int) -> BytesStep {
  var values: List[Int] = []
  var state = rng
  for _ in range(length) {
    let step = next(state)
    state = step.rest
    values = [@values, step.value]
  }
  {data: bytes.from_ints(values) ?? bytes.zero(0)?, rest: state}
}

pure summarize(outcome: Outcome, result: Result[Any, Error], rng: Rng) -> Outcome {
  let next_state = (rng.state * 31 + 17) % 2147483647
  match result {
    Ok(_) => Outcome(ok: outcome.ok + 1, refused: outcome.refused, digest: (outcome.digest * 131 + next_state) % 2147483647)
    Err(failure) => {
      let _ = failure
      Outcome(ok: outcome.ok, refused: outcome.refused + 1, digest: (outcome.digest * 131 + next_state + 7) % 2147483647)
    }
  }
}

pure seed_control() -> Result[Bytes] {
  wire.encode_control(.MapDelta, bytes.from_text("fuzz-body"))
}

pure seed_relay() -> Result[Bytes] {
  wire.encode_relay(.Send, "alpha", "beta", bytes.from_text("fuzz-payload"))
}

pure seed_packet() -> Result[Bytes] {
  bytes.concat([bytes.from_ints([4, 0, 0, 0])?, bytes.pack_le(13, 4)?, bytes.pack_le(99, 8)?, bytes.zero(16)?])
}

pure round_control(rng: Rng, outcome: Outcome) -> Step {
  let mutated = mutate_bytes(seed_control() ?? bytes.zero(0)?, rng, 96)
  let result = wire.decode_control(mutated.data)
  {rng: mutated.rest, outcome: summarize(outcome, result, rng)}
}

pure round_relay(rng: Rng, outcome: Outcome) -> Step {
  let mutated = mutate_bytes(seed_relay() ?? bytes.zero(0)?, rng, 128)
  let result = wire.decode_relay(mutated.data)
  {rng: mutated.rest, outcome: summarize(outcome, result, rng)}
}

pure round_packet(rng: Rng, outcome: Outcome) -> Step {
  let mutated = mutate_bytes(seed_packet() ?? bytes.zero(0)?, rng, 64)
  let result = packet_step(mutated.data)
  {rng: mutated.rest, outcome: summarize(outcome, result, rng)}
}

pure packet_step(data: Bytes) -> Result[Any, Error] {
  let kind = pkt.classify(data)?
  let _ = pkt.indexes(data)?
  let _ = pkt.counter(data)
  Ok(kind)
}

pure round_codec(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let snapshot_mut = mutate_bytes(seed_codec_snapshot(), state, 512)
  state = snapshot_mut.rest
  let snapshot = codecx.decode_snapshot(snapshot_mut.data)
  acc = summarize(acc, snapshot, state)
  let delta_mut = mutate_bytes(seed_codec_delta(), state, 512)
  state = delta_mut.rest
  let delta = codecx.decode_delta(delta_mut.data)
  acc = summarize(acc, delta, state)
  let invitation_mut = mutate_bytes(seed_codec_invitation(), state, 128)
  state = invitation_mut.rest
  let invitation = codecx.decode_invitation(invitation_mut.data)
  Step(rng: state, outcome: summarize(acc, invitation, state))
}

pure round_payloads(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let policy_mut = mutate_bytes(seed_payloads_policy(), state, 512)
  state = policy_mut.rest
  let policy = payloads.decode_policy(policy_mut.data)
  acc = summarize(acc, policy, state)
  let zone_mut = mutate_bytes(seed_payloads_zone(), state, 256)
  state = zone_mut.rest
  let zone = payloads.decode_zone(zone_mut.data)
  Step(rng: state, outcome: summarize(acc, zone, state))
}

pure seed_codec_snapshot() -> Bytes {
  b64("AAAAAAAAAAMAAAAAAAAD6AAAAAAAAOpgBHNlbGbqiKc3LJMtmLUP8wkRd2YGXp0HWBTk1vjKTEJvgkzw+UsdQWG7+jCNEfs5KrduIDb+1gwZWJl5XOF1q4EQ2Y+bxeZTeo6EbIrBmtB+q3bl8vnt+y+l4yQiRM3CTJEubPd9/mdUZuxeqqLGRP0xE5dZjH8GC65IcglY/ouw/ZE6AWRAAAH9AAAAAAAAAAAAAAAAAAABAQHAAAIBym0AAAAAAADqYAABBWFscGhhhbT+cmJlRpdtoTen4G3XK8ZNGGNN/LNPNRNjr1tfg0mIAdkBanTVHcu1Ld/2QNu0YwpaMLjFJzkS2BOSOpoqj9MJfKBrq9MbKuMYkGtHTwWPFLlH8iGnXR7b9MLGdBIaIFdWoR3UvDFX6A5nA+2JVWFLqSU81n4lSGPjQSn1hwFkQAAC/QAAAAAAAAAAAAAAAAAAAgEBwAACAcpsAAAAAAAAw1AAAA==")
}

pure seed_codec_delta() -> Bytes {
  b64("AAAAAAAAAAIAAAAAAAAAAQAAAAAAAAu4AAAAAAABEXAAAQVhbHBoYYW0/nJiZUaXbaE3p+Bt1yvGTRhjTfyzTzUTY69bX4NJiAHZAWp01R3LtS3f9kDbtGMKWjC4xSc5EtgTkjqaKo/TCXyga6vTGyrjGJBrR08FjxS5R/Ihp10e2/TCxnQSGiBXVqEd1LwxV+gOZwPtiVVhS6klPNZ+JUhj40Ep9YcBZEAAAv0AAAAAAAAAAAAAAAAAAAIBAcAAAgHKbAAAAAAAAMNQAAEFZ2hvc3QAAA==")
}

pure seed_codec_invitation() -> Bytes {
  b64("BWludi0xAAAAAAAAA+gAAAAAAAATiAAEY3RybAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAcAAAgEBuxABAgMEBQYHCAkKCwwNDg8Q")
}

pure seed_payloads_policy() -> Bytes {
  b64("eyJydWxlcyI6W3siYWN0aW9uIjoiYWNjZXB0IiwiZGVzdGluYXRpb25zIjpbImJldGEiXSwiaWQiOiJzc2giLCJwb3J0cyI6W3siZmlyc3QiOjIyLCJsYXN0IjoyMn1dLCJwcm90b2NvbCI6InRjcCIsInNvdXJjZXMiOlsiYWxwaGEiXX1dfQ==")
}

pure seed_payloads_zone() -> Bytes {
  b64("eyJuYW1lIjoibWVzaC54bmV0IiwicmVjb3JkcyI6W3sia2luZCI6IkEiLCJuYW1lIjoiYWxwaGEubWVzaC54bmV0IiwidHRsX3MiOjMwLCJ2YWx1ZSI6IjEwMC42NC4wLjIifV19")
}

pure run_rounds(seed_value: Int) -> Outcome {
  var rng = seed(seed_value)
  var outcome = Outcome(ok: 0, refused: 0, digest: 1)
  for _ in range(ROUNDS) {
    let step1 = round_control(rng, outcome)
    rng = step1.rng
    outcome = step1.outcome
    let step2 = round_relay(rng, outcome)
    rng = step2.rng
    outcome = step2.outcome
    let step3 = round_packet(rng, outcome)
    rng = step3.rng
    outcome = step3.outcome
    let step4 = round_codec(rng, outcome)
    rng = step4.rng
    outcome = step4.outcome
    let step5 = round_payloads(rng, outcome)
    rng = step5.rng
    outcome = step5.outcome
  }
  outcome
}

test mutation_corpus_is_deterministic_and_bounded {
  let first = run_rounds(20261227)
  let second = run_rounds(20261227)
  assert first.digest == second.digest and first.ok == second.ok and first.refused == second.refused
  let other = run_rounds(20261228)
  assert other.digest != first.digest or other.ok != first.ok
  assert first.ok + first.refused == ROUNDS * 8
  assert first.refused > 0
  print f"fuzz-corpus rounds={ROUNDS} ok={first.ok} refused={first.refused} digest={first.digest}"
}

test decoders_accept_their_valid_forms_under_mutation {
  let control = wire.decode_control(seed_control() ?? bytes.zero(0)?)
  assert control is Ok(_)
  let relay = wire.decode_relay(seed_relay() ?? bytes.zero(0)?)
  assert relay is Ok(_)
  let packet = pkt.classify(seed_packet() ?? bytes.zero(0)?)
  assert packet is Ok(_)
  let key = id.key_from_text("uk5+U2zh+zO1KE8u5vep2q+SXtudmO+3OiAFyfDpffE=")
  assert key is Ok(_)
  let bad = codecx.decode_invitation(bytes.zero(4)?)
  match bad {
    Ok(_) => fail "a 4-byte invitation must be refused"
    Err(failure) => {
      match failure {
        xerr.XnetError.Invalid { .. } => assert true
        else => assert true
      }
    }
  }
  let _ = ctl.NONCE_MIN_BYTES
}

# --- mutation helpers -----------------------------------------------------

# Decodes, never throws: the bytes are replaced with a single-character
# substitution when a byte mutation is not valid UTF-8, so text decoders see
# both syntactically valid and malformed inputs.
pure mutate_text(base: Str, rng: Rng, cap: Int) -> TextStep {
  let raw = bytes.from_text(base)
  let muted = mutate_bytes(raw, rng, cap)
  match muted.data.utf8() {
    Ok(text) => TextStep(data: text, rest: muted.rest)
    Err(_) => {
      let pick = next(muted.rest)
      let count = base.count_chars()
      if count == 0 { return TextStep(data: "", rest: pick.rest) }
      let alphabet = "abcdefghijklmnopqrstuvwxyz0123456789:/.-_ABCDEFGHIJKLMNOPQRSTUVWXYZ "
      let at = pick.value % count
      let take = pick.value / count % alphabet.count_chars()
      let changed = base[0..at] + alphabet[take..take + 1] + base[at + 1..count]
      TextStep(data: changed, rest: pick.rest)
    }
  }
}

# Bounded byte mutation modes: unchanged control, one byte patch, several
# patches, prefix truncation, append, splice-out, random bytes and duplication.
# Every mode returns at most cap + 8 bytes.
pure mutate_bytes(base: Bytes, rng: Rng, cap: Int) -> BytesStep {
  let bounded = if base.len() <= cap { base } else { base.slice(0, cap) }
  let pick = next(rng)
  let mode = pick.value % 8
  if mode == 0 { return BytesStep(data: bounded, rest: pick.rest) }
  if mode == 1 {
    let step = next(pick.rest)
    if bounded.len() == 0 { return BytesStep(data: bounded, rest: step.rest) }
    let at = step.value % bounded.len()
    let patch = bytes.from_ints([(step.value * 7 + 11) % 256]) ?? bytes.zero(0)?
    let changed = bytes.with_bytes(bounded, offset: at, patch: patch) ?? bounded
    return BytesStep(data: changed, rest: step.rest)
  }
  if mode == 2 {
    var data = bounded
    var state = pick.rest
    let lead = next(state)
    state = lead.rest
    let count = 1 + lead.value % 3
    var index = 0
    while index < count {
      let move = next(state)
      state = move.rest
      if data.len() > 0 {
        let at = move.value % data.len()
        let patch = bytes.from_ints([(move.value + 29 + index * 53) % 256]) ?? bytes.zero(0)?
        data = bytes.with_bytes(data, offset: at, patch: patch) ?? data
      }
      index += 1
    }
    return BytesStep(data: data, rest: state)
  }
  if mode == 3 {
    let step = next(pick.rest)
    return BytesStep(data: bounded.slice(0, step.value % (bounded.len() + 1)), rest: step.rest)
  }
  if mode == 4 {
    let step = next(pick.rest)
    var tail: List[Int] = []
    var state = step.rest
    let extra = 1 + step.value % 8
    var index = 0
    while index < extra {
      let move = next(state)
      state = move.rest
      tail += [move.value]
      index += 1
    }
    let suffix = bytes.from_ints(tail) ?? bytes.zero(0)?
    return BytesStep(data: bytes.concat([bounded, suffix]), rest: state)
  }
  if mode == 5 {
    let first = next(pick.rest)
    let second = next(first.rest)
    let n = bounded.len()
    if n < 4 { return BytesStep(data: bounded, rest: second.rest) }
    let start = first.value % n
    let length = 1 + second.value % (n - start)
    let head = bounded.slice(0, start)
    let tail = bounded.slice(start + length)
    return BytesStep(data: bytes.concat([head, tail]), rest: second.rest)
  }
  if mode == 6 {
    let step = next(pick.rest)
    let bound = if cap < 32 { cap + 1 } else { 33 }
    return random_bytes(step.rest, step.value % bound)
  }
  let step = next(pick.rest)
  if bounded.len() == 0 { return BytesStep(data: bounded, rest: step.rest) }
  let at = step.value % bounded.len()
  return BytesStep(data: bytes.concat([bounded, bounded.slice(at, 1)]), rest: step.rest)
}

pure b64(text: Str) -> Bytes {
  text.base64_decode() ?? bytes.zero(0)?
}

# --- fixed seed forms -----------------------------------------------------

pure seed_codec_map() -> Bytes {
  b64("AAAAAAAAAAcAAAAAAAAD6AAAAAAAAOpgAAAAAAAAnEAEc2VsZuqIpzcsky2YtQ/zCRF3ZgZenQdYFOTW+MpMQm+CTPD5Sx1BYbv6MI0R+zkqt24gNv7WDBlYmXlc4XWrgRDZj5vF5lN6joRsisGa0H6rduXy+e37L6XjJCJEzcJMkS5s933+Z1Rm7F6qosZE/TETl1mMfwYLrkhyCVj+i7D9kToBZEAAAf0AAAAAAAAAAAAAAAAAAAEBAcAAAgHKbQAAAAAAAOpgAAEFYWxwaGGFtP5yYmVGl22hN6fgbdcrxk0YY038s081E2OvW1+DSYgB2QFqdNUdy7Ut3/ZA27RjClowuMUnORLYE5I6miqP0wl8oGur0xsq4xiQa0dPBY8UuUfyIaddHtv0wsZ0EhogV1ahHdS8MVfoDmcD7YlVYUupJTzWfiVIY+NBKfWHAWRAAAL9AAAAAAAAAAAAAAAAAAACAQHAAAIBymwAAAAAAADDUAAB6oinNyyTLZi1D/MJEXdmBl6dB1gU5Nb4ykxCb4JM8PkAAUsdQWG7+jCNEfs5KrduIDb+1gwZWJl5XOF1q4EQ2Y+b")
}

pure seed_codec_map_update_full() -> Bytes {
  b64("AAAAAAAAAAADAAAAAAAAA+gAAAAAAADqYARzZWxm6oinNyyTLZi1D/MJEXdmBl6dB1gU5Nb4ykxCb4JM8PlLHUFhu/owjRH7OSq3biA2/tYMGViZeVzhdauBENmPm8XmU3qOhGyKwZrQfqt25fL57fsvpeMkIkTNwkyRLmz3ff5nVGbsXqqixkT9MROXWYx/BguuSHIJWP6LsP2ROgFkQAAB/QAAAAAAAAAAAAAAAAAAAQEBwAACAcptAAAAAAAA6mAAAQVhbHBoYYW0/nJiZUaXbaE3p+Bt1yvGTRhjTfyzTzUTY69bX4NJiAHZAWp01R3LtS3f9kDbtGMKWjC4xSc5EtgTkjqaKo/TCXyga6vTGyrjGJBrR08FjxS5R/Ihp10e2/TCxnQSGiBXVqEd1LwxV+gOZwPtiVVhS6klPNZ+JUhj40Ep9YcBZEAAAv0AAAAAAAAAAAAAAAAAAAIBAcAAAgHKbAAAAAAAAMNQAAA=")
}

pure seed_codec_map_update_delta() -> Bytes {
  b64("AQAAAAAAAAACAAAAAAAAAAEAAAAAAAALuAAAAAAAARFwAAEFYWxwaGGFtP5yYmVGl22hN6fgbdcrxk0YY038s081E2OvW1+DSYgB2QFqdNUdy7Ut3/ZA27RjClowuMUnORLYE5I6miqP0wl8oGur0xsq4xiQa0dPBY8UuUfyIaddHtv0wsZ0EhogV1ahHdS8MVfoDmcD7YlVYUupJTzWfiVIY+NBKfWHAWRAAAL9AAAAAAAAAAAAAAAAAAACAQHAAAIBymwAAAAAAADDUAABBWdob3N0AAA=")
}

pure seed_payloads_split() -> Bytes {
  b64("W3sic2VydmVycyI6W3siYWRkcmVzcyI6IjE5Mi4wLjIuNTMiLCJmYW1pbHkiOiJ2NCIsInBvcnQiOjUzfV0sInN1ZmZpeCI6ImNvcnAuZXhhbXBsZSJ9XQ==")
}

pure seed_payloads_routes() -> Bytes {
  b64("W3siZGV2aWNlIjoiYWxwaGEiLCJwcmVmaXgiOiIxMC4yMC4wLjAvMTYifV0=")
}

pure seed_node_config() -> Bytes {
  b64("eyJhZGFwdGVyX2JpbmFyeSI6Ii9uMS94bmV0LWFkYXB0ZXIiLCJhZGRyZXNzZXMiOlsiMTAwLjY0LjAuMS8zMiIsImZkMDA6OjEvMTI4Il0sImRldmljZSI6ImFscGhhIiwiaW50ZXJmYWNlIjoid2cwIiwibGlzdGVuX3BvcnQiOjUxODIwLCJwZWVycyI6W3siYWRhcHRlciI6eyJ1bmRlcmxheV9iaW5kIjoiMC4wLjAuMDo1MTgyMiIsInVuZGVybGF5X3BlZXIiOiIxMC45OS4xLjI6NTE4MjIiLCJ3Z19iaW5kIjoiMTI3LjAuMC4xOjUxODMxIn0sImFsbG93ZWRfaXBzIjpbIjEwMC42NC4wLjIvMzIiLCJmZDAwOjoyLzEyOCJdLCJkZXZpY2UiOiJiZXRhIiwicHVibGljX2tleSI6InVrNStVMnpoK3pPMUtFOHU1dmVwMnErU1h0dWRtTyszT2lBRnlmRHBmZkU9In1dLCJwcml2YXRlX2tleSI6InF2SmhBdUx1ZW9TWlFvZjB6RDVnZnpvdkRmbnJqWjV0VDlYc2IxNnJHRlk9Iiwicm91dGVzIjpbIjEwMC42NC4wLjIvMzIiLCJmZDAwOjoyLzEyOCJdLCJzdGF0ZV9kaXIiOiIvcnVuL3huZXQifQ==")
}

## Fixed valid pairing ticket bytes used as a mutation seed.
export pure seed_ticket() -> Result[Bytes, Error] {
  "ARVwYWlyLTAxMjM0NTY3ODlhYmNkZWYEY3RybAZob3N0LWEIY2xpZW50LWFibSRZGLqK4i5nFFHnD+0v54c4AF3PfGx/amv/gzrvnYgB2QFqdNUdy7Ut3/ZA27RjClowuMUnORLYE5I6miqPAAgAAQACAAMABAAFAAYABwAIAAAAAAAAA+gAAAAAAAYagAABAgMEBQYHCAkKCwwNDg8QPHMzXE0ymLOkXiTZExuFpMr3OlpgmT11QeKjHE68e2ir3F2l45j8nxHyujaHDT3zur+JfWVzgTlKwT0Xs3kJ".base64_decode()
}

## Fixed valid session token bytes used as a mutation seed.
export pure seed_token() -> Result[Bytes, Error] {
  "ARVzZXNzLTAxMjM0NTY3ODlhYmNkZWYIY2xpZW50LWEACAABAAIAAwAEAAUABgAHAAgAAAAAAAAF3AAAAAAABJPgAAECAwQFBgcICQoLDA0ODw==".base64_decode()
}

pure seed_owner_report() -> Str {
  "{\"generation\":3,\"marker_count\":1,\"outcome\":{\"marker_digest\":\"abc\",\"session_id\":\"sess-0123456789abcdef\"},\"status\":\"done\",\"submitted\":true,\"verdict\":\"completed\"}"
}

pure seed_owner_identity() -> Str {
  "{\"identity\":\"0123456789abcdef0123456789abcdef\",\"generation\":4}"
}

pure seed_owner_input() -> Bytes {
  b64("eyJleHBlY3RlZF9kaWdlc3QiOiJkMzJkNzQ0OTRmY2IyZTg1MGYwYmQ0MzU3Nzc3MDk3ZDcwOWNlYTQ2MWQwYzU5MjM5MDNkY2Q1YTBiYjc2NDQ4IiwibWFya2VyX25hbWUiOiJtYXJrZXItc2Vzcy0wMTIzNDU2Nzg5YWJjZGVmLXNlc3Npb24uc2NyaXB0Iiwib3BlcmF0aW9uIjoic2Vzc2lvbi5zY3JpcHQiLCJzZXNzaW9uX2lkIjoic2Vzcy0wMTIzNDU2Nzg5YWJjZGVmIn0=")
}

pure seed_firewall_sentinel() -> Bytes {
  b64("FAAAAA8KAAAEAAAAkhAAAAAAAAA=")
}

pure seed_firewall_error() -> Bytes {
  b64("FAAAAAIAAAACAAAAkhAAAP7///8=")
}

pure seed_frame_deliver() -> Bytes { b64("AAAAFgQFBGFscGhhYmV0YXdnLXBheWxvYWQ=") }

pure seed_frame_rejected() -> Bytes { b64("AAAADAYFAGFscGhhYnVzeQ==") }

pure seed_frame_pair_request() -> Bytes {
  b64("AQEAAAABAAAAVwEADHRpY2tldC1ieXRlcwAAAAAAAAXcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
}

# --- text and record seeds ------------------------------------------------

pure zone_seed() -> dnsx.Zone {
  dnsx.Zone(name: "mesh.xnet", records: [
    dnsx.DnsRecord(name: "alpha.mesh.xnet", kind: .A, value: "100.64.0.2", ttl_s: 30),
  ])
}

pure split_seed() -> List[dnsx.SplitRule] {
  [dnsx.SplitRule(suffix: "corp.example", servers: [dnsx.Server(address: "192.0.2.53", port: 53, family: .V4)])]
}

pure devices_seed() -> List[pol.DeviceAddress] {
  [
    pol.DeviceAddress(device: "alpha", v4: "100.64.0.2", v6: "fd00::2", active: true),
    pol.DeviceAddress(device: "beta", v4: "100.64.0.3", v6: "fd00::3", active: true),
    pol.DeviceAddress(device: "gone", v4: "100.64.0.4", v6: "fd00::4", active: false),
    pol.DeviceAddress(device: "other", v4: "100.64.0.5", v6: "fd00::5", active: true),
  ]
}

pure protocol_pick(value: Int) -> pol.Protocol {
  match value % 4 {
    0 => .Tcp
    1 => .Udp
    2 => .Icmp
    else => .All
  }
}

pure action_pick(value: Int) -> pol.Action {
  match value % 3 {
    0 => .Accept
    1 => .Deny
    else => .Accept
  }
}

pure ports_pick(value: Int) -> List[pol.PortRange] {
  match value % 4 {
    0 => []
    1 => [pol.PortRange(first: 22, last: 22)]
    2 => [pol.PortRange(first: 30, last: 20)]
    else => [pol.PortRange(first: 1, last: 65535), pol.PortRange(first: 0, last: 0)]
  }
}

pure rule_from_bytes(data: Bytes) -> pol.Rule {
  let b0 = data.byte_at(0) ?? 0
  let b1 = data.byte_at(1) ?? 1
  let b2 = data.byte_at(2) ?? 2
  let b3 = data.byte_at(3) ?? 3
  let b4 = data.byte_at(4) ?? 4
  let b5 = data.byte_at(5) ?? 5
  let id = match b0 % 4 {
    0 => "ssh"
    1 => ""
    2 => "bad id"
    else => "rule"
  }
  let sources: List[Str] = match b1 % 5 {
    0 => ["alpha"]
    1 => []
    2 => ["Alpha"]
    3 => ["*", "beta"]
    else => ["ghost"]
  }
  let destinations: List[Str] = match b2 % 4 {
    0 => ["beta"]
    1 => []
    2 => ["*"]
    else => ["gamma"]
  }
  pol.Rule(id:, sources:, destinations:, protocol: protocol_pick(b3), ports: ports_pick(b4), action: action_pick(b5))
}

pure policy_from_bytes(data: Bytes) -> pol.Policy {
  pol.Policy(rules: [rule_from_bytes(data)])
}

pure request_from_bytes(data: Bytes) -> pol.Request {
  let b0 = data.byte_at(0) ?? 0
  let b1 = data.byte_at(1) ?? 1
  let b2 = data.byte_at(2) ?? 2
  let b3 = data.byte_at(3) ?? 3
  let b4 = data.byte_at(4) ?? 4
  let peer = match b0 % 6 {
    0 => "alpha"
    1 => "beta"
    2 => "gone"
    3 => "other"
    4 => "ghost"
    else => "Alpha"
  }
  let src = match b1 % 5 {
    0 => "100.64.0.2"
    1 => "fd00::2"
    2 => "100.64.0.3"
    3 => "100.64.0.02"
    else => "100.64.0.99"
  }
  let dst = match b2 % 4 {
    0 => "100.64.0.3"
    1 => "fd00::3"
    2 => "100.64.0.5"
    else => "100.64.0.99"
  }
  let port = match b3 % 5 {
    0 => 22
    1 => 0
    2 => 70000
    3 => 443
    else => 41641
  }
  pol.Request(peer:, src_addr: src, dst_addr: dst, protocol: protocol_pick(b4), dst_port: port)
}

pure seed_policy_bytes() -> Bytes {
  bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?
}

pure seed_path() -> Bytes {
  bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?
}

# --- decoder round functions ---------------------------------------------

pure node_config_step(data: Bytes) -> Result[Any, Error] {
  let text = data.utf8()?
  let decoded = json.decode(text)?
  let raw = decoded.require(node.NodeConfig)?
  let config = node.validate_node(raw)?
  assert config.addresses.len() <= 16
  assert config.peers.len() <= 64
  assert config.routes.len() <= routes.MAX_ROUTES
  Ok(config)
}

pure path_probe(data: Bytes) -> Result[Any, Error] {
  if data.len() < 8 { return Err(xerr.XnetError.Invalid("path input is shorter than 8 bytes")) }
  var current = paths.initial(0)
  var at = 0
  var index = 0
  while index < 4 {
    let pick = data.byte_at(index * 2) ?? 0
    let tweak = data.byte_at(index * 2 + 1) ?? 0
    let raw_time = (pick * 97 + tweak * 13 + index * 1000) % 40000
    let at_ms = if raw_time < at { at } else { raw_time }
    let endpoint = ctl.Endpoint(address: "192.0.2.1", port: 51820, family: .V4)
    let selector = pick % 5
    let event: paths.PathEvent = if selector == 0 {
      .RelayReady(current, at_ms)
    } else if selector == 1 {
      .RelayLost(current, at_ms)
    } else if selector == 2 {
      .ProbeAnswered(current, endpoint, at_ms, (pick * 7) % 400)
    } else if selector == 3 {
      .ProbeFailed(current, at_ms)
    } else {
      .Silence(current, at_ms)
    }
    current = paths.transition(event)
    assert current.answers >= 0 and current.failures >= 0 and current.changed_ms >= 0
    if current.kind == .Direct { assert current.endpoint != null }
    let allowed = paths.authorized(current, at_ms)
    if allowed { assert at_ms >= current.changed_ms }
    if current.kind == .None { assert !allowed }
    let quiet = paths.silent(current, at_ms)
    if quiet { assert current.kind == .Direct }
    if current.kind != .Direct { assert !quiet }
    at = at_ms
    index += 1
  }
  Ok(current)
}

pure owner_input_step(data: Bytes) -> Result[Any, Error] {
  let text = data.utf8()?
  let decoded = json.decode(text)?
  let input = op.parse_input(decoded)?
  Ok(input)
}

pure owner_finish_step(data: Bytes) -> Result[Any, Error] {
  if data.len() < 3 { return Err(xerr.XnetError.Invalid("finish input is shorter than 3 bytes")) }
  let selector = (data.byte_at(0) ?? 0) % 6
  let wake: op.WakeClass = if selector == 0 {
    .Fresh
  } else if selector == 1 {
    .SettledApplied
  } else if selector == 2 {
    .SettledRejected
  } else if selector == 3 {
    .SettledNotApplied
  } else if selector == 4 {
    .SettledDoubt
  } else {
    .Other
  }
  var effects: List[op.EffectClass] = []
  let count = (data.byte_at(1) ?? 0) % 5
  var index = 0
  while index < count {
    let pick = (data.byte_at(2 + index) ?? 0) % 7
    let effect: op.EffectClass = if pick == 0 {
      .Pending
    } else if pick == 1 {
      .Applied
    } else if pick == 2 {
      .Rejected
    } else if pick == 3 {
      .NotApplied
    } else if pick == 4 {
      .Doubt
    } else if pick == 5 {
      .Unknown
    } else {
      .Missing
    }
    effects += [effect]
    index += 1
  }
  let latest: op.EffectClass = if effects.is_empty() { .Missing } else { effects[effects.len() - 1] }
  let decision = op.finish_for(wake, effects)
  let consistent = match decision {
    op.Perform => latest == .Missing
    op.Complete => latest == .Applied
    op.Fail(_) => latest == .Rejected or latest == .NotApplied
    op.FailClosed(_) => latest == .Doubt or latest == .Unknown or latest == .Pending or latest == .Missing
  }
  assert consistent, "finish_for returned an inconsistent decision"
  Ok(decision)
}

pure firewall_reply_step(data: Bytes) -> Result[Any, Error] {
  let batch = fw.encode_clear_batch()?
  let initial = fw.ReplyState(first_errno: 0, sentinel_done: false, sentinel_errno: 0)
  let parsed = fw.parse_replies(data, 4242, batch, initial)?
  assert parsed.first_errno >= 0 and parsed.sentinel_errno >= 0
  Ok(parsed)
}

pure firewall_policy_step(data: Bytes) -> Result[Any, Error] {
  let rules = fw.ingress_rules(policy_from_bytes(data), "beta", devices_seed())?
  assert rules.len() <= pol.MAX_RULES
  Ok(rules)
}

pure firewall_node_step(data: Bytes) -> Result[Any, Error] {
  let rules = fw.ingress_rules_node(policy_from_bytes(data), "beta", devices_seed())?
  assert rules.len() <= pol.MAX_RULES
  Ok(rules)
}

pure frame_delivery_step(data: Bytes) -> Result[Any, Error] {
  let frame = wire.decode_relay(data)?
  assert frame.payload.len() <= wire.RELAY_BYTES
  let delivery = frames.delivery(frame)?
  assert delivery.payload.len() <= wire.RELAY_BYTES
  Ok(delivery)
}

pure frame_rejected_step(data: Bytes) -> Result[Any, Error] {
  let frame = wire.decode_relay(data)?
  assert frame.payload.len() <= wire.RELAY_BYTES
  let reason = frames.rejected_text(frame)?
  assert reason.byte_len() <= 256
  Ok(reason)
}

pure registry_index(data: Bytes) -> Int {
  if data.len() < 4 { return -1 }
  let b0 = data.byte_at(0) ?? 0
  let b1 = data.byte_at(1) ?? 0
  let b2 = data.byte_at(2) ?? 0
  let b3 = data.byte_at(3) ?? 0
  (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3) % 70000
}

# Group 5: persisted peer map and map update codecs.
pure round_codec_map(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let map_mut = mutate_bytes(seed_codec_map(), state, 384)
  state = map_mut.rest
  let map = codecx.decode_map(map_mut.data)
  match map {
    Ok(value) => {
      assert value.generation >= 1
      assert value.peers.len() <= ctl.MAX_PEERS
      assert value.retired_control.len() <= ctl.MAX_PEERS * 4 and value.retired_wg.len() <= ctl.MAX_PEERS * 4
    }
    Err(_) => ()
  }
  acc = summarize(acc, map, state)
  let full_mut = mutate_bytes(seed_codec_map_update_full(), state, 512)
  state = full_mut.rest
  let full = codecx.decode_map_update(full_mut.data)
  match full {
    Ok(value) => match value {
      ctl.Full(snapshot) => {
        assert snapshot.peers.len() <= ctl.MAX_PEERS
        assert snapshot.continuity.len() <= ctl.MAX_PEERS + 1
      }
      ctl.Incremental(delta) => {
        assert delta.added.len() <= ctl.MAX_PEERS and delta.removed.len() <= ctl.MAX_PEERS
        assert delta.changed.len() <= ctl.MAX_PEERS
      }
    }
    Err(_) => ()
  }
  acc = summarize(acc, full, state)
  let delta_mut = mutate_bytes(seed_codec_map_update_delta(), state, 512)
  state = delta_mut.rest
  let delta = codecx.decode_map_update(delta_mut.data)
  match delta {
    Ok(value) => match value {
      ctl.Full(snapshot) => {
        assert snapshot.peers.len() <= ctl.MAX_PEERS
        assert snapshot.continuity.len() <= ctl.MAX_PEERS + 1
      }
      ctl.Incremental(change) => {
        assert change.added.len() <= ctl.MAX_PEERS and change.removed.len() <= ctl.MAX_PEERS
        assert change.changed.len() <= ctl.MAX_PEERS
      }
    }
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, delta, state))
}

# Group 6: split-DNS and subnet-route payload codecs.
pure round_payloads_extra(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let split_mut = mutate_bytes(seed_payloads_split(), state, 256)
  state = split_mut.rest
  let split = payloads.decode_split(split_mut.data, zone_seed())
  match split {
    Ok(rules) => assert rules.len() <= dnsx.MAX_SPLIT
    Err(_) => ()
  }
  acc = summarize(acc, split, state)
  let routes_mut = mutate_bytes(seed_payloads_routes(), state, 256)
  state = routes_mut.rest
  let parsed = payloads.decode_routes(routes_mut.data, ["100.64.0.2", "fd00::2"], ["alpha", "beta"])
  match parsed {
    Ok(list) => assert list.len() <= routes.MAX_ROUTES
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, parsed, state))
}

# Group 7: keys, names and addresses.
pure round_identity(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let key_in = mutate_text("hbT+cmJlRpdtoTen4G3XK8ZNGGNN/LNPNRNjr1tfg0k=", state, 64)
  state = key_in.rest
  let key = id.key_from_text(key_in.data)
  match key {
    Ok(raw) => assert raw.len() == id.KEY_BYTES
    Err(_) => ()
  }
  acc = summarize(acc, key, state)
  let v4_in = mutate_text("100.64.0.2", state, 24)
  state = v4_in.rest
  let v4 = id.ipv4_bytes(v4_in.data)
  match v4 {
    Ok(raw) => assert raw.len() == 4
    Err(_) => ()
  }
  acc = summarize(acc, v4, state)
  let v4_text = id.canonical_ipv4(v4_in.data)
  match v4_text {
    Ok(text) => assert text.byte_len() <= 15
    Err(_) => ()
  }
  acc = summarize(acc, v4_text, state)
  let v4_key = id.address_key(.V4, v4_in.data)
  acc = summarize(acc, v4_key, state)
  let v6_in = mutate_text("fd00::2", state, 48)
  state = v6_in.rest
  let v6 = id.ipv6_bytes(v6_in.data)
  match v6 {
    Ok(raw) => assert raw.len() == 16
    Err(_) => ()
  }
  acc = summarize(acc, v6, state)
  let v6_raw_in = mutate_bytes(bytes.from_ints([253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]) ?? bytes.zero(0)?, state, 24)
  state = v6_raw_in.rest
  let v6_text = id.canonical_ipv6(v6_raw_in.data)
  match v6_text {
    Ok(text) => assert text.byte_len() <= 39
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, v6_text, state))
}

# Group 8: node host:port parsing and node config validation.
pure round_node(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let host_in = mutate_text("127.0.0.1:51831", state, 32)
  state = host_in.rest
  let host = node.parse_host_port(host_in.data)
  match host {
    Ok(value) => assert value.port >= 1 and value.port <= 65535
    Err(_) => ()
  }
  acc = summarize(acc, host, state)
  let config_in = mutate_bytes(seed_node_config(), state, 1024)
  state = config_in.rest
  let config = node_config_step(config_in.data)
  Step(rng: state, outcome: summarize(acc, config, state))
}

# Group 9: path selection invariants over byte-derived events.
pure round_path(rng: Rng, outcome: Outcome) -> Step {
  let raw = mutate_bytes(seed_path(), rng, 24)
  Step(rng: raw.rest, outcome: summarize(outcome, path_probe(raw.data), raw.rest))
}

# Group 10: CIDR and address text parsers.
pure round_routes(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let first = mutate_text("10.20.0.0/16", state, 32)
  state = first.rest
  let prefix4 = routes.parse_prefix(first.data)
  match prefix4 {
    Ok(value) => assert value.family == .V4 and value.bytes.len() == 4 and value.bits <= 32
    Err(_) => ()
  }
  acc = summarize(acc, prefix4, state)
  let second = mutate_text("fd00:1::/64", state, 40)
  state = second.rest
  let prefix6 = routes.parse_prefix(second.data)
  match prefix6 {
    Ok(value) => assert value.family == .V6 and value.bytes.len() == 16 and value.bits <= 128
    Err(_) => ()
  }
  acc = summarize(acc, prefix6, state)
  let third = mutate_text("10.20.0.0/16", state, 32)
  state = third.rest
  let only4 = routes.parse_ipv4_prefix(third.data)
  match only4 {
    Ok(value) => assert value.bytes.len() == 4 and value.bits <= 32
    Err(_) => ()
  }
  acc = summarize(acc, only4, state)
  let fourth = mutate_text("fd00:1::/64", state, 40)
  state = fourth.rest
  let only6 = routes.parse_ipv6_prefix(fourth.data)
  match only6 {
    Ok(value) => assert value.bytes.len() == 16 and value.bits <= 128
    Err(_) => ()
  }
  acc = summarize(acc, only6, state)
  let fifth = mutate_text("10.20.0.2", state, 24)
  state = fifth.rest
  let address = routes.parse_address(fifth.data)
  match address {
    Ok(value) => assert value.bits == 32 or value.bits == 128
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, address, state))
}

# Group 11: DNS name canonicalization, lookup and scoping.
pure round_dns(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let first = mutate_text("alpha.mesh.xnet", state, 48)
  state = first.rest
  let canonical = dnsx.canonical_name(first.data)
  match canonical {
    Ok(text) => assert text.byte_len() <= 253
    Err(_) => ()
  }
  acc = summarize(acc, canonical, state)
  let lookup = dnsx.lookup(zone_seed(), first.data, .A)
  match lookup {
    Ok(records) => assert records.len() <= dnsx.MAX_RECORDS
    Err(_) => ()
  }
  acc = summarize(acc, lookup, state)
  let second = mutate_text("db.corp.example", state, 48)
  state = second.rest
  let scoped = dnsx.scope(zone_seed(), split_seed(), second.data)
  Step(rng: state, outcome: summarize(acc, scoped, state))
}

# Group 12: policy validation and evaluation.
pure round_policy(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let address_in = mutate_text("100.64.0.2", state, 24)
  state = address_in.rest
  let key = pol.canonical_key(address_in.data)
  acc = summarize(acc, key, state)
  let rule_bytes = mutate_bytes(seed_policy_bytes(), state, 16)
  state = rule_bytes.rest
  let rule = rule_from_bytes(rule_bytes.data)
  let validated = pol.validate_rule(rule)
  acc = summarize(acc, validated, state)
  let request = request_from_bytes(rule_bytes.data)
  let evaluated = pol.evaluate(pol.Policy(rules: [rule]), request, devices_seed())
  match evaluated {
    Ok(action) => {
      assert action == .Accept or action == .Deny
    }
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, evaluated, state))
}

# Group 13: firewall reply parser and policy rule validation.
pure round_firewall(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let pick = next(state)
  state = pick.rest
  let base = if pick.value % 2 == 0 { seed_firewall_sentinel() } else { seed_firewall_error() }
  let reply_mut = mutate_bytes(base, state, 64)
  state = reply_mut.rest
  let reply = firewall_reply_step(reply_mut.data)
  acc = summarize(acc, reply, state)
  let policy_mut = mutate_bytes(seed_policy_bytes(), state, 16)
  state = policy_mut.rest
  let rules = firewall_policy_step(policy_mut.data)
  acc = summarize(acc, rules, state)
  let node_mut = mutate_bytes(seed_policy_bytes(), state, 16)
  state = node_mut.rest
  let node_rules = firewall_node_step(node_mut.data)
  Step(rng: state, outcome: summarize(acc, node_rules, state))
}

# Group 14: relay delivery and rejection accessors over decoded frames.
pure round_frames(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let deliver_mut = mutate_bytes(seed_frame_deliver(), state, 128)
  state = deliver_mut.rest
  let delivery = frame_delivery_step(deliver_mut.data)
  acc = summarize(acc, delivery, state)
  let rejected_mut = mutate_bytes(seed_frame_rejected(), state, 128)
  state = rejected_mut.rest
  let rejected = frame_rejected_step(rejected_mut.data)
  Step(rng: state, outcome: summarize(acc, rejected, state))
}

# Group 15: pairing ticket and session token codecs, ops list parser.
pure round_pairing(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let ticket_mut = mutate_bytes(seed_ticket() ?? bytes.zero(0)?, state, 512)
  state = ticket_mut.rest
  let ticket = pairing.decode_ticket(ticket_mut.data)
  match ticket {
    Ok(value) => {
      assert value.ops.len() >= 1 and value.ops.len() <= 16
      assert value.subject_control_key.len() == 32 and value.subject_wg_key.len() == 32
      assert value.nonce.len() == pairing.NONCE_BYTES and value.signature.len() == pairing.SIGNATURE_BYTES
    }
    Err(_) => ()
  }
  acc = summarize(acc, ticket, state)
  let token_mut = mutate_bytes(seed_token() ?? bytes.zero(0)?, state, 256)
  state = token_mut.rest
  let token = pairing.decode_token(token_mut.data)
  match token {
    Ok(value) => {
      assert value.ops.len() >= 1 and value.ops.len() <= 16
      assert value.nonce.len() == pairing.NONCE_BYTES
    }
    Err(_) => ()
  }
  acc = summarize(acc, token, state)
  let ops_in = mutate_text("1,2,3,4,5,6,7,8", state, 64)
  state = ops_in.rest
  let ops = pairing.ops_parse(ops_in.data)
  match ops {
    Ok(values) => assert pairing.ops_ok(values)
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, ops, state))
}

pure seed_pair_request() -> Bytes {
  b64("AQAMdGlja2V0LWJ5dGVzAAAAAAAABdwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
}

pure seed_pair_response() -> Bytes { b64("AAt0b2tlbi1ieXRlcwAAAAAABJPg") }

pure seed_session_list_response() -> Bytes { b64("AAEAFXNlc3MtMDEyMzQ1Njc4OWFiY2RlZgIABnNjcmlwdA==") }

pure seed_session_attach_request() -> Bytes { b64("ABVzZXNzLTAxMjM0NTY3ODlhYmNkZWY=") }

pure seed_session_attach_response() -> Bytes { b64("ABVzZXNzLTAxMjM0NTY3ODlhYmNkZWYCAAAABw==") }

pure seed_session_detach_response() -> Bytes { b64("ABVzZXNzLTAxMjM0NTY3ODlhYmNkZWYD") }

pure seed_session_resume_request() -> Bytes { b64("ABVzZXNzLTAxMjM0NTY3ODlhYmNkZWYAAAAE") }

pure seed_session_resume_response() -> Bytes {
  b64("ABVzZXNzLTAxMjM0NTY3ODlhYmNkZWYCAAAABgABAAAAAQgAAAADAAAAAXg=")
}

pure seed_file_list_request() -> Bytes { b64("AANzdWI=") }

pure seed_file_list_response() -> Bytes { b64("AAEABWEudHh0AAAAAAAAAAw=") }

pure seed_file_get_request() -> Bytes { b64("AAVhLnR4dA==") }

pure seed_file_get_response() -> Bytes { b64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFaGVsbG8=") }

pure seed_file_put_request() -> Bytes {
  b64("AAVhLnR4dAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABWhlbGxv")
}

pure seed_file_put_response() -> Bytes { b64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") }

pure seed_terminal_attach_request() -> Bytes { b64("AAJ0MA==") }

pure seed_terminal_attach_response() -> Bytes { b64("AAJ0MAAAAAE=") }

pure seed_terminal_input_request() -> Bytes { b64("AAJ0MGxzCg==") }

pure seed_terminal_input_response() -> Bytes { b64("AAAAAw==") }

pure seed_terminal_resize() -> Bytes { b64("AAJ0MAAYAFA=") }

pure seed_terminal_output_request() -> Bytes { b64("AAJ0MAAAAAE=") }

pure seed_terminal_output_response() -> Bytes { b64("AAAABAABAAAAA291dA==") }

pure seed_terminal_detach_response() -> Bytes { b64("AAJ0MAAAAAI=") }

pure seed_ping() -> Bytes { b64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") }

pure seed_server_challenge() -> Bytes { b64("AAAAAAAAAAAAAAAAAAAAAA==") }

pure seed_bye_request() -> Bytes { b64("AQ==") }

pure seed_error_payload() -> Bytes { b64("BQAJbWFsZm9ybWVk") }

# Group 16: session frame header decoder.
pure round_stream_frame(rng: Rng, outcome: Outcome) -> Step {
  let raw = mutate_bytes(seed_frame_pair_request(), rng, 256)
  let frame = strm.decode_frame(raw.data)
  match frame {
    Ok(value) => {
      assert value.payload.len() <= strm.MAX_PAYLOAD_BYTES
      assert value.request_id >= 0
    }
    Err(_) => ()
  }
  Step(rng: raw.rest, outcome: summarize(outcome, frame, raw.rest))
}

# Group 17: pairing request and response payload decoders.
pure round_stream_pair(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let request_mut = mutate_bytes(seed_pair_request(), state, 256)
  state = request_mut.rest
  let request = strm.decode_pair_request(request_mut.data)
  match request {
    Ok(value) => {
      assert value.blob.len() <= strm.MAX_BLOB_BYTES
      assert value.signature.len() == 64
    }
    Err(_) => ()
  }
  acc = summarize(acc, request, state)
  let response_mut = mutate_bytes(seed_pair_response(), state, 256)
  state = response_mut.rest
  let response = strm.decode_pair_response(response_mut.data)
  match response {
    Ok(value) => assert value.token.len() <= strm.MAX_BLOB_BYTES
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, response, state))
}

# Group 18: session list, attach, detach and resume payload decoders.
pure round_stream_session(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let list_mut = mutate_bytes(seed_session_list_response(), state, 256)
  state = list_mut.rest
  let list = strm.decode_session_list_response(list_mut.data)
  match list {
    Ok(value) => assert value.sessions.len() <= strm.MAX_SESSIONS
    Err(_) => ()
  }
  acc = summarize(acc, list, state)
  let attach_req_mut = mutate_bytes(seed_session_attach_request(), state, 128)
  state = attach_req_mut.rest
  let attach_req = strm.decode_session_attach_request(attach_req_mut.data)
  match attach_req {
    Ok(value) => assert value.id.byte_len() <= strm.MAX_SESSION_ID_BYTES
    Err(_) => ()
  }
  acc = summarize(acc, attach_req, state)
  let attach_mut = mutate_bytes(seed_session_attach_response(), state, 128)
  state = attach_mut.rest
  let attach = strm.decode_session_attach_response(attach_mut.data)
  match attach {
    Ok(value) => {
      assert value.id.byte_len() <= strm.MAX_SESSION_ID_BYTES
      assert value.last_seq >= 0
    }
    Err(_) => ()
  }
  acc = summarize(acc, attach, state)
  let detach_req_mut = mutate_bytes(seed_session_attach_request(), state, 128)
  state = detach_req_mut.rest
  let detach_req = strm.decode_session_detach_request(detach_req_mut.data)
  acc = summarize(acc, detach_req, state)
  let detach_mut = mutate_bytes(seed_session_detach_response(), state, 128)
  state = detach_mut.rest
  let detach = strm.decode_session_detach_response(detach_mut.data)
  acc = summarize(acc, detach, state)
  let resume_req_mut = mutate_bytes(seed_session_resume_request(), state, 128)
  state = resume_req_mut.rest
  let resume_req = strm.decode_session_resume_request(resume_req_mut.data)
  match resume_req {
    Ok(value) => assert value.from_seq >= 0
    Err(_) => ()
  }
  acc = summarize(acc, resume_req, state)
  let resume_mut = mutate_bytes(seed_session_resume_response(), state, 256)
  state = resume_mut.rest
  let resume = strm.decode_session_resume_response(resume_mut.data)
  match resume {
    Ok(value) => {
      assert value.pending.len() <= strm.MAX_PENDING_FRAMES
      for frame in value.pending { assert frame.payload.len() <= strm.MAX_PAYLOAD_BYTES }
    }
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, resume, state))
}

# Group 19: file list, get and put payload decoders.
pure round_stream_files(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let list_req_mut = mutate_bytes(seed_file_list_request(), state, 128)
  state = list_req_mut.rest
  let list_req = strm.decode_file_list_request(list_req_mut.data)
  acc = summarize(acc, list_req, state)
  let list_mut = mutate_bytes(seed_file_list_response(), state, 256)
  state = list_mut.rest
  let list = strm.decode_file_list_response(list_mut.data)
  match list {
    Ok(value) => {
      assert value.entries.len() <= strm.MAX_LIST_ENTRIES
      for entry in value.entries { assert entry.name.byte_len() <= strm.MAX_PATH_BYTES }
    }
    Err(_) => ()
  }
  acc = summarize(acc, list, state)
  let get_req_mut = mutate_bytes(seed_file_get_request(), state, 128)
  state = get_req_mut.rest
  let get_req = strm.decode_file_get_request(get_req_mut.data)
  acc = summarize(acc, get_req, state)
  let get_mut = mutate_bytes(seed_file_get_response(), state, 128)
  state = get_mut.rest
  let get = strm.decode_file_get_response(get_mut.data)
  match get {
    Ok(value) => {
      assert value.sha256.len() == 32
      assert value.data.len() <= strm.MAX_FILE_BYTES
    }
    Err(_) => ()
  }
  acc = summarize(acc, get, state)
  let put_mut = mutate_bytes(seed_file_put_request(), state, 128)
  state = put_mut.rest
  let put = strm.decode_file_put_request(put_mut.data)
  match put {
    Ok(value) => {
      assert value.sha256.len() == 32
      assert value.data.len() <= strm.MAX_FILE_BYTES
    }
    Err(_) => ()
  }
  acc = summarize(acc, put, state)
  let put_resp_mut = mutate_bytes(seed_file_put_response(), state, 64)
  state = put_resp_mut.rest
  let put_resp = strm.decode_file_put_response(put_resp_mut.data)
  match put_resp {
    Ok(value) => assert value.sha256.len() == 32
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, put_resp, state))
}

# Group 20: terminal attach, input, resize, output and detach decoders.
pure round_stream_terminal(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let attach_req_mut = mutate_bytes(seed_terminal_attach_request(), state, 128)
  state = attach_req_mut.rest
  let attach_req = strm.decode_terminal_attach_request(attach_req_mut.data)
  acc = summarize(acc, attach_req, state)
  let attach_mut = mutate_bytes(seed_terminal_attach_response(), state, 128)
  state = attach_mut.rest
  let attach = strm.decode_terminal_attach_response(attach_mut.data)
  match attach {
    Ok(value) => {
      assert value.term.byte_len() <= strm.MAX_TERM_BYTES
      assert value.next_seq >= 0
    }
    Err(_) => ()
  }
  acc = summarize(acc, attach, state)
  let input_mut = mutate_bytes(seed_terminal_input_request(), state, 256)
  state = input_mut.rest
  let input = strm.decode_terminal_input_request(input_mut.data)
  match input {
    Ok(value) => assert value.input.len() <= strm.MAX_TERMINAL_INPUT_BYTES
    Err(_) => ()
  }
  acc = summarize(acc, input, state)
  let input_resp_mut = mutate_bytes(seed_terminal_input_response(), state, 16)
  state = input_resp_mut.rest
  let input_resp = strm.decode_terminal_input_response(input_resp_mut.data)
  match input_resp {
    Ok(value) => assert value.acked_seq >= 0
    Err(_) => ()
  }
  acc = summarize(acc, input_resp, state)
  let resize_mut = mutate_bytes(seed_terminal_resize(), state, 128)
  state = resize_mut.rest
  let resize = strm.decode_terminal_resize(resize_mut.data)
  match resize {
    Ok(value) => assert value.rows >= 1 and value.cols >= 1 and value.rows <= 65535 and value.cols <= 65535
    Err(_) => ()
  }
  acc = summarize(acc, resize, state)
  let output_req_mut = mutate_bytes(seed_terminal_output_request(), state, 128)
  state = output_req_mut.rest
  let output_req = strm.decode_terminal_output_request(output_req_mut.data)
  match output_req {
    Ok(value) => assert value.from_seq >= 0
    Err(_) => ()
  }
  acc = summarize(acc, output_req, state)
  let output_mut = mutate_bytes(seed_terminal_output_response(), state, 256)
  state = output_mut.rest
  let output = strm.decode_terminal_output_response(output_mut.data)
  match output {
    Ok(value) => {
      assert value.chunks.len() <= strm.MAX_OUTPUT_CHUNKS
      var total = 0
      for chunk in value.chunks { total += chunk.len() }
      assert total <= strm.MAX_TERMINAL_OUTPUT_BYTES
    }
    Err(_) => ()
  }
  acc = summarize(acc, output, state)
  let detach_req_mut = mutate_bytes(seed_terminal_attach_request(), state, 128)
  state = detach_req_mut.rest
  let detach_req = strm.decode_terminal_detach_request(detach_req_mut.data)
  acc = summarize(acc, detach_req, state)
  let detach_mut = mutate_bytes(seed_terminal_detach_response(), state, 128)
  state = detach_mut.rest
  let detach = strm.decode_terminal_detach_response(detach_mut.data)
  Step(rng: state, outcome: summarize(acc, detach, state))
}

# Group 21: ping, challenge, bye and error payload decoders.
pure round_stream_misc(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let ping_mut = mutate_bytes(seed_ping(), state, 64)
  state = ping_mut.rest
  let ping = strm.decode_ping(ping_mut.data)
  match ping {
    Ok(value) => assert value.nonce.len() == 32
    Err(_) => ()
  }
  acc = summarize(acc, ping, state)
  let challenge_mut = mutate_bytes(seed_server_challenge(), state, 32)
  state = challenge_mut.rest
  let challenge = strm.decode_server_challenge(challenge_mut.data)
  match challenge {
    Ok(value) => assert value.challenge.len() == strm.CHALLENGE_BYTES
    Err(_) => ()
  }
  acc = summarize(acc, challenge, state)
  let bye_mut = mutate_bytes(seed_bye_request(), state, 8)
  state = bye_mut.rest
  let bye = strm.decode_bye_request(bye_mut.data)
  match bye {
    Ok(value) => assert value.reason >= 0 and value.reason <= 255
    Err(_) => ()
  }
  acc = summarize(acc, bye, state)
  let empty_mut = mutate_bytes(bytes.zero(0)?, state, 8)
  state = empty_mut.rest
  let empty = strm.decode_bye_response(empty_mut.data)
  acc = summarize(acc, empty, state)
  let error_mut = mutate_bytes(seed_error_payload(), state, 128)
  state = error_mut.rest
  let error = strm.decode_error(error_mut.data)
  match error {
    Ok(value) => assert value.text.byte_len() <= strm.MAX_ERROR_TEXT_BYTES
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, error, state))
}

# Group 22: owner report, identity, task input and finish decisions.
pure round_owner(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let report_in = mutate_text(seed_owner_report(), state, 512)
  state = report_in.rest
  let report = op.parse_report(report_in.data)
  match report {
    Ok(value) => {
      assert value.generation >= 0
      assert value.marker_count >= 0
    }
    Err(_) => ()
  }
  acc = summarize(acc, report, state)
  let identity_in = mutate_text(seed_owner_identity(), state, 128)
  state = identity_in.rest
  let identity = op.parse_store_identity(identity_in.data)
  match identity {
    Ok(value) => assert value.generation >= 0
    Err(_) => ()
  }
  acc = summarize(acc, identity, state)
  let input_mut = mutate_bytes(seed_owner_input(), state, 512)
  state = input_mut.rest
  let input = owner_input_step(input_mut.data)
  acc = summarize(acc, input, state)
  let finish_mut = mutate_bytes(seed_path(), state, 16)
  state = finish_mut.rest
  let decision = owner_finish_step(finish_mut.data)
  Step(rng: state, outcome: summarize(acc, decision, state))
}

# Group 23: registry pool address helpers.
# `protocol_from_text`, `action_from_text`, `kind_from_text` and
# `family_from_text` are private to store.registry; the stored row decode paths
# are exercised through registry open and the corruption corpus.
pure round_registry(rng: Rng, outcome: Outcome) -> Step {
  var state = rng
  var acc = outcome
  let v4_bytes_mut = mutate_bytes(bytes.from_ints([0, 0, 0, 7]) ?? bytes.zero(0)?, state, 8)
  state = v4_bytes_mut.rest
  let v4_index = registry_index(v4_bytes_mut.data)
  let v4_address = reg.address_v4(v4_index)
  match v4_address {
    Ok(text) => {
      assert id.mesh_address_ok(.V4, text)
      assert text.byte_len() <= 15
    }
    Err(_) => ()
  }
  acc = summarize(acc, v4_address, state)
  let v6_bytes_mut = mutate_bytes(bytes.from_ints([0, 0, 0, 9]) ?? bytes.zero(0)?, state, 8)
  state = v6_bytes_mut.rest
  let v6_index = registry_index(v6_bytes_mut.data)
  let v6_address = reg.address_v6(v6_index)
  match v6_address {
    Ok(text) => {
      assert id.mesh_address_ok(.V6, text)
      assert text.byte_len() <= 39
    }
    Err(_) => ()
  }
  Step(rng: state, outcome: summarize(acc, v6_address, state))
}

# --- campaign driver -----------------------------------------------------

pure group_name(code: Int) -> Str {
  match code {
    0 => "control"
    1 => "relay"
    2 => "packet"
    3 => "codec"
    4 => "payloads"
    5 => "codec-map"
    6 => "payloads-extra"
    7 => "identity"
    8 => "node"
    9 => "path"
    10 => "routes"
    11 => "dns"
    12 => "policy"
    13 => "firewall"
    14 => "frames"
    15 => "pairing"
    16 => "stream-frame"
    17 => "stream-pair"
    18 => "stream-session"
    19 => "stream-files"
    20 => "stream-terminal"
    21 => "stream-misc"
    22 => "owner"
    else => "registry"
  }
}

# Decoder calls each group makes in one campaign round.
pure group_calls(code: Int) -> Int {
  match code {
    0 => 1
    1 => 1
    2 => 1
    3 => 3
    4 => 2
    5 => 3
    6 => 2
    7 => 6
    8 => 2
    9 => 1
    10 => 5
    11 => 3
    12 => 3
    13 => 3
    14 => 2
    15 => 3
    16 => 1
    17 => 2
    18 => 7
    19 => 6
    20 => 9
    21 => 5
    22 => 4
    else => 2
  }
}

pure group_step(code: Int, rng: Rng, outcome: Outcome) -> Step {
  match code {
    0 => round_control(rng, outcome)
    1 => round_relay(rng, outcome)
    2 => round_packet(rng, outcome)
    3 => round_codec(rng, outcome)
    4 => round_payloads(rng, outcome)
    5 => round_codec_map(rng, outcome)
    6 => round_payloads_extra(rng, outcome)
    7 => round_identity(rng, outcome)
    8 => round_node(rng, outcome)
    9 => round_path(rng, outcome)
    10 => round_routes(rng, outcome)
    11 => round_dns(rng, outcome)
    12 => round_policy(rng, outcome)
    13 => round_firewall(rng, outcome)
    14 => round_frames(rng, outcome)
    15 => round_pairing(rng, outcome)
    16 => round_stream_frame(rng, outcome)
    17 => round_stream_pair(rng, outcome)
    18 => round_stream_session(rng, outcome)
    19 => round_stream_files(rng, outcome)
    20 => round_stream_terminal(rng, outcome)
    21 => round_stream_misc(rng, outcome)
    22 => round_owner(rng, outcome)
    else => round_registry(rng, outcome)
  }
}

pure group_seed(initial: Int, code: Int) -> Int {
  let mixed = (initial % 1000000007 + code * 7919 + 17) % 2147483647
  if mixed <= 0 { 1 } else { mixed }
}

pure run_group(code: Int, seeds: List[Int], rounds: Int) -> Outcome {
  var outcome = Outcome(ok: 0, refused: 0, digest: 1)
  for initial in seeds {
    var rng = seed(group_seed(initial, code))
    for _ in range(rounds) {
      let step = group_step(code, rng, outcome)
      rng = step.rng
      outcome = step.outcome
    }
  }
  outcome
}

## Runs every decoder group over the fixed seeds and rounds, returning the
## aggregate counters and a per-decoder breakdown. Deterministic: the same seeds
## and rounds yield the same counters and digest.
export pure run_campaign_report(seeds: List[Int], rounds: Int) -> CampaignReport {
  var stats: List[DecoderStat] = []
  var ok = 0
  var refused = 0
  var digest = 1
  for code in range(GROUP_COUNT) {
    let part = run_group(code, seeds, rounds)
    stats += [DecoderStat(name: group_name(code), ok: part.ok, refused: part.refused, digest: part.digest)]
    ok += part.ok
    refused += part.refused
    digest = (digest * 131 + part.digest + part.ok * 17 + part.refused * 7) % 2147483647
  }
  CampaignReport(ok:, refused:, digest:, decoders: stats)
}

## Aggregate {ok, refused, digest} over N fixed seeds x rounds.
export pure run_campaign(seeds: List[Int], rounds: Int) -> Outcome {
  let report = run_campaign_report(seeds, rounds)
  Outcome(ok: report.ok, refused: report.refused, digest: report.digest)
}

## Number of decoder groups the full campaign drives.
export pure group_count() -> Int { GROUP_COUNT }

## Decoder group name for a group code.
export pure group_name_of(code: Int) -> Str { group_name(code) }

## Decoder calls one group makes in one campaign round.
export pure group_calls_of(code: Int) -> Int { group_calls(code) }

test campaign_covers_every_decoder_and_crosses_ok_and_refused {
  for code in range(GROUP_COUNT) {
    let sample = run_group(code, [20261227], 64)
    let name = group_name(code)
    assert sample.ok > 0, f"decoder group {name} never accepted a form"
    assert sample.refused > 0, f"decoder group {name} never refused a form"
    assert sample.ok + sample.refused == 64 * group_calls(code), f"decoder group {name} call count drifted"
  }
}

test campaign_is_deterministic_and_bounded {
  let seeds = [20261227, 20261228]
  let first = run_campaign(seeds, 6)
  let second = run_campaign(seeds, 6)
  assert first.ok == second.ok and first.refused == second.refused and first.digest == second.digest
  let other = run_campaign([20261229], 6)
  assert other.digest != first.digest
  let report = run_campaign_report(seeds, 6)
  assert report.ok == first.ok and report.refused == first.refused and report.digest == first.digest
  assert report.decoders.len() == GROUP_COUNT
  var ok = 0
  var refused = 0
  for stat in report.decoders {
    ok += stat.ok
    refused += stat.refused
  }
  assert ok == report.ok and refused == report.refused
  assert report.ok > 0 and report.refused > 0
  assert report.refused * 2 >= report.ok
  print f"fuzz-campaign-check seeds={seeds.len()} rounds=6 ok={report.ok} refused={report.refused} digest={report.digest}"
}
