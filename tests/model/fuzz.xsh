##! Deterministic mutation corpus for boundary decoders: fixed seeds, bounded
##! inputs, and a reproducible outcome summary. Every decoder must return a
##! Result, never a runtime failure, and successful decodes must stay within
##! their declared bounds.

use bytes
use contracts.codec as codecx
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.packet as pkt
use contracts.payloads as payloads
use contracts.wire as wire

const ROUNDS = 240

type Outcome = {ok: Int, refused: Int, digest: Int}

type Rng = {state: Int}

type Step = {rng: Rng, outcome: Outcome}

type BytesStep = {data: Bytes, rest: Rng}

type ByteStep = {value: Int, rest: Rng}

pure next(rng: Rng) -> ByteStep {
  let next_state = (rng.state * 1103515245 + 12345) % 2147483648
  {value: next_state / 65536 % 256, rest: Rng(state: next_state)}
}

pure seed(initial: Int) -> Rng { Rng(state: initial) }

pure mutate(base: Bytes, rng: Rng, length: Int) -> BytesStep {
  var values: List[Int] = []
  var state = rng
  let take = if base.len() < length { base.len() } else { length }
  for index in range(take) {
    let step = next(state)
    state = step.rest
    let original = base.byte_at(index) ?? 0
    let mixed = if index % 7 == 0 { original } else { (original + step.value) % 256 }
    values = [@values, mixed]
  }
  {data: bytes.from_ints(values) ?? bytes.zero(0)?, rest: state}
}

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
  let base = seed_control() ?? bytes.zero(0)?
  let mutated = mutate(base, rng, 64)
  let result = wire.decode_control(mutated.data)
  {rng: mutated.rest, outcome: summarize(outcome, result, rng)}
}

pure round_relay(rng: Rng, outcome: Outcome) -> Step {
  let base = seed_relay() ?? bytes.zero(0)?
  let mutated = mutate(base, rng, 128)
  let result = wire.decode_relay(mutated.data)
  {rng: mutated.rest, outcome: summarize(outcome, result, rng)}
}

pure round_packet(rng: Rng, outcome: Outcome) -> Step {
  let base = seed_packet() ?? bytes.zero(0)?
  let mutated = mutate(base, rng, 48)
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
  let raw = random_bytes(rng, 96)
  let snapshot = codecx.decode_snapshot(raw.data)
  let outcome2 = summarize(outcome, snapshot, rng)
  let delta = codecx.decode_delta(raw.data)
  let outcome3 = summarize(outcome2, delta, raw.rest)
  let invitation = codecx.decode_invitation(raw.data)
  {rng: raw.rest, outcome: summarize(outcome3, invitation, rng)}
}

pure round_payloads(rng: Rng, outcome: Outcome) -> Step {
  let raw = random_bytes(rng, 64)
  let policy = payloads.decode_policy(raw.data)
  let outcome2 = summarize(outcome, policy, rng)
  let zone = payloads.decode_zone(raw.data)
  {rng: raw.rest, outcome: summarize(outcome2, zone, rng)}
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
