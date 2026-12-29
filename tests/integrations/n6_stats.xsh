##! Stats-style telemetry batch and config-generation model tests for the
##! N6-F-UNIT-002 consumer fixture.

use bytes
use integrations.n6.stats_wire as wire

proc host_id(fill: Int) -> Bytes {
  bytes.from_ints([fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill, fill])?
}

test batch_and_ack_round_trip {
  let host = host_id(42)?
  let batch = wire.make_batch(2, 7, host, bytes.from_text("marker-xyz"), 4)?
  let encoded = wire.encode_batch(batch)?
  assert encoded.len() == wire.BATCH_FIXED_HEADER + 10 + 4 * wire.SAMPLE_BYTES
  let decoded = wire.decode_batch(encoded)?
  assert decoded.generation == 2
  assert decoded.seq == 7
  assert decoded.host_id == host
  assert decoded.tag == bytes.from_text("marker-xyz")
  assert decoded.samples.len() == 4
  assert decoded.samples[0] == batch.samples[0]
  assert decoded.samples[3] == batch.samples[3]
  let ack = wire.Ack(generation: 2, seq: 7, accepted: 4, duplicates: 0)
  let ack_bytes = wire.encode_ack(ack)?
  assert ack_bytes.len() == wire.ACK_BYTES
  assert wire.decode_ack(ack_bytes)? == ack
  assert wire.ack_matches_upload(ack, batch)
  assert !wire.ack_matches_upload(wire.Ack(generation: 1, seq: 7, accepted: 4, duplicates: 0), batch)
  assert !wire.ack_matches_upload(wire.Ack(generation: 2, seq: 7, accepted: 3, duplicates: 0), batch)
  assert wire.ack_matches_upload(wire.Ack(generation: 2, seq: 7, accepted: 3, duplicates: 1), batch)
}

test batch_decoder_refusals {
  let batch = wire.make_batch(1, 1, host_id(1)?, bytes.from_text("m"), 2)?
  let encoded = wire.encode_batch(batch)?
  assert wire.decode_batch(encoded.slice(0, encoded.len() - 1)) is Err(_)
  assert wire.decode_batch(bytes.concat([encoded, bytes.from_ints([0])?])) is Err(_)
  let wrong_magic = bytes.concat([bytes.from_text("STB1"), encoded.slice(4, encoded.len() - 4)])
  assert wire.decode_batch(wrong_magic) is Err(_)
  let wrong_version = bytes.concat([encoded.slice(0, 4), bytes.from_ints([2])?, encoded.slice(5, encoded.len() - 5)])
  assert wire.decode_batch(wrong_version) is Err(_)
  let bad_ack = wire.encode_ack(wire.Ack(generation: 1, seq: 1, accepted: 1, duplicates: 0))?
  assert wire.decode_ack(bad_ack.slice(0, wire.ACK_BYTES - 1)) is Err(_)
  assert wire.decode_ack(bytes.concat([bytes.from_text("STA1"), bad_ack.slice(4, bad_ack.len() - 4)])) is Err(_)
  assert wire.make_batch(1, 1, host_id(1)?, bytes.from_text("m"), 0) is Err(_)
  assert wire.make_batch(1, 1, host_id(1)?, bytes.from_text("m"), wire.MAX_SAMPLES + 1) is Err(_)
  assert wire.make_batch(1, 1, bytes.zero(15)?, bytes.from_text("m"), 1) is Err(_)
  assert wire.make_batch(1, 1, host_id(1)?, bytes.zero(129)?, 1) is Err(_)
}

test batch_size_cap_refused_before_the_wire {
  # 1,000 samples at 24 bytes plus the 45-byte header is 24,048 bytes, under
  # the 65,536-byte upload cap; one batch at the cap fits, an over-cap raw
  # body is refused by the config check.
  let config = wire.StatsConfig(generation: 2, host: "alpha", upload_interval_ms: 15000, max_batch_bytes: 4096)
  wire.validate_config(config)?
  let small = wire.encode_batch(wire.make_batch(2, 1, host_id(5)?, bytes.from_text("ok"), 4)?)?
  assert small.len() <= 4096
  wire.batch_within_config(small, config)?
  let large = wire.encode_batch(wire.make_batch(2, 2, host_id(5)?, bytes.from_text("big"), 200)?)?
  assert large.len() > 4096 and large.len() <= wire.MAX_BATCH_BYTES
  assert wire.batch_within_config(large, config) is Err(_)
  assert wire.validate_config(wire.StatsConfig(generation: 1, host: "alpha", upload_interval_ms: 9999, max_batch_bytes: 4096)) is Err(_)
  assert wire.validate_config(wire.StatsConfig(generation: 1, host: "alpha", upload_interval_ms: 120000, max_batch_bytes: 65537)) is Err(_)
}

test config_generations_and_rollback {
  let gen1 = wire.StatsConfig(generation: 1, host: "alpha", upload_interval_ms: 30000, max_batch_bytes: 65536)
  let gen2 = wire.StatsConfig(generation: 2, host: "alpha", upload_interval_ms: 15000, max_batch_bytes: 8192)
  let round1 = wire.parse_config(wire.encode_config(gen1)?)?
  assert round1 == gen1
  let round2 = wire.parse_config(wire.encode_config(gen2)?)?
  assert round2 == gen2
  assert wire.parse_config("generation=1\nhost=alpha\n") is Err(_)
  assert wire.parse_config("generation=1\nhost=alpha\nupload_interval_ms=30000\nmax_batch_bytes=65536\nextra=1\n") is Err(_)
  assert wire.parse_config("generation=1\nhost=alpha\nupload_interval_ms=30000\nmax_batch_bytes=65536\n")? == gen1
  let set = wire.ConfigSet(current: gen2, previous: gen1)
  assert wire.active_config(set).generation == 2
  let rolled = wire.rollback_config(set)?
  assert wire.active_config(rolled).generation == 1
  assert rolled.current == gen1
  assert rolled.previous == gen2
  let none = wire.ConfigSet(current: gen2, previous: null)
  assert wire.rollback_config(none) is Err(_)
}
