##! Stats-style telemetry batch wire model for the N6-F-UNIT-002 consumer
##! fixture (lab-only).
##!
##! Mirrors the shape of the stats v2 binary ingest contract (STB2 batch,
##! STA2 acknowledgment, 65,536-byte upload cap, 10 s-1 h upload interval)
##! without claiming byte compatibility with stats' full sample schema:
##!
##! Batch: `[4 "STB2"][u8 version=1][u32 generation][u32 seq][u16 sample_count]
##!   [16 host_id][u16 tag_len][tag][sample_count * sample]`
##! Sample: `[u64 seq][u64 cpu_milli][u64 mem_kb]` (24 bytes).
##! Ack: `[4 "STA2"][u8 version=1][u32 generation][u32 seq][u16 accepted]
##!   [u16 duplicates]`.
##!
##! All integers big-endian. Decoders refuse wrong magic/version, wrong
##! lengths, trailing bytes, and values over the cap.

use bytes
use contracts.error as xerr

## Batch/ack magic prefixes.
export const BATCH_MAGIC = "STB2"
## Public fixture surface.
export const ACK_MAGIC = "STA2"

## Wire version.
export const VERSION = 1

## Largest upload body in bytes; mirrors stats' 65,536-byte ingest cap.
export const MAX_BATCH_BYTES = 65536

## Largest samples per batch that still fit the cap: a 45-byte header plus
## 24 bytes per sample leaves room for 2,728 samples; the fixture keeps 1,000.
export const MAX_SAMPLES = 1000

## Largest tag carried in a batch.
export const MAX_TAG_BYTES = 128

## Host identity length.
export const HOST_ID_BYTES = 16

## Batch header bytes without the tag and samples.
export const BATCH_FIXED_HEADER = 4 + 1 + 4 + 4 + 2 + 16 + 2

## Ack bytes.
export const ACK_BYTES = 4 + 1 + 4 + 4 + 2 + 2

## Sample bytes.
export const SAMPLE_BYTES = 24

## Stats agent config bounds (docs/integration.md: uploadIntervalMs
## 10000..3600000).
export const MIN_UPLOAD_INTERVAL_MS = 10000
## Public fixture surface.
export const MAX_UPLOAD_INTERVAL_MS = 3600000

## Public fixture surface.
export type Sample = {seq: Int, cpu_milli: Int, mem_kb: Int}

## Public fixture surface.
export type Batch = {
  generation: Int,
  seq: Int,
  host_id: Bytes,
  tag: Bytes,
  samples: List[Sample],
}

## Public fixture surface.
export type Ack = {generation: Int, seq: Int, accepted: Int, duplicates: Int}

## Public fixture surface.
export type StatsConfig = {
  generation: Int,
  host: Str,
  upload_interval_ms: Int,
  max_batch_bytes: Int,
}

## A config generation pair: the active file and the generation kept for
## rollback. `current` is the config an agent uses now.
export type ConfigSet = {current: StatsConfig, previous: StatsConfig?}

proc require_u32(value: Int, label: Str) [error] {
  guard value >= 0 and value <= 4294967295 else {
    return Err(xerr.XnetError.Bounds(limit: 4294967295, received: value))
  }
}

proc require_nonneg(value: Int, label: Str) [error] {
  guard value >= 0 else {
    return Err(xerr.XnetError.Invalid(f"{label} must not be negative"))
  }
}

proc encode_sample(sample: Sample) -> Result[Bytes, Error] {
  require_nonneg(sample.seq, "sample seq")?
  require_nonneg(sample.cpu_milli, "sample cpu_milli")?
  require_nonneg(sample.mem_kb, "sample mem_kb")?
  Ok(bytes.concat([
    bytes.pack_be(sample.seq, 8)?,
    bytes.pack_be(sample.cpu_milli, 8)?,
    bytes.pack_be(sample.mem_kb, 8)?,
  ]))
}

## Public fixture surface.
export proc make_batch(generation: Int, seq: Int, host_id: Bytes, tag: Bytes, count: Int) -> Result[Batch, Error] {
  require_u32(generation, "batch generation")?
  require_u32(seq, "batch seq")?
  guard host_id.len() == HOST_ID_BYTES else {
    return Err(xerr.XnetError.Invalid("host id must be 16 bytes"))
  }
  guard tag.len() <= MAX_TAG_BYTES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_TAG_BYTES, received: tag.len()))
  }
  guard count >= 1 and count <= MAX_SAMPLES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_SAMPLES, received: count))
  }
  var samples: List[Sample] = []
  for index in range(count) {
    samples += [Sample(seq: seq * 1000 + index, cpu_milli: 11000 + (index * 7) % 500, mem_kb: 524288 + index * 4)]
  }
  Ok(Batch(generation: generation, seq: seq, host_id: host_id, tag: tag, samples: samples))
}

## Public fixture surface.
export proc encode_batch(batch: Batch) -> Result[Bytes, Error] {
  require_u32(batch.generation, "batch generation")?
  require_u32(batch.seq, "batch seq")?
  guard batch.host_id.len() == HOST_ID_BYTES else {
    return Err(xerr.XnetError.Invalid("host id must be 16 bytes"))
  }
  guard batch.tag.len() <= MAX_TAG_BYTES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_TAG_BYTES, received: batch.tag.len()))
  }
  guard batch.samples.len() >= 1 and batch.samples.len() <= MAX_SAMPLES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_SAMPLES, received: batch.samples.len()))
  }
  var parts: List[Bytes] = [
    bytes.from_text(BATCH_MAGIC),
    bytes.from_ints([VERSION])?,
    bytes.pack_be(batch.generation, 4)?,
    bytes.pack_be(batch.seq, 4)?,
    bytes.pack_be(batch.samples.len(), 2)?,
    batch.host_id,
    bytes.pack_be(batch.tag.len(), 2)?,
    batch.tag,
  ]
  for sample in batch.samples {
    parts += [encode_sample(sample)?]
  }
  let encoded = bytes.concat(parts)
  guard encoded.len() <= MAX_BATCH_BYTES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_BATCH_BYTES, received: encoded.len()))
  }
  Ok(encoded)
}

## Public fixture surface.
export proc decode_batch(raw: Bytes) -> Result[Batch, Error] {
  guard raw.len() >= BATCH_FIXED_HEADER else {
    return Err(xerr.XnetError.Invalid("batch shorter than its header"))
  }
  guard raw.slice(0, 4) == bytes.from_text(BATCH_MAGIC) else {
    return Err(xerr.XnetError.Invalid("batch magic is not STB2"))
  }
  guard (bytes.unpack_be(raw, 1, 4)?) == VERSION else {
    return Err(xerr.XnetError.Unsupported("unsupported batch version"))
  }
  let generation = bytes.unpack_be(raw, 4, 5)?
  let seq = bytes.unpack_be(raw, 4, 9)?
  let count = bytes.unpack_be(raw, 2, 13)?
  let host_id = raw.slice(15, 16)
  let tag_len = bytes.unpack_be(raw, 2, 31)?
  guard tag_len <= MAX_TAG_BYTES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_TAG_BYTES, received: tag_len))
  }
  guard count >= 1 and count <= MAX_SAMPLES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_SAMPLES, received: count))
  }
  let expected = BATCH_FIXED_HEADER + tag_len + count * SAMPLE_BYTES
  guard raw.len() == expected else {
    return Err(xerr.XnetError.Invalid(f"batch length {raw.len()} does not match declared {expected}"))
  }
  guard raw.len() <= MAX_BATCH_BYTES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_BATCH_BYTES, received: raw.len()))
  }
  let tag = raw.slice(BATCH_FIXED_HEADER, tag_len)
  var samples: List[Sample] = []
  var offset = BATCH_FIXED_HEADER + tag_len
  for index in range(count) {
    let base = offset + index * SAMPLE_BYTES
    samples += [Sample(
      seq: bytes.unpack_be(raw, 8, base)?,
      cpu_milli: bytes.unpack_be(raw, 8, base + 8)?,
      mem_kb: bytes.unpack_be(raw, 8, base + 16)?,
    )]
  }
  Ok(Batch(generation: generation, seq: seq, host_id: host_id, tag: tag, samples: samples))
}

## Public fixture surface.
export proc encode_ack(ack: Ack) -> Result[Bytes, Error] {
  require_u32(ack.generation, "ack generation")?
  require_u32(ack.seq, "ack seq")?
  guard ack.accepted >= 0 and ack.accepted <= MAX_SAMPLES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_SAMPLES, received: ack.accepted))
  }
  guard ack.duplicates >= 0 and ack.duplicates <= MAX_SAMPLES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_SAMPLES, received: ack.duplicates))
  }
  Ok(bytes.concat([
    bytes.from_text(ACK_MAGIC),
    bytes.from_ints([VERSION])?,
    bytes.pack_be(ack.generation, 4)?,
    bytes.pack_be(ack.seq, 4)?,
    bytes.pack_be(ack.accepted, 2)?,
    bytes.pack_be(ack.duplicates, 2)?,
  ]))
}

## Public fixture surface.
export proc decode_ack(raw: Bytes) -> Result[Ack, Error] {
  guard raw.len() == ACK_BYTES else {
    return Err(xerr.XnetError.Invalid(f"ack must be {ACK_BYTES} bytes, got {raw.len()}"))
  }
  guard raw.slice(0, 4) == bytes.from_text(ACK_MAGIC) else {
    return Err(xerr.XnetError.Invalid("ack magic is not STA2"))
  }
  guard (bytes.unpack_be(raw, 1, 4)?) == VERSION else {
    return Err(xerr.XnetError.Unsupported("unsupported ack version"))
  }
  let accepted = bytes.unpack_be(raw, 2, 13)?
  let duplicates = bytes.unpack_be(raw, 2, 15)?
  Ok(Ack(
    generation: bytes.unpack_be(raw, 4, 5)?,
    seq: bytes.unpack_be(raw, 4, 9)?,
    accepted: accepted,
    duplicates: duplicates,
  ))
}

## An ack is only usable when it names the batch's generation and sequence
## and accounts for every sample. After a rollback, an ack from the previous
## generation therefore cannot be mistaken for delivery.
export pure ack_matches_upload(ack: Ack, batch: Batch) -> Bool {
  ack.generation == batch.generation and ack.seq == batch.seq and ack.accepted + ack.duplicates == batch.samples.len()
}

## Public fixture surface.
export proc validate_config(config: StatsConfig) -> Result[Unit, Error] {
  require_nonneg(config.generation, "config generation")?
  guard config.host.byte_len() >= 1 and config.host.byte_len() <= 32 else {
    return Err(xerr.XnetError.Invalid("config host must be 1..32 characters"))
  }
  guard config.upload_interval_ms >= MIN_UPLOAD_INTERVAL_MS and config.upload_interval_ms <= MAX_UPLOAD_INTERVAL_MS else {
    return Err(xerr.XnetError.Bounds(limit: MAX_UPLOAD_INTERVAL_MS, received: config.upload_interval_ms))
  }
  guard config.max_batch_bytes >= 1 and config.max_batch_bytes <= MAX_BATCH_BYTES else {
    return Err(xerr.XnetError.Bounds(limit: MAX_BATCH_BYTES, received: config.max_batch_bytes))
  }
  Ok(())
}

## Config files are line-oriented `key=value` text (lab model of the stats
## agent's JSON config generations).
export proc encode_config(config: StatsConfig) -> Result[Str, Error] {
  validate_config(config)?
  Ok(
    f"generation={config.generation}\n" +
    f"host={config.host}\n" +
    f"upload_interval_ms={config.upload_interval_ms}\n" +
    f"max_batch_bytes={config.max_batch_bytes}\n"
  )
}

## Public fixture surface.
export proc parse_config(text: Str) -> Result[StatsConfig, Error] {
  var generation = -1
  var host = ""
  var interval = -1
  var cap_bytes = -1
  var seen = 0
  for line in text.split("\n") {
    let trimmed = line.trim()
    if trimmed.is_empty() { continue }
    let at = trimmed.find("=") ?? -1
    guard at > 0 else { return Err(xerr.XnetError.Invalid("config line is not key=value")) }
    let key = trimmed[0..at]
    let value = trimmed[at + 1..trimmed.byte_len()]
    if key == "generation" {
      generation = value.parse_int() ?? -1
      seen += 1
    } else if key == "host" {
      host = value
      seen += 1
    } else if key == "upload_interval_ms" {
      interval = value.parse_int() ?? -1
      seen += 1
    } else if key == "max_batch_bytes" {
      cap_bytes = value.parse_int() ?? -1
      seen += 1
    } else {
      return Err(xerr.XnetError.Invalid(f"unknown config key {key}"))
    }
  }
  guard seen == 4 else { return Err(xerr.XnetError.Invalid("config needs generation, host, upload_interval_ms, max_batch_bytes")) }
  let config = StatsConfig(generation: generation, host: host, upload_interval_ms: interval, max_batch_bytes: cap_bytes)
  validate_config(config)?
  Ok(config)
}

## Public fixture surface.
export pure active_config(set: ConfigSet) -> StatsConfig {
  set.current
}

## Rollback selects the retained previous generation as current and keeps
## the replaced one as the new previous generation.
export proc rollback_config(set: ConfigSet) -> Result[ConfigSet, Error] {
  guard set.previous != null else { return Err(xerr.XnetError.Invalid("no previous config generation to roll back to")) }
  let previous = set.previous ?? set.current
  validate_config(previous)?
  Ok(ConfigSet(current: previous, previous: set.current))
}

## Refuses a batch larger than the configured upload cap before it reaches
## the wire, as the stats agent's encoder does.
export proc batch_within_config(raw: Bytes, config: StatsConfig) -> Result[Unit, Error] {
  validate_config(config)?
  guard raw.len() <= config.max_batch_bytes else {
    return Err(xerr.XnetError.Bounds(limit: config.max_batch_bytes, received: raw.len()))
  }
  Ok(())
}
