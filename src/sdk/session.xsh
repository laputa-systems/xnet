##! Rootless SDK session records and the reliable stream state machine.
##!
##! Each record is one ChaCha20-Poly1305 sealed frame under a directional
##! session key, with an explicit counter nonce and a 64-record sliding replay
##! window. One session carries one reliable byte stream in each direction:
##! application bytes are split into bounded chunks, acknowledged cumulatively
##! with an advertised receive window, retransmitted after `RETRANSMIT_MS`,
##! and ended by a FIN or a Reset. Every buffer is capped: receive window
##! `RECV_WINDOW_BYTES`, outbound buffer `SEND_BUFFER_BYTES`, out-of-order
##! chunks `MAX_CHUNKS_AHEAD`; a peer that exceeds the advertised window is
##! dropped and counted, never buffered past the cap.

use bytes
use contracts.error as xerr
use crypto
use sdk.handshake as handshake
use sdk.wire as wire

## Largest outbound application data buffered per stream (queued + unacked).
export const SEND_BUFFER_BYTES = 131072

## Time before an unacknowledged chunk is retransmitted.
export const RETRANSMIT_MS = 100

## Cap of the exponential retransmit backoff, in milliseconds.
export const RETRANSMIT_MAX_MS = 1600

## Interval of repeated standalone Ack/window updates, in milliseconds.
export const ACK_INTERVAL_MS = 250

## Most periodic Ack/window update repeats emitted after a fresh Ack, so a
## window change still repeats for recovery without idling every 250 ms.
export const ACK_REPEAT_LIMIT = 2

## Bounded attempts to deliver a Reset frame to the peer.
export const MAX_RESET_ATTEMPTS = 3

## Most chunks a receive buffer may hold ahead of the next expected sequence.
export const MAX_CHUNKS_AHEAD = 64

## Number of record counters the sliding replay window remembers.
export const REPLAY_WINDOW = 64

## Invalid records tolerated in one session before it is closed.
export const MAX_BAD_RECORDS = 64

## Most sessions one service listener keeps open at once.
export const DEFAULT_MAX_SESSIONS = 32

## Most bytes queued toward a local app or target socket per session.
export const LOCAL_PENDING_BYTES = 65536

## Sliding replay window over record counters.
export type ReplayWindow = {highest: Int, seen: Map[Int, Bool]}

## One encrypted session: role, directional keys and record counters.
export type Session = {
  sid: Bytes,
  client: Bool,
  keys: handshake.SessionKeys,
  send_counter: Int,
  replay: ReplayWindow,
}

## Result of sealing one frame.
export type SealedRecord = {session: Session, record: Bytes}

## Result of opening one record.
export type OpenedRecord = {session: Session, frame: wire.Frame, counter: Int}

## One outbound chunk: data or FIN, sent flag and retransmission bookkeeping.
export type Chunk = {
  seq: Int, data: Bytes, fin: Bool, sent: Bool, sent_ms: Int, attempts: Int,
}

## Outbound half of a stream: next sequence, FIN sequence and unacked chunks.
export type Outbound = {
  next_seq: Int, fin_seq: Int?, chunks: List[Chunk], peer_window: Int, closed: Bool,
}

## One buffered out-of-order chunk.
export type RecvChunk = {data: Bytes, fin: Bool}

## Inbound half of a stream: expected sequence, contiguous bytes and out-of-order chunks.
export type Inbound = {
  expected: Int,
  ready: Bytes,
  ooo: Map[Int, RecvChunk],
  ooo_bytes: Int,
  fin_eof: Bool,
}

## Complete stream state and counters for one session.
export type ByteStream = {
  outbound: Outbound,
  inbound: Inbound,
  reset_out: wire.ResetInfo?,
  reset_in: wire.ResetInfo?,
  reset_sent: Bool,
  reset_attempts: Int,
  reset_last_ms: Int,
  last_ack_ms: Int,
  ack_due: Bool,
  ack_repeats: Int,
  sent_chunks: Int,
  retransmits: Int,
  received_chunks: Int,
  received_bytes: Int,
  duplicates: Int,
  drops: Int,
  acks_sent: Int,
  acks_received: Int,
  accepted_bytes: Int,
  delivered_bytes: Int,
  max_inbound: Int,
  max_outbound: Int,
}

## Result of pumping frames out of a stream.
export type FrameBatch = {flow: ByteStream, frames: List[wire.Frame]}

## Result of accepting application bytes into a stream.
export type AcceptedData = {flow: ByteStream, accepted: Int}

## Result of reading contiguous application bytes out of a stream.
export type ReadResult = {flow: ByteStream, data: Bytes, eof: Bool}

## An empty replay window.
export pure replay_new() -> ReplayWindow {
  ReplayWindow(highest: -1, seen: {})
}

## Whether a record counter is fresh under the sliding replay window.
export pure replay_accepts(window: ReplayWindow, counter: Int) -> Bool {
  if counter < 0 or counter > wire.MAX_SEQ { return false }
  if counter > window.highest { return true }
  if window.highest - counter >= REPLAY_WINDOW { return false }
  !(counter in window.seen)
}

## Records an accepted counter, sliding the window and pruning old entries.
export pure replay_record(window: ReplayWindow, counter: Int) -> ReplayWindow {
  var next = window
  if counter > next.highest {
    next.highest = counter
    var fresh: Map[Int, Bool] = {}
    let floor = counter - REPLAY_WINDOW
    for {key, value} in next.seen {
      let _ = value
      if key > floor { fresh[key] = true }
    }
    fresh[counter] = true
    next.seen = fresh
  } else {
    next.seen[counter] = true
  }
  next
}

## Opens one session record layer with fresh counters.
export pure new_session(sid: Bytes, client: Bool, keys: handshake.SessionKeys) -> Session {
  Session(sid: sid, client: client, keys: keys, send_counter: 0, replay: replay_new())
}

## Seals one stream frame as the next record of the session.
export proc seal_frame(session: Session, frame: wire.Frame) -> Result[SealedRecord, Error] {
  if session.send_counter > wire.MAX_SEQ {
    return Err(xerr.XnetError.Bounds(limit: wire.MAX_SEQ, received: session.send_counter))
  }
  let plaintext = wire.encode_frame(frame)?
  let counter = session.send_counter
  let header = wire.record_header(session.sid, counter)?
  let nonce = wire.counter_nonce(counter)?
  let key = if session.client { session.keys.c2s } else { session.keys.s2c }
  let sealed = crypto.chacha20poly1305_seal(key, nonce, header, plaintext)?
  let record = wire.encode_record(header, sealed)?
  var next = session
  next.send_counter = counter + 1
  Ok(SealedRecord(session: next, record: record))
}

## Authenticates and decodes one record, refusing replays and records for
## another session before or during decryption.
export proc open_record(session: Session, record: Bytes) -> Result[OpenedRecord, Error] {
  let parts = wire.decode_record_parts(record)?
  if parts.sid != session.sid {
    return Err(xerr.XnetError.Denied("sdk record belongs to another session"))
  }
  if !replay_accepts(session.replay, parts.counter) {
    return Err(xerr.XnetError.Denied("sdk record replay rejected"))
  }
  let key = if session.client { session.keys.s2c } else { session.keys.c2s }
  let nonce = wire.counter_nonce(parts.counter)?
  match crypto.chacha20poly1305_open(key, nonce, parts.header, parts.sealed) {
    Ok(found) => {
      guard let plain = found else {
        return Err(xerr.XnetError.Denied("sdk record authentication failed"))
      }
      let frame = wire.decode_frame(plain)?
      var next = session
      next.replay = replay_record(session.replay, parts.counter)
      Ok(OpenedRecord(session: next, frame: frame, counter: parts.counter))
    }
    Err(problem) => Err(problem),
  }
}

## A fresh stream with empty windows and zero counters.
export pure new_stream() -> ByteStream {
  ByteStream(
    outbound: Outbound(next_seq: 0, fin_seq: null, chunks: [], peer_window: wire.RECV_WINDOW_BYTES, closed: false),
    inbound: Inbound(expected: 0, ready: bytes.zero(0)?, ooo: {}, ooo_bytes: 0, fin_eof: false),
    reset_out: null, reset_in: null, reset_sent: false, reset_attempts: 0,
    reset_last_ms: 0, last_ack_ms: 0, ack_due: false, ack_repeats: 0,
    sent_chunks: 0, retransmits: 0, received_chunks: 0, received_bytes: 0, duplicates: 0, drops: 0,
    acks_sent: 0, acks_received: 0, accepted_bytes: 0, delivered_bytes: 0,
    max_inbound: 0, max_outbound: 0,
  )
}

## Bytes buffered in the outbound half (queued and unacknowledged).
export pure outbound_buffered_bytes(outbound: Outbound) -> Int {
  var total = 0
  for chunk in outbound.chunks { total += chunk.data.len() }
  total
}

## Bytes sent but not yet acknowledged in the outbound half.
export pure outbound_inflight_bytes(outbound: Outbound) -> Int {
  var total = 0
  for chunk in outbound.chunks {
    if chunk.sent { total += chunk.data.len() }
  }
  total
}

## Bytes buffered in the inbound half (contiguous ready bytes plus out-of-order).
export pure inbound_buffered(inbound: Inbound) -> Int {
  inbound.ready.len() + inbound.ooo_bytes
}

## Currently advertised receive window.
export pure inbound_window(inbound: Inbound) -> Int {
  let free = wire.RECV_WINDOW_BYTES - inbound_buffered(inbound)
  if free < 0 { 0 } else { free }
}

## Application bytes this stream may accept now, bounded by the send buffer.
export pure accept_limit(flow: ByteStream) -> Int {
  if flow.reset_in != null or flow.reset_out != null or flow.outbound.fin_seq != null {
    return 0
  }
  if flow.outbound.closed { return 0 }
  let free = SEND_BUFFER_BYTES - outbound_buffered_bytes(flow.outbound)
  if free < 0 { 0 } else { free }
}

## Whether the outbound half has been fully acknowledged.
export pure outbound_finished(flow: ByteStream) -> Bool {
  flow.outbound.closed or flow.reset_out != null or flow.reset_in != null
}

## Whether all inbound bytes have been delivered and the peer FIN has arrived.
export pure inbound_eof(flow: ByteStream) -> Bool {
  flow.inbound.fin_eof and flow.inbound.ready.len() == 0
}

## Whether both halves of the stream have ended or a reset closed it. A
## Reset frame is retransmitted a bounded number of times before the stream
## is considered finished.
export pure stream_done(flow: ByteStream) -> Bool {
  if flow.reset_in != null { return true }
  if flow.reset_out != null { return flow.reset_attempts >= MAX_RESET_ATTEMPTS }
  flow.outbound.closed and inbound_eof(flow)
}

## Exponential retransmit delay for a chunk sent `attempts` times, capped at
## `RETRANSMIT_MAX_MS`.
export pure retransmit_delay_ms(attempts: Int) -> Int {
  var shift = attempts - 1
  if shift < 0 { shift = 0 }
  var delay = RETRANSMIT_MS
  var step = 0
  while step < shift and delay < RETRANSMIT_MAX_MS {
    delay = delay * 2
    step += 1
  }
  if delay > RETRANSMIT_MAX_MS { RETRANSMIT_MAX_MS } else { delay }
}

# Whether a standalone Ack/window update should repeat after the fresh Ack,
# bounded so a lost window update can still recover without idle repeats once
# nothing new remains to acknowledge.
pure ack_update_due(flow: ByteStream, now_ms: Int) -> Bool {
  if flow.ack_due { return true }
  if flow.received_chunks == 0 and flow.delivered_bytes == 0 { return false }
  if inbound_eof(flow) { return false }
  if flow.ack_repeats >= ACK_REPEAT_LIMIT { return false }
  now_ms - flow.last_ack_ms >= ACK_INTERVAL_MS
}

## Accepts up to `accept_limit` application bytes into bounded chunks; returns
## the stream and how many bytes were taken (the caller keeps the remainder).
export pure accept_data(flow: ByteStream, data: Bytes) -> AcceptedData {
  let limit = accept_limit(flow)
  if limit <= 0 or data.len() == 0 {
    return AcceptedData(flow: flow, accepted: 0)
  }
  let take = if data.len() < limit { data.len() } else { limit }
  let slice = data.slice(0, take)
  var next = flow
  var chunks = next.outbound.chunks
  var offset = 0
  while offset < take {
    var size = take - offset
    if size > wire.CHUNK_BYTES { size = wire.CHUNK_BYTES }
    let seq = next.outbound.next_seq
    chunks = [@chunks, Chunk(
      seq: seq, data: slice.slice(offset, size), fin: false, sent: false, sent_ms: 0, attempts: 0,
    )]
    next.outbound.next_seq = seq + 1
    offset += size
  }
  next.outbound.chunks = chunks
  next.accepted_bytes += take
  let buffered = outbound_buffered_bytes(next.outbound)
  if buffered > next.max_outbound { next.max_outbound = buffered }
  AcceptedData(flow: next, accepted: take)
}

## Appends the FIN marker after all queued data; no further data is accepted.
export pure queue_fin(flow: ByteStream) -> ByteStream {
  if flow.outbound.fin_seq != null or flow.reset_out != null or flow.reset_in != null {
    return flow
  }
  var next = flow
  let seq = next.outbound.next_seq
  let empty = bytes.zero(0)?
  next.outbound.chunks = [@next.outbound.chunks, Chunk(
    seq: seq, data: empty, fin: true, sent: false, sent_ms: 0, attempts: 0,
  )]
  next.outbound.fin_seq = seq
  next.outbound.next_seq = seq + 1
  next
}

# Builds the Data or Fin frame for one chunk.
pure chunk_frame(chunk: Chunk, ack: Int, window: Int) -> wire.Frame {
  let kind: wire.FrameType = if chunk.fin { .Fin } else { .Data }
  wire.Frame(kind: kind, seq: chunk.seq, ack: ack, window: window, data: chunk.data)
}

## Advances the outbound half for one tick: sends pending chunks allowed by the
## peer window, retransmits timed-out chunks, piggybacks the current ack and
## window, and emits a standalone Ack when one is due.
export pure pump(flow: ByteStream, now_ms: Int) -> FrameBatch {
  var next = flow
  var frames: List[wire.Frame] = []
  if let info = next.reset_out {
    var send_reset = false
    if next.reset_attempts == 0 {
      send_reset = true
    } else if next.reset_attempts < MAX_RESET_ATTEMPTS and now_ms - next.reset_last_ms >= retransmit_delay_ms(next.reset_attempts) {
      send_reset = true
    }
    if send_reset {
      match wire.encode_reset_data(info) {
        Ok(raw) => {
          frames = [@frames, wire.Frame(kind: .Reset, seq: 0, ack: 0, window: 0, data: raw)]
          next.reset_attempts += 1
          next.reset_sent = true
          next.reset_last_ms = now_ms
        }
        Err(_) => { next.reset_attempts = MAX_RESET_ATTEMPTS }
      }
      next.ack_due = false
    }
    return FrameBatch(flow: next, frames: frames)
  }
  if next.reset_in != null {
    return FrameBatch(flow: next, frames: frames)
  }
  let ack = next.inbound.expected
  let window = inbound_window(next.inbound)
  let peer_window = next.outbound.peer_window
  var chunks = next.outbound.chunks
  var idx = 0
  var retransmit_budget = 16
  var offset = 0
  while idx < chunks.len() and retransmit_budget > 0 {
    let chunk = chunks[idx]
    let in_window = peer_window > 0 and (offset + chunk.data.len() <= peer_window or (chunk.fin and offset <= peer_window))
    if chunk.sent and in_window and now_ms - chunk.sent_ms >= retransmit_delay_ms(chunk.attempts) {
      var updated = chunk
      updated.sent_ms = now_ms
      updated.attempts = chunk.attempts + 1
      chunks[idx] = updated
      frames = [@frames, chunk_frame(updated, ack, window)]
      next.retransmits += 1
      retransmit_budget -= 1
    }
    offset += chunk.data.len()
    idx += 1
  }
  var inflight = outbound_inflight_bytes(next.outbound)
  idx = 0
  var sending = true
  while idx < chunks.len() and sending {
    let chunk = chunks[idx]
    if !chunk.sent {
      if inflight + chunk.data.len() <= peer_window {
        var updated = chunk
        updated.sent = true
        updated.sent_ms = now_ms
        updated.attempts = chunk.attempts + 1
        chunks[idx] = updated
        inflight += chunk.data.len()
        frames = [@frames, chunk_frame(updated, ack, window)]
        next.sent_chunks += 1
      } else {
        sending = false
      }
    }
    idx += 1
  }
  next.outbound.chunks = chunks
  if !frames.is_empty() {
    next.ack_due = false
    next.ack_repeats = 0
    next.last_ack_ms = now_ms
  } else if ack_update_due(next, now_ms) {
    let fresh = next.ack_due
    let empty = bytes.zero(0)?
    frames = [@frames, wire.Frame(kind: .Ack, seq: 0, ack: ack, window: window, data: empty)]
    next.acks_sent += 1
    next.ack_due = false
    if fresh {
      next.ack_repeats = 0
    } else {
      next.ack_repeats += 1
    }
    next.last_ack_ms = now_ms
  }
  FrameBatch(flow: next, frames: frames)
}

# Drains contiguous out-of-order chunks into the ready buffer.
pure drain_inbound(flow: ByteStream) -> ByteStream {
  var next = flow
  var progressed = true
  while progressed {
    progressed = false
    let expected = next.inbound.expected
    if expected in next.inbound.ooo {
      let entry = next.inbound.ooo.get(expected)?
      next.inbound.ooo = next.inbound.ooo.remove(expected)
      next.inbound.ooo_bytes -= entry.data.len()
      if entry.fin {
        next.inbound.fin_eof = true
        next.inbound.expected = expected + 1
      } else {
        next.inbound.ready = bytes.concat([next.inbound.ready, entry.data])
        next.inbound.expected = expected + 1
      }
      progressed = true
    }
  }
  let buffered = inbound_buffered(next.inbound)
  if buffered > next.max_inbound { next.max_inbound = buffered }
  next
}

# Applies one Data or FIN chunk to the inbound half. Chunks arriving after
# the peer FIN are ignored, never buffered into the application stream.
pure receive_chunk(flow: ByteStream, seq: Int, data: Bytes, fin: Bool) -> ByteStream {
  var next = flow
  var is_fin = fin
  var payload = data
  let expected = next.inbound.expected
  if is_fin and next.inbound.fin_eof {
    next.duplicates += 1
    next.ack_due = true
    return next
  }
  if next.inbound.fin_eof {
    next.drops += 1
    next.ack_due = true
    return next
  }
  if seq < expected {
    next.duplicates += 1
    next.ack_due = true
    return next
  }
  if seq - expected > MAX_CHUNKS_AHEAD {
    next.drops += 1
    next.ack_due = true
    return next
  }
  if seq == expected {
    if is_fin {
      next.inbound.fin_eof = true
      next.inbound.expected = expected + 1
      next.ack_due = true
      return drain_inbound(next)
    }
    if inbound_buffered(next.inbound) + payload.len() > wire.RECV_WINDOW_BYTES {
      next.drops += 1
      next.ack_due = true
      return next
    }
    next.inbound.ready = bytes.concat([next.inbound.ready, payload])
    next.inbound.expected = expected + 1
    next.received_chunks += 1
    next.received_bytes += payload.len()
    next.ack_due = true
    return drain_inbound(next)
  }
  if seq in next.inbound.ooo {
    next.duplicates += 1
    next.ack_due = true
    return next
  }
  if payload.len() > 0 and inbound_buffered(next.inbound) + payload.len() > wire.RECV_WINDOW_BYTES {
    next.drops += 1
    next.ack_due = true
    return next
  }
  next.inbound.ooo[seq] = RecvChunk(data: payload, fin: is_fin)
  next.inbound.ooo_bytes += payload.len()
  next.received_chunks += 1
  next.received_bytes += payload.len()
  next.ack_due = true
  next
}

# Applies one cumulative ack frame to the outbound half.
pure apply_ack(flow: ByteStream, frame: wire.Frame) -> Result[ByteStream, Error] {
  if frame.ack > flow.outbound.next_seq {
    return Err(xerr.XnetError.Denied("sdk ack is beyond the sent sequence"))
  }
  var next = flow
  var kept: List[Chunk] = []
  var closed = next.outbound.closed
  for chunk in next.outbound.chunks {
    if chunk.seq < frame.ack {
      if chunk.fin { closed = true }
    } else {
      kept = [@kept, chunk]
    }
  }
  next.outbound.chunks = kept
  next.outbound.closed = closed
  next.outbound.peer_window = frame.window
  next.acks_received += 1
  Ok(next)
}

## Applies one decoded stream frame; an Ack advances the outbound half, Data
## and FIN feed the inbound half, and Reset closes the stream with its reason.
export pure receive_frame(flow: ByteStream, frame: wire.Frame) -> Result[ByteStream, Error] {
  var next = flow
  if next.reset_in != null {
    return Ok(next)
  }
  if frame.kind == .Reset {
    let info = wire.decode_reset_data(frame.data)?
    next.reset_in = info
    next.outbound.chunks = []
    next.outbound.closed = true
    next.inbound.ready = bytes.zero(0)?
    next.inbound.ooo = {}
    next.inbound.ooo_bytes = 0
    next.ack_due = false
    next.ack_repeats = 0
    return Ok(next)
  }
  if next.reset_out != null { return Ok(next) }
  match frame.kind {
    wire.Ack => match apply_ack(next, frame) {
      Ok(updated) => { next = updated }
      Err(problem) => { return Err(problem) }
    }
    wire.Data => {
      next = receive_chunk(next, frame.seq, frame.data, false)
    }
    wire.Fin => {
      next = receive_chunk(next, frame.seq, bytes.zero(0)?, true)
    }
    wire.Reset => ()
  }
  Ok(next)
}

## Reads up to `max_bytes` contiguous application bytes out of the stream and
## reports EOF once the peer FIN arrived and every byte was delivered.
export pure read_app(flow: ByteStream, max_bytes: Int) -> ReadResult {
  if max_bytes <= 0 {
    return ReadResult(flow: flow, data: bytes.zero(0)?, eof: false)
  }
  var next = flow
  let ready = next.inbound.ready
  if ready.len() == 0 {
    let done = next.inbound.fin_eof or next.reset_in != null
    return ReadResult(flow: next, data: bytes.zero(0)?, eof: done)
  }
  let take = if ready.len() < max_bytes { ready.len() } else { max_bytes }
  let data = ready.slice(0, take)
  next.inbound.ready = ready.slice(take, ready.len() - take)
  next.delivered_bytes += take
  next.ack_due = true
  ReadResult(flow: next, data: data, eof: false)
}

## Marks the stream for a reset; the next pump emits one Reset frame carrying
## `reason` and the bounded diagnostic `text`.
export pure reset_stream(flow: ByteStream, reason: wire.ResetReason, text: Str) -> ByteStream {
  if flow.reset_out != null or flow.reset_in != null { return flow }
  var next = flow
  next.reset_out = wire.ResetInfo(reason: reason, text: text)
  next.reset_sent = false
  next.reset_attempts = 0
  next.reset_last_ms = 0
  next.outbound.chunks = []
  next.outbound.closed = true
  next.ack_due = false
  next.ack_repeats = 0
  next
}
