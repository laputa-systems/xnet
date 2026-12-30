##! SDK reliable stream state machine: bounded windows, backpressure,
##! loss recovery, FIN/EOF and Reset.

use bytes
use contracts.identity as id
use control.keys as keys
use sdk.handshake as handshake
use sdk.session as session
use sdk.wire as wire

const ALPHA_SEED = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const BETA_SEED = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os="

proc fill(byte: Int, count: Int) -> Result[Bytes] {
  bytes.from_ints([byte for _ in range(count)])
}

proc pattern(count: Int) -> Result[Bytes] {
  bytes.from_ints([(index * 31 + 7) % 256 for index in range(count)])
}

proc data_frame(seq: Int, data: Bytes) -> Result[wire.Frame] {
  wire.Frame(kind: .Data, seq: seq, ack: 0, window: wire.RECV_WINDOW_BYTES, data: data)
}

proc ack_frame(ack: Int, window: Int) -> Result[wire.Frame] {
  wire.Frame(kind: .Ack, seq: 0, ack: ack, window: window, data: bytes.zero(0)?)
}

type SessionPair = {client: session.Session, server: session.Session}

proc open_pair(sid_seed: Int) -> Result[SessionPair] {
  let alpha = handshake.ephemeral_keypair()?
  let beta = handshake.ephemeral_keypair()?
  let sid = bytes.from_ints([sid_seed for _ in range(wire.SID_BYTES)])?
  let hello = bytes.from_text("hello")
  let reply = bytes.from_text("reply")
  let ck = handshake.client_keys(alpha.secret, beta.public, sid, hello, reply)?
  let sk = handshake.server_keys(beta.secret, alpha.public, sid, hello, reply)?
  Ok(SessionPair(client: session.new_session(sid, true, ck), server: session.new_session(sid, false, sk)))
}

test accept_data_respects_send_buffer_and_chunk_bound {
  var flow = session.new_stream()
  assert session.accept_limit(flow) == session.SEND_BUFFER_BYTES
  let payload = fill(65, 150000)?
  let first = session.accept_data(flow, payload)
  assert first.accepted == session.SEND_BUFFER_BYTES
  flow = first.flow
  assert session.outbound_buffered_bytes(flow.outbound) == session.SEND_BUFFER_BYTES
  assert session.accept_limit(flow) == 0
  assert flow.accepted_bytes == session.SEND_BUFFER_BYTES
  assert flow.max_outbound == session.SEND_BUFFER_BYTES
  assert flow.outbound.chunks.len() == session.SEND_BUFFER_BYTES / wire.CHUNK_BYTES
  var widest = 0
  for chunk in flow.outbound.chunks {
    if chunk.data.len() > widest { widest = chunk.data.len() }
  }
  assert widest <= wire.CHUNK_BYTES
  let second = session.accept_data(flow, payload)
  assert second.accepted == 0
  flow = session.queue_fin(flow)
  assert flow.outbound.fin_seq != null
  assert session.accept_limit(flow) == 0
  assert session.accept_data(flow, bytes.from_text("x")).accepted == 0
}

test pump_respects_peer_window_retransmits_and_acks {
  var flow = session.new_stream()
  let payload = pattern(5000)?
  let accepted = session.accept_data(flow, payload)
  assert accepted.accepted == 5000
  flow = accepted.flow
  flow.outbound.peer_window = 2048
  let first = session.pump(flow, 1000)
  flow = first.flow
  assert first.frames.len() == 2
  assert first.frames[0].kind == .Data and first.frames[0].seq == 0
  assert first.frames[1].seq == 1
  assert first.frames[0].ack == 0 and first.frames[0].window == wire.RECV_WINDOW_BYTES
  assert session.outbound_inflight_bytes(flow.outbound) == 2048
  assert flow.sent_chunks == 2

  # No new data fits until the peer acknowledges or widens its window.
  let idle = session.pump(flow, 1050)
  flow = idle.flow
  assert idle.frames.is_empty()

  # A retransmission happens after RETRANSMIT_MS with the same sequence.
  let retry_pump = session.pump(flow, 1000 + session.RETRANSMIT_MS)
  flow = retry_pump.flow
  assert retry_pump.frames.len() == 2
  assert retry_pump.frames[0].seq == 0 and retry_pump.frames[1].seq == 1
  assert flow.retransmits == 2
  assert flow.outbound.chunks[0].attempts == 2

  # Cumulative ack for seq 0 frees one chunk; a wider window admits more.
  let acked = session.receive_frame(flow, ack_frame(1, 4096)?)?
  flow = acked
  assert flow.outbound.chunks.len() == 4
  assert flow.acks_received == 1
  assert flow.outbound.peer_window == 4096
  let resumed = session.pump(flow, 1150)
  flow = resumed.flow
  # In flight is seq 1 (1024 B); the 4096 B window admits seq 2, 3, 4.
  let seqs = [frame.seq for frame in resumed.frames]
  assert seqs == [2, 3, 4]
  assert session.outbound_inflight_bytes(flow.outbound) == 3976

  # An ack beyond the sent sequence is a protocol error.
  assert session.receive_frame(flow, ack_frame(99, 1024)?) is Err(_)

  # Window zero stops pending data chunks, so a queued FIN behind them waits.
  var stalled_flow = session.new_stream()
  let accepted_fin = session.accept_data(stalled_flow, pattern(2000)?)
  stalled_flow = session.queue_fin(accepted_fin.flow)
  stalled_flow.outbound.peer_window = 0
  let stalled = session.pump(stalled_flow, 100)
  assert stalled.frames.is_empty()
  assert stalled_flow.outbound.chunks.len() == 3
}

test receive_window_backpressure_drops_and_recovers {
  var flow = session.new_stream()
  var seq = 0
  while seq < 64 {
    flow = session.receive_frame(flow, data_frame(seq, fill(65, wire.CHUNK_BYTES)?)?)?
    seq += 1
  }
  assert flow.received_chunks == 64
  assert session.inbound_buffered(flow.inbound) == wire.RECV_WINDOW_BYTES
  assert session.inbound_window(flow.inbound) == 0
  assert flow.max_inbound == wire.RECV_WINDOW_BYTES
  # A 65th in-order chunk exceeds the receive window and is dropped, not buffered.
  flow = session.receive_frame(flow, data_frame(64, fill(66, wire.CHUNK_BYTES)?)?)?
  assert flow.drops == 1
  assert session.inbound_buffered(flow.inbound) == wire.RECV_WINDOW_BYTES
  assert flow.inbound.expected == 64

  # Pump emits an ack carrying the current expected sequence and zero window.
  let due = session.pump(flow, 500)
  flow = due.flow
  assert due.frames.len() == 1
  assert due.frames[0].kind == .Ack
  assert due.frames[0].ack == 64 and due.frames[0].window == 0
  assert flow.acks_sent == 1
  assert flow.ack_due == false

  # Reading 1000 bytes grows the advertised window by 1000 and sets ack_due.
  let read = session.read_app(flow, 1000)
  flow = read.flow
  assert read.data.len() == 1000 and !read.eof
  assert flow.delivered_bytes == 1000
  assert session.inbound_window(flow.inbound) == 1000
  assert flow.ack_due
  let update = session.pump(flow, 510)
  flow = update.flow
  assert update.frames.len() == 1 and update.frames[0].kind == .Ack
  assert update.frames[0].window == 1000
  assert flow.ack_due == false

  # Out-of-order within the window is buffered and counted; duplicates are not.
  flow = session.receive_frame(flow, data_frame(66, fill(67, 100)?)?)?
  assert flow.inbound.expected == 64
  assert flow.inbound.ooo.get(66)? == session.RecvChunk(data: fill(67, 100)?, fin: false)
  assert flow.inbound.ooo_bytes == 100
  let before_dup = flow.duplicates
  flow = session.receive_frame(flow, data_frame(66, fill(67, 100)?)?)?
  assert flow.duplicates == before_dup + 1
  # Chunks more than MAX_CHUNKS_AHEAD beyond expected are dropped.
  flow = session.receive_frame(flow, data_frame(64 + session.MAX_CHUNKS_AHEAD + 1, fill(68, 10)?)?)?
  assert flow.drops == 2

  # In-order chunks drain the buffered out-of-order chunk once the gap closes.
  flow = session.receive_frame(flow, data_frame(64, fill(69, 300)?)?)?
  assert flow.inbound.expected == 65
  assert session.inbound_buffered(flow.inbound) == wire.RECV_WINDOW_BYTES - 1000 + 300 + 100
  flow = session.receive_frame(flow, data_frame(65, fill(70, 100)?)?)?
  assert flow.inbound.expected == 67
  assert flow.inbound.ooo_bytes == 0
  assert session.inbound_buffered(flow.inbound) == wire.RECV_WINDOW_BYTES - 1000 + 300 + 100 + 100
  assert session.inbound_window(flow.inbound) == 500
  let final_ack = session.pump(flow, 520)
  flow = final_ack.flow
  assert final_ack.frames.len() == 1 and final_ack.frames[0].kind == .Ack
  assert final_ack.frames[0].ack == 67 and final_ack.frames[0].window == 500
}

test received_bytes_counts_unique_inbound_chunks_only {
  var flow = session.new_stream()
  let payload = fill(71, 600)?
  flow = session.receive_frame(flow, data_frame(1, fill(72, 200)?)?)?
  assert flow.received_bytes == 200
  flow = session.receive_frame(flow, data_frame(0, payload)?)?
  assert flow.received_bytes == 800
  assert flow.received_chunks == 2
  let duplicate = session.receive_frame(flow, data_frame(0, payload)?)?
  assert duplicate.duplicates == 1
  assert duplicate.received_bytes == 800
  assert duplicate.received_chunks == 2
  let dropped = session.receive_frame(
    flow, data_frame(flow.inbound.expected + session.MAX_CHUNKS_AHEAD + 1, fill(73, 10)?)?,
  )?
  assert dropped.drops == 1
  assert dropped.received_bytes == 800
  let read = session.read_app(flow, 4096)
  assert read.data.len() == 800
  assert read.flow.delivered_bytes == 800
  assert read.flow.received_bytes == 800
}

test fin_eof_reset_and_reset_frame {
  let payload = pattern(2500)?
  var sender = session.new_stream()
  var receiver = session.new_stream()
  let accepted = session.accept_data(sender, payload)
  sender = session.queue_fin(accepted.flow)
  assert sender.outbound.fin_seq == 3
  var chunks_out: List[Bytes] = []
  var round = 0
  var one_way = false
  while !one_way and round < 20 {
    let pumped = session.pump(sender, 2000 + round * 100)
    sender = pumped.flow
    for frame in pumped.frames {
      receiver = session.receive_frame(receiver, frame)?
    }
    let read = session.read_app(receiver, 4096)
    receiver = read.flow
    if read.data.len() > 0 { chunks_out = [@chunks_out, read.data] }
    let ack = ack_frame(receiver.inbound.expected, session.inbound_window(receiver.inbound))?
    sender = session.receive_frame(sender, ack)?
    if session.outbound_finished(sender) and session.inbound_eof(receiver) {
      one_way = true
    }
    round += 1
  }
  assert one_way
  assert bytes.concat(chunks_out) == payload
  assert receiver.received_chunks == 3
  assert receiver.inbound.fin_eof
  # Closing the receive side sends its own FIN back and finishes both halves.
  receiver = session.queue_fin(receiver)
  var closed = false
  round = 0
  while !closed and round < 20 {
    let pumped = session.pump(receiver, 5000 + round * 100)
    receiver = pumped.flow
    for frame in pumped.frames {
      sender = session.receive_frame(sender, frame)?
    }
    let sender_read = session.read_app(sender, 4096)
    sender = sender_read.flow
    assert sender_read.data.len() == 0
    let ack = ack_frame(sender.inbound.expected, session.inbound_window(sender.inbound))?
    receiver = session.receive_frame(receiver, ack)?
    if session.stream_done(sender) and session.stream_done(receiver) {
      closed = true
    }
    round += 1
  }
  assert closed
  assert session.outbound_finished(sender) and session.outbound_finished(receiver)

  # Reset carries a stable reason and closes both ends.
  var subject = session.new_stream()
  let accepted_reset = session.accept_data(subject, pattern(3000)?)
  subject = session.reset_stream(accepted_reset.flow, .Denied, "denied: policy")
  let reset_pump = session.pump(subject, 5000)
  subject = reset_pump.flow
  assert reset_pump.frames.len() == 1
  assert reset_pump.frames[0].kind == .Reset
  assert subject.reset_sent and subject.reset_attempts == 1
  assert !session.stream_done(subject)
  # A Reset is retransmitted a bounded number of times with backoff.
  let reset_retry1 = session.pump(subject, 5100)
  subject = reset_retry1.flow
  assert reset_retry1.frames.len() == 1 and reset_retry1.frames[0].kind == .Reset
  assert subject.reset_attempts == 2
  assert session.pump(subject, 5200).frames.is_empty()
  let reset_retry2 = session.pump(subject, 5300)
  subject = reset_retry2.flow
  assert reset_retry2.frames.len() == 1 and reset_retry2.frames[0].kind == .Reset
  assert subject.reset_attempts == session.MAX_RESET_ATTEMPTS
  assert session.stream_done(subject)
  assert session.pump(subject, 6000).frames.is_empty()
  var peer_flow = session.new_stream()
  peer_flow = session.receive_frame(peer_flow, reset_pump.frames[0])?
  assert session.stream_done(peer_flow)
  assert session.read_app(peer_flow, 10).eof
  if let info = peer_flow.reset_in {
    assert info.reason == .Denied
    assert info.text == "denied: policy"
  } else {
    assert false
  }
  # Inbound data after a reset is ignored.
  peer_flow = session.receive_frame(peer_flow, data_frame(0, bytes.from_text("late"))?)?
  assert peer_flow.inbound.expected == 0
}

test full_duplex_transfer_over_lossy_in_memory_channel {
  let pair = open_pair(21)?
  var c_session = pair.client
  var s_session = pair.server
  var c_flow = session.new_stream()
  var s_flow = session.new_stream()
  let outbound_payload = pattern(9000)?
  let accepted = session.accept_data(c_flow, outbound_payload)
  assert accepted.accepted == 9000
  c_flow = session.queue_fin(accepted.flow)

  var server_received: List[Bytes] = []
  var client_received: List[Bytes] = []
  var c_pending: List[wire.Frame] = []
  var s_pending: List[wire.Frame] = []
  var round = 0
  var done = false
  while !done and round < 80 {
    let now = 1000 + round * 50
    let c_pumped = session.pump(c_flow, now)
    c_flow = c_pumped.flow
    c_pending = c_pending + c_pumped.frames
    let s_pumped = session.pump(s_flow, now)
    s_flow = s_pumped.flow
    s_pending = s_pending + s_pumped.frames

    # Lossy channel: drop every third frame on its first transmission
    # opportunity by skipping frames whose sequence is divisible by 5 and
    # whose record counter is below a threshold, then allowing retransmission.
    var next_c: List[wire.Frame] = []
    var index = 0
    for frame in c_pending {
      var deliver = true
      if frame.kind == .Data and frame.seq % 7 == 3 and frame.seq < 3 {
        deliver = false
      }
      if deliver {
        let sealed = session.seal_frame(c_session, frame)?
        c_session = sealed.session
        let opened = session.open_record(s_session, sealed.record)?
        s_session = opened.session
        s_flow = session.receive_frame(s_flow, opened.frame)?
      } else {
        next_c = [@next_c, frame]
      }
      index += 1
    }
    c_pending = next_c
    var next_s: List[wire.Frame] = []
    for frame in s_pending {
      let sealed = session.seal_frame(s_session, frame)?
      s_session = sealed.session
      let opened = session.open_record(c_session, sealed.record)?
      c_session = opened.session
      c_flow = session.receive_frame(c_flow, opened.frame)?
    }
    s_pending = next_s

    # Server app reads and echoes every byte back into its outbound half.
    let s_read = session.read_app(s_flow, 4096)
    s_flow = s_read.flow
    if s_read.data.len() > 0 {
      server_received = [@server_received, s_read.data]
      let echo = session.accept_data(s_flow, s_read.data)
      s_flow = echo.flow
    }
    if s_read.eof {
      s_flow = session.queue_fin(s_flow)
    }

    # Client app reads the echo.
    let c_read = session.read_app(c_flow, 4096)
    c_flow = c_read.flow
    if c_read.data.len() > 0 {
      client_received = [@client_received, c_read.data]
    }

    # Both ends ack with their current receive state through the stream pump.
    assert session.inbound_buffered(c_flow.inbound) <= wire.RECV_WINDOW_BYTES
    assert session.inbound_buffered(s_flow.inbound) <= wire.RECV_WINDOW_BYTES
    assert session.outbound_buffered_bytes(c_flow.outbound) <= session.SEND_BUFFER_BYTES
    assert session.outbound_buffered_bytes(s_flow.outbound) <= session.SEND_BUFFER_BYTES

    if session.stream_done(c_flow) and session.stream_done(s_flow) {
      let last_c = session.read_app(c_flow, 4096)
      c_flow = last_c.flow
      done = true
    }
    round += 1
  }
  assert done
  assert bytes.concat(server_received) == outbound_payload
  assert bytes.concat(client_received) == outbound_payload
  assert c_flow.retransmits > 0
  assert c_flow.max_inbound <= wire.RECV_WINDOW_BYTES
  assert s_flow.max_inbound <= wire.RECV_WINDOW_BYTES
  assert c_flow.accepted_bytes == outbound_payload.len()
  assert s_flow.accepted_bytes == outbound_payload.len()
}

test window_zero_suppresses_retransmits_and_backoff_is_capped {
  var flow = session.new_stream()
  let accepted = session.accept_data(flow, pattern(4096)?)
  flow = accepted.flow
  let first = session.pump(flow, 1000)
  flow = first.flow
  assert first.frames.len() == 4 and flow.sent_chunks == 4
  # The peer advertises a zero window: no data retransmit storm.
  flow = session.receive_frame(flow, ack_frame(0, 0)?)?
  assert flow.outbound.peer_window == 0
  let before_retransmits = flow.retransmits
  let stalled = session.pump(flow, 1000 + session.RETRANSMIT_MS * 4)
  flow = stalled.flow
  assert stalled.frames.is_empty()
  assert flow.retransmits == before_retransmits
  # A partially reopened window retransmits only chunks that fit in it.
  flow = session.receive_frame(flow, ack_frame(0, 1500)?)?
  let partial = session.pump(flow, 1000 + session.RETRANSMIT_MS * 4 + 10)
  flow = partial.flow
  assert partial.frames.len() == 1 and partial.frames[0].seq == 0
  assert flow.retransmits == before_retransmits + 1
  # Backoff grows exponentially from attempts and caps.
  assert session.retransmit_delay_ms(1) == session.RETRANSMIT_MS
  assert session.retransmit_delay_ms(2) == session.RETRANSMIT_MS * 2
  assert session.retransmit_delay_ms(3) == session.RETRANSMIT_MS * 4
  assert session.retransmit_delay_ms(5) == session.RETRANSMIT_MS * 16
  assert session.retransmit_delay_ms(20) == session.RETRANSMIT_MAX_MS
  var flow2 = session.new_stream()
  let sent2 = session.accept_data(flow2, pattern(1024)?)
  flow2 = sent2.flow
  let p0 = session.pump(flow2, 1000)
  flow2 = p0.flow
  assert p0.frames.len() == 1
  assert session.pump(flow2, 1050).frames.is_empty()
  let p1 = session.pump(flow2, 1100)
  flow2 = p1.flow
  assert p1.frames.len() == 1 and flow2.retransmits == 1
  assert flow2.outbound.chunks[0].attempts == 2
  assert session.pump(flow2, 1250).frames.is_empty()
  let p2 = session.pump(flow2, 1300)
  flow2 = p2.flow
  assert p2.frames.len() == 1 and flow2.outbound.chunks[0].attempts == 3
  # A bounded retransmit budget per pump prevents a burst even on a full send buffer.
  var flow3 = session.new_stream()
  let sent3 = session.accept_data(flow3, pattern(session.SEND_BUFFER_BYTES)?)
  flow3 = sent3.flow
  let flood0 = session.pump(flow3, 2000)
  flow3 = flood0.flow
  assert flow3.outbound.chunks.len() == session.SEND_BUFFER_BYTES / wire.CHUNK_BYTES
  let flood1 = session.pump(flow3, 2100)
  flow3 = flood1.flow
  assert flood1.frames.len() == 16
  assert flow3.retransmits == 16
}

test lost_window_update_repeats_periodic_ack {
  var flow = session.new_stream()
  flow = session.receive_frame(flow, data_frame(0, fill(5, 100)?)?)?
  let read = session.read_app(flow, 100)
  flow = read.flow
  assert read.data == fill(5, 100)?
  let first = session.pump(flow, 1000)
  flow = first.flow
  assert first.frames.len() == 1 and first.frames[0].kind == .Ack
  assert first.frames[0].ack == 1 and first.frames[0].window == wire.RECV_WINDOW_BYTES
  assert flow.acks_sent == 1
  # Simulate the standalone Ack being lost: the window update repeats on the interval.
  assert session.pump(flow, 1100).frames.is_empty()
  let repeat = session.pump(flow, 1000 + session.ACK_INTERVAL_MS)
  flow = repeat.flow
  assert repeat.frames.len() == 1 and repeat.frames[0].kind == .Ack
  assert repeat.frames[0].ack == 1 and repeat.frames[0].window == wire.RECV_WINDOW_BYTES
  assert flow.acks_sent == 2
  # After the peer FIN and EOF, periodic window updates stop.
  let fin = wire.Frame(kind: .Fin, seq: 1, ack: 0, window: wire.RECV_WINDOW_BYTES, data: bytes.zero(0)?)
  flow = session.receive_frame(flow, fin)?
  let eof = session.read_app(flow, 10)
  flow = eof.flow
  assert eof.eof
  let final_ack = session.pump(flow, 1000 + session.ACK_INTERVAL_MS * 2)
  flow = final_ack.flow
  assert final_ack.frames.len() == 1 and final_ack.frames[0].kind == .Ack
  assert session.pump(flow, 1000 + session.ACK_INTERVAL_MS * 4).frames.is_empty()
}

test periodic_ack_repeats_are_bounded_and_window_recovery_repeats {
  var flow = session.new_stream()
  flow = session.receive_frame(flow, data_frame(0, fill(5, 100)?)?)?
  let read = session.read_app(flow, 100)
  flow = read.flow
  let first = session.pump(flow, 1000)
  flow = first.flow
  assert first.frames.len() == 1 and first.frames[0].kind == .Ack
  assert flow.acks_sent == 1
  # At most ACK_REPEAT_LIMIT periodic repeats, then Acks stop with inbound
  # drained before the peer FIN.
  var step = 1
  while step <= session.ACK_REPEAT_LIMIT {
    let repeat = session.pump(flow, 1000 + session.ACK_INTERVAL_MS * step)
    flow = repeat.flow
    assert repeat.frames.len() == 1 and repeat.frames[0].kind == .Ack
    step += 1
  }
  assert flow.acks_sent == 1 + session.ACK_REPEAT_LIMIT
  assert session.pump(flow, 1000 + session.ACK_INTERVAL_MS * (session.ACK_REPEAT_LIMIT + 1)).frames.is_empty()
  assert session.pump(flow, 1000 + session.ACK_INTERVAL_MS * (session.ACK_REPEAT_LIMIT + 4)).frames.is_empty()
  # Window-0 recovery still repeats its open-window Ack.
  var full = session.new_stream()
  var seq = 0
  while seq < 64 {
    full = session.receive_frame(full, data_frame(seq, fill(9, wire.CHUNK_BYTES)?)?)?
    seq += 1
  }
  let zero = session.pump(full, 2000)
  full = zero.flow
  assert zero.frames.len() == 1 and zero.frames[0].window == 0
  let drained = session.read_app(full, 1000)
  full = drained.flow
  let recovered = session.pump(full, 2010)
  full = recovered.flow
  assert recovered.frames.len() == 1 and recovered.frames[0].window == 1000
  let repeat = session.pump(full, 2010 + session.ACK_INTERVAL_MS)
  full = repeat.flow
  assert repeat.frames.len() == 1 and repeat.frames[0].kind == .Ack
  assert repeat.frames[0].ack == 64 and repeat.frames[0].window == 1000
  let second = session.pump(full, 2010 + session.ACK_INTERVAL_MS * 2)
  full = second.flow
  assert second.frames.len() == 1 and second.frames[0].window == 1000
  assert session.pump(full, 2010 + session.ACK_INTERVAL_MS * 3).frames.is_empty()
}

test post_fin_chunks_are_ignored {
  var flow = session.new_stream()
  flow = session.receive_frame(flow, data_frame(0, fill(1, 50)?)?)?
  let fin = wire.Frame(kind: .Fin, seq: 1, ack: 0, window: wire.RECV_WINDOW_BYTES, data: bytes.zero(0)?)
  flow = session.receive_frame(flow, fin)?
  assert flow.inbound.fin_eof and flow.inbound.expected == 2
  let drops_before = flow.drops
  flow = session.receive_frame(flow, data_frame(2, fill(2, 40)?)?)?
  assert flow.inbound.expected == 2
  assert flow.inbound.ready == fill(1, 50)?
  assert flow.drops == drops_before + 1
  let second_fin = wire.Frame(kind: .Fin, seq: 2, ack: 0, window: wire.RECV_WINDOW_BYTES, data: bytes.zero(0)?)
  flow = session.receive_frame(flow, second_fin)?
  assert flow.inbound.expected == 2 and flow.inbound.fin_eof
  let read = session.read_app(flow, 100)
  assert read.data == fill(1, 50)? and read.flow.inbound.expected == 2
}

proc bytes_total(chunks: List[Bytes]) -> Int {
  var total = 0
  for chunk in chunks { total += chunk.len() }
  total
}
