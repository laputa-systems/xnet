##! WireGuard packet classification, indices, lengths and bounds.

use bytes
use contracts.packet as pkt

proc frame(message_type: Int, total: Int) -> Result[Bytes] {
  Ok(bytes.concat([bytes.from_ints([message_type, 0, 0, 0])?, bytes.zero(total - 4)?]))
}

test handshake_lengths_are_exact {
  assert pkt.classify(frame(1, pkt.HANDSHAKE_INIT_BYTES)?)? == .HandshakeInit
  assert pkt.classify(frame(2, pkt.HANDSHAKE_RESPONSE_BYTES)?)? == .HandshakeResponse
  assert pkt.classify(frame(3, pkt.COOKIE_REPLY_BYTES)?)? == .CookieReply
  assert pkt.classify(frame(1, pkt.HANDSHAKE_INIT_BYTES - 1)?) is Err(_)
  assert pkt.classify(frame(1, pkt.HANDSHAKE_INIT_BYTES + 1)?) is Err(_)
  assert pkt.classify(frame(2, pkt.HANDSHAKE_RESPONSE_BYTES + 1)?) is Err(_)
  assert pkt.classify(frame(3, pkt.COOKIE_REPLY_BYTES + 1)?) is Err(_)
}

test transport_data_bounds_and_block_alignment {
  assert pkt.classify(frame(4, pkt.TRANSPORT_MIN_BYTES)?)? == .TransportData
  assert pkt.classify(frame(4, pkt.TRANSPORT_MIN_BYTES + 16)?)? == .TransportData
  assert pkt.classify(frame(4, pkt.TRANSPORT_MIN_BYTES - 1)?) is Err(_)
  assert pkt.classify(frame(4, pkt.TRANSPORT_MIN_BYTES + 1)?) is Err(_)
  assert pkt.classify(frame(4, pkt.PACKET_MAX_BYTES)?)? == .TransportData
  assert pkt.classify(frame(4, pkt.PACKET_MAX_BYTES + 1)?) is Err(_)
  assert pkt.handshake(.HandshakeInit) and !pkt.handshake(.TransportData)
}

test malformed_headers_are_refused {
  assert pkt.classify(bytes.from_ints([1, 0, 1])?) is Err(_)
  let reserved = bytes.concat([bytes.from_ints([1])?, bytes.from_ints([0, 0, 1])?, bytes.zero(pkt.HANDSHAKE_INIT_BYTES - 4)?])
  assert pkt.classify(reserved) is Err(_)
  assert pkt.classify(frame(5, 40)?) is Err(_)
  assert pkt.classify(frame(0, 40)?) is Err(_)
}

test indices_and_counter_offsets {
  let init = bytes.concat([bytes.from_ints([1, 0, 0, 0])?, bytes.pack_le(287454020, 4)?, bytes.zero(pkt.HANDSHAKE_INIT_BYTES - 8)?])
  let init_indexes = pkt.indexes(init)?
  assert init_indexes.sender == 287454020
  assert init_indexes.receiver == null
  let response = bytes.concat([
    bytes.from_ints([2, 0, 0, 0])?, bytes.pack_le(7, 4)?, bytes.pack_le(9, 4)?,
    bytes.zero(pkt.HANDSHAKE_RESPONSE_BYTES - 12)?,
  ])
  let response_indexes = pkt.indexes(response)?
  assert response_indexes.sender == 7 and response_indexes.receiver == 9
  let cookie = bytes.concat([bytes.from_ints([3, 0, 0, 0])?, bytes.pack_le(11, 4)?, bytes.zero(pkt.COOKIE_REPLY_BYTES - 8)?])
  assert pkt.indexes(cookie)?.receiver == 11
  let data = bytes.concat([bytes.from_ints([4, 0, 0, 0])?, bytes.pack_le(13, 4)?, bytes.pack_le(99, 8)?, bytes.zero(16)?])
  assert pkt.indexes(data)?.receiver == 13
  assert pkt.counter(data)? == 99
  assert pkt.counter(init) is Err(_)
  let negative = bytes.concat([bytes.from_ints([4, 0, 0, 0])?, bytes.pack_le(13, 4)?, bytes.from_ints([0, 0, 0, 0, 0, 0, 0, 128])?, bytes.zero(16)?])
  assert pkt.counter(negative) is Err(_)
}
