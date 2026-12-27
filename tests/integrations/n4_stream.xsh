##! Session stream frame and op payload codec tests.

use bytes
use integrations.n4.framing as strm

proc zero_sha() -> Bytes {
  bytes.zero(32) ?? bytes.zero(0)?
}

proc one_byte_tail(payload: Bytes) -> Bytes {
  bytes.concat([payload, bytes.from_ints([1])?])
}

test frame_round_trip_and_refusals {
  assert strm.MAX_FRAME_BYTES == 10 + 65536
  assert strm.MAX_FILE_BYTES == 60000
  assert strm.MAX_LIST_ENTRIES == 64
  let ping = strm.PingPayload(nonce: bytes.zero(32)?)
  let payload = strm.encode_ping(ping)?
  let frame = strm.encode_frame(.Ping, 42, payload)?
  let decoded = strm.decode_frame(frame)?
  assert decoded.op == .Ping
  assert decoded.request_id == 42
  assert decoded.payload == payload
  assert strm.encode_frame(.Ping, 4294967296, payload) is Err(_)
  assert strm.encode_frame(.Ping, 0, bytes.zero(strm.MAX_PAYLOAD_BYTES + 1)?) is Err(_)
  let wrong_version = bytes.concat([bytes.from_ints([2])?, frame.slice(1, frame.len() - 1)])
  assert strm.decode_frame(wrong_version) is Err(_)
  let unknown_op = bytes.concat([frame.slice(0, 1), bytes.from_ints([18])?, frame.slice(2, frame.len() - 2)])
  assert strm.decode_frame(unknown_op) is Err(_)
  assert strm.decode_frame(frame.slice(0, strm.HEADER_BYTES - 1)) is Err(_)
  assert strm.decode_frame(one_byte_tail(frame)) is Err(_)
  let declared = bytes.pack_be(1, 4)?
  let bad_length = bytes.concat([frame.slice(0, 6), declared, frame.slice(10, frame.len() - 10)])
  assert strm.decode_frame(bad_length) is Err(_)
  let oversized_header = bytes.concat([
    bytes.from_ints([1, 14])?, bytes.pack_be(1, 4)?,
    bytes.pack_be(strm.MAX_PAYLOAD_BYTES + 1, 4)?, bytes.zero(0)?,
  ])
  assert strm.decode_frame(oversized_header) is Err(_)
  assert strm.op_code(.PairRequest) == 1
  assert strm.op_code(.Failure) == 16
  assert strm.op_code(.ServerChallenge) == 17
  assert strm.op_of(16) == .Failure
  assert strm.op_of(17) == .ServerChallenge
  assert strm.op_of(0) == null
  let challenge_payload = strm.encode_server_challenge(bytes.zero(strm.CHALLENGE_BYTES)?)?
  let challenge_frame = strm.encode_frame(.ServerChallenge, 0, challenge_payload)?
  let challenge_decoded = strm.decode_frame(challenge_frame)?
  assert challenge_decoded.op == .ServerChallenge
  assert strm.decode_server_challenge(challenge_decoded.payload)?.challenge.len() == 16
  assert strm.encode_server_challenge(bytes.zero(15)?) is Err(_)
  assert strm.decode_server_challenge(bytes.zero(17)?) is Err(_)
  assert strm.error_code(.Unauthenticated) == 1
  assert strm.error_code(.Internal) == 11
  assert strm.error_of(11) == .Internal
  assert strm.error_of(12) == null
}

test pair_request_and_response_codecs {
  let blob = bytes.from_text("ticket-bytes")
  let signature = bytes.zero(64)?
  let request = strm.PairRequestPayload(kind: 1, blob:, now_ms: 1500, signature:)
  let payload = strm.encode_pair_request(request)?
  let decoded = strm.decode_pair_request(payload)?
  assert decoded.kind == 1 and decoded.blob == blob and decoded.now_ms == 1500
  assert decoded.signature == signature
  assert strm.encode_pair_request(strm.PairRequestPayload(kind: 3, blob:, now_ms: 1500, signature:)) is Err(_)
  assert strm.encode_pair_request(strm.PairRequestPayload(kind: 1, blob: bytes.zero(0)?, now_ms: 1500, signature:)) is Err(_)
  assert strm.encode_pair_request(strm.PairRequestPayload(kind: 1, blob: bytes.zero(strm.MAX_BLOB_BYTES + 1)?, now_ms: 1500, signature:)) is Err(_)
  assert strm.encode_pair_request(strm.PairRequestPayload(kind: 1, blob:, now_ms: 1500, signature: bytes.zero(63)?)) is Err(_)
  assert strm.decode_pair_request(one_byte_tail(payload)) is Err(_)
  assert strm.decode_pair_request(payload.slice(0, payload.len() - 1)) is Err(_)
  let response = strm.PairResponsePayload(token: blob, expires_ms: 400000)
  let encoded = strm.encode_pair_response(response)?
  let decoded_response = strm.decode_pair_response(encoded)?
  assert decoded_response.token == blob and decoded_response.expires_ms == 400000
  assert strm.encode_pair_response(strm.PairResponsePayload(token: bytes.zero(0)?, expires_ms: 1)) is Err(_)
  assert strm.decode_pair_response(one_byte_tail(encoded)) is Err(_)
}

test session_payload_codecs {
  let sessions = strm.SessionListResponse(sessions: [
    strm.SessionSummary(id: "sess-b", phase: 2, command: "script"),
    strm.SessionSummary(id: "sess-a", phase: 1, command: "script"),
  ])
  let encoded = strm.encode_session_list_response(sessions)?
  let decoded = strm.decode_session_list_response(encoded)?
  assert decoded.sessions.len() == 2
  assert decoded.sessions[0].id == "sess-a"
  assert decoded.sessions[1].id == "sess-b"
  assert decoded.sessions[0].phase == 1
  var many: List[strm.SessionSummary] = []
  for index in range(65) {
    many += [strm.SessionSummary(id: f"sess-{index}", phase: 2, command: "script")]
  }
  assert strm.encode_session_list_response(strm.SessionListResponse(sessions: many)) is Err(_)
  assert strm.encode_session_list_response(strm.SessionListResponse(sessions: [
    strm.SessionSummary(id: "sess-a", phase: 9, command: "script"),
  ])) is Err(_)

  let attach_payload = strm.encode_session_attach_request(strm.SessionAttachRequest(id: "sess-a"))?
  assert strm.decode_session_attach_request(attach_payload)?.id == "sess-a"
  let attach_response = strm.encode_session_attach_response(strm.SessionAttachResponse(id: "sess-a", phase: 2, last_seq: 7))?
  let attach_decoded = strm.decode_session_attach_response(attach_response)?
  assert attach_decoded.id == "sess-a" and attach_decoded.phase == 2 and attach_decoded.last_seq == 7
  assert strm.decode_session_attach_response(one_byte_tail(attach_response)) is Err(_)
  assert strm.encode_session_attach_response(strm.SessionAttachResponse(id: "sess-a", phase: 0, last_seq: 1)) is Err(_)

  let detach_payload = strm.encode_session_detach_request(strm.SessionDetachRequest(id: "sess-a"))?
  assert strm.decode_session_detach_request(detach_payload)?.id == "sess-a"
  let detach_response = strm.encode_session_detach_response(strm.SessionDetachResponse(id: "sess-a", phase: 3))?
  assert strm.decode_session_detach_response(detach_response)?.phase == 3

  let resume_request = strm.encode_session_resume_request(strm.SessionResumeRequest(id: "sess-a", from_seq: 4))?
  let decoded_request = strm.decode_session_resume_request(resume_request)?
  assert decoded_request.id == "sess-a" and decoded_request.from_seq == 4
  let resume_response = strm.encode_session_resume_response(strm.SessionResumeResponse(
    id: "sess-a", phase: 2, next_seq: 6,
    pending: [strm.PendingFrame(seq: 1, op: 8, request_id: 3, payload: bytes.from_text("x"))],
  ))?
  let decoded_resume = strm.decode_session_resume_response(resume_response)?
  assert decoded_resume.next_seq == 6
  assert decoded_resume.pending.len() == 1 and decoded_resume.pending[0].seq == 1
  assert decoded_resume.pending[0].op == 8 and decoded_resume.pending[0].request_id == 3
  assert decoded_resume.pending[0].payload == bytes.from_text("x")
  assert strm.decode_session_resume_response(one_byte_tail(resume_response)) is Err(_)
  let bad_op = strm.encode_session_resume_response(strm.SessionResumeResponse(
    id: "sess-a", phase: 2, next_seq: 1,
    pending: [strm.PendingFrame(seq: 1, op: 0, request_id: 1, payload: bytes.zero(0)?)],
  ))
  assert bad_op is Err(_)
  var pending: List[strm.PendingFrame] = []
  for index in range(strm.MAX_PENDING_FRAMES + 1) {
    pending += [strm.PendingFrame(seq: index, op: 8, request_id: index, payload: bytes.zero(0)?)]
  }
  assert strm.encode_session_resume_response(strm.SessionResumeResponse(
    id: "sess-a", phase: 2, next_seq: 1, pending: pending,
  )) is Err(_)
}

test file_payload_codecs {
  let list_request = strm.encode_file_list_request(strm.FileListRequest(path: ""))?
  assert strm.decode_file_list_request(list_request)?.path == ""
  let list_response = strm.encode_file_list_response(strm.FileListResponse(entries: [
    strm.FileEntry(name: "b.txt", size: 2),
    strm.FileEntry(name: "a.txt", size: 1),
  ]))?
  let decoded_list = strm.decode_file_list_response(list_response)?
  assert decoded_list.entries.len() == 2
  assert decoded_list.entries[0].name == "a.txt" and decoded_list.entries[0].size == 1
  assert decoded_list.entries[1].name == "b.txt"
  assert strm.decode_file_list_response(one_byte_tail(list_response)) is Err(_)
  var entries: List[strm.FileEntry] = []
  for index in range(strm.MAX_LIST_ENTRIES) {
    entries += [strm.FileEntry(name: f"f{index}", size: 0)]
  }
  assert strm.encode_file_list_response(strm.FileListResponse(entries: entries)) is Ok(_)
  entries += [strm.FileEntry(name: "overflow", size: 0)]
  assert strm.encode_file_list_response(strm.FileListResponse(entries: entries)) is Err(_)

  let get_request = strm.encode_file_get_request(strm.FileGetRequest(path: "a.txt"))?
  assert strm.decode_file_get_request(get_request)?.path == "a.txt"
  assert strm.encode_file_get_request(strm.FileGetRequest(path: "")) is Err(_)
  let data = bytes.from_text("hello")
  let sha = bytes.zero(32)?
  let get_response = strm.encode_file_get_response(strm.FileGetResponse(sha256: sha, data:))? 
  let decoded_get = strm.decode_file_get_response(get_response)?
  assert decoded_get.sha256 == sha and decoded_get.data == data
  assert strm.decode_file_get_response(one_byte_tail(get_response)) is Err(_)
  assert strm.encode_file_get_response(strm.FileGetResponse(sha256: bytes.zero(31)?, data:)) is Err(_)
  assert strm.encode_file_get_response(strm.FileGetResponse(sha256: sha, data: bytes.zero(strm.MAX_FILE_BYTES)?)) is Ok(_)
  assert strm.encode_file_get_response(strm.FileGetResponse(sha256: sha, data: bytes.zero(strm.MAX_FILE_BYTES + 1)?)) is Err(_)
  assert strm.encode_file_put_request(strm.FilePutRequest(path: "a.txt", sha256: sha, data: bytes.zero(strm.MAX_FILE_BYTES)?)) is Ok(_)
  assert strm.encode_file_put_request(strm.FilePutRequest(path: "a.txt", sha256: sha, data: bytes.zero(strm.MAX_FILE_BYTES + 1)?)) is Err(_)

  let put_request = strm.encode_file_put_request(strm.FilePutRequest(path: "a.txt", sha256: sha, data:))?
  let decoded_put = strm.decode_file_put_request(put_request)?
  assert decoded_put.path == "a.txt" and decoded_put.data == data and decoded_put.sha256 == sha
  assert strm.decode_file_put_request(one_byte_tail(put_request)) is Err(_)
  assert strm.encode_file_put_request(strm.FilePutRequest(path: "", sha256: sha, data:)) is Err(_)
  assert strm.encode_file_put_request(strm.FilePutRequest(path: "a", sha256: bytes.zero(33)?, data:)) is Err(_)
  let put_response = strm.encode_file_put_response(strm.FilePutResponse(sha256: sha))?
  assert strm.decode_file_put_response(put_response)?.sha256 == sha
  assert strm.decode_file_put_response(bytes.zero(31)?) is Err(_)
}

test terminal_payload_codecs {
  let term = "term-sess-a"
  let attach_request = strm.encode_terminal_attach_request(strm.TerminalAttachRequest(id: "sess-a"))?
  assert strm.decode_terminal_attach_request(attach_request)?.id == "sess-a"
  let attach_response = strm.encode_terminal_attach_response(strm.TerminalAttachResponse(term:, next_seq: 3))?
  let decoded_attach = strm.decode_terminal_attach_response(attach_response)?
  assert decoded_attach.term == term and decoded_attach.next_seq == 3
  assert strm.decode_terminal_attach_response(one_byte_tail(attach_response)) is Err(_)

  let input = bytes.from_text("hello\n")
  let input_request = strm.encode_terminal_input_request(strm.TerminalInputRequest(term:, input:))?
  let decoded_input = strm.decode_terminal_input_request(input_request)?
  assert decoded_input.term == term and decoded_input.input == input
  assert strm.encode_terminal_input_request(strm.TerminalInputRequest(
    term:, input: bytes.zero(strm.MAX_TERMINAL_INPUT_BYTES + 1)?,
  )) is Err(_)
  let input_response = strm.encode_terminal_input_response(strm.TerminalInputResponse(acked_seq: 4))?
  assert strm.decode_terminal_input_response(input_response)?.acked_seq == 4
  assert strm.decode_terminal_input_response(bytes.zero(3)?) is Err(_)

  let resize = strm.TerminalResizePayload(term:, rows: 24, cols: 80)
  let resize_payload = strm.encode_terminal_resize(resize)?
  let decoded_resize = strm.decode_terminal_resize(resize_payload)?
  assert decoded_resize.term == term and decoded_resize.rows == 24 and decoded_resize.cols == 80
  assert strm.encode_terminal_resize(strm.TerminalResizePayload(term:, rows: 0, cols: 80)) is Err(_)
  assert strm.encode_terminal_resize(strm.TerminalResizePayload(term:, rows: 24, cols: 0)) is Err(_)

  let output_request = strm.encode_terminal_output_request(strm.TerminalOutputRequest(term:, from_seq: 2))?
  let decoded_output_request = strm.decode_terminal_output_request(output_request)?
  assert decoded_output_request.term == term and decoded_output_request.from_seq == 2
  let output_response = strm.encode_terminal_output_response(strm.TerminalOutputResponse(
    next_seq: 5, chunks: [bytes.from_text("one"), bytes.from_text("two")],
  ))?
  let decoded_output = strm.decode_terminal_output_response(output_response)?
  assert decoded_output.next_seq == 5 and decoded_output.chunks.len() == 2
  assert decoded_output.chunks[0] == bytes.from_text("one")
  assert strm.decode_terminal_output_response(one_byte_tail(output_response)) is Err(_)
  var chunks: List[Bytes] = []
  for index in range(strm.MAX_OUTPUT_CHUNKS + 1) {
    chunks += [bytes.from_text("x")]
  }
  assert strm.encode_terminal_output_response(strm.TerminalOutputResponse(next_seq: 1, chunks:)) is Err(_)
  assert strm.encode_terminal_output_response(strm.TerminalOutputResponse(
    next_seq: 1, chunks: [bytes.zero(strm.MAX_TERMINAL_OUTPUT_BYTES + 1)?],
  )) is Err(_)

  let detach_request = strm.encode_terminal_detach_request(strm.TerminalDetachRequest(term:))?
  assert strm.decode_terminal_detach_request(detach_request)?.term == term
  let detach_response = strm.encode_terminal_detach_response(strm.TerminalDetachResponse(term:, next_seq: 5))?
  let decoded_detach = strm.decode_terminal_detach_response(detach_response)?
  assert decoded_detach.term == term and decoded_detach.next_seq == 5
  assert strm.decode_terminal_detach_request(one_byte_tail(detach_request)) is Err(_)
}

test ping_bye_and_error_codecs {
  let nonce = bytes.zero(32)?
  let ping_payload = strm.encode_ping(strm.PingPayload(nonce:))?
  assert strm.decode_ping(ping_payload)?.nonce == nonce
  assert strm.encode_ping(strm.PingPayload(nonce: bytes.zero(31)?)) is Err(_)
  assert strm.decode_ping(bytes.zero(31)?) is Err(_)

  let bye = strm.encode_bye_request(strm.ByeRequest(reason: 3))?
  assert strm.decode_bye_request(bye)?.reason == 3
  assert strm.encode_bye_request(strm.ByeRequest(reason: 256)) is Err(_)
  assert strm.decode_bye_request(bytes.zero(0)?) is Err(_)
  assert strm.decode_bye_response(strm.encode_bye_response()?) is Ok(_)
  assert strm.decode_bye_response(bytes.from_ints([0])?) is Err(_)

  for code in range(1, 12) {
    let payload = strm.encode_error(strm.ErrorPayload(code:, text: f"error-{code}"))?
    let decoded = strm.decode_error(payload)?
    assert decoded.code == code and decoded.text == f"error-{code}"
    assert strm.decode_error(one_byte_tail(payload)) is Err(_)
  }
  assert strm.encode_error(strm.ErrorPayload(code: 0, text: "x")) is Err(_)
  assert strm.encode_error(strm.ErrorPayload(code: 12, text: "x")) is Err(_)
  assert strm.encode_error(strm.ErrorPayload(code: 5, text: "x".repeat(256)?)) is Err(_)
  assert strm.decode_error(bytes.concat([bytes.from_ints([0])?, bytes.pack_be(0, 2)?])) is Err(_)
  let encoded_code = strm.encode_error_code(.Forbidden, text: "scope")?
  let decoded_code = strm.decode_error(encoded_code)?
  assert decoded_code.code == 2 and decoded_code.text == "scope"
  assert strm.error_text(.ContinuationDoubt) == "continuation-doubt"
}

test invalid_utf8_and_malformed_text_fields_are_refused {
  let bad_name = bytes.concat([bytes.pack_be(1, 2)?, bytes.from_ints([255])?])
  assert strm.decode_session_attach_request(bad_name) is Err(_)
  let empty_name = bytes.concat([bytes.pack_be(0, 2)?])
  assert strm.decode_session_attach_request(empty_name) is Err(_)
  let too_long = bytes.concat([bytes.pack_be(257, 2)?, bytes.zero(257)?])
  assert strm.decode_file_list_request(too_long) is Err(_)
  let phase_bad = bytes.concat([
    strm.encode_session_detach_request(strm.SessionDetachRequest(id: "sess-a"))?,
    bytes.from_ints([0])?,
  ])
  assert strm.decode_session_detach_response(phase_bad) is Err(_)
}
