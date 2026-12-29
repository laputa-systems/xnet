##! N6 SDK window-zero and retransmit backoff probe for container receipts.
##!
##! Prints one `window-probe ok ...` line and exits 0 when a peer advertising a
##! zero window suppresses data retransmits and the exponential backoff is
##! capped; exits 1 with `window-probe fail ...` otherwise.

use bytes
use sdk.session as session
use sdk.wire as wire

proc fill(count: Int) -> Result[Bytes] {
  bytes.from_ints([(index * 13 + 5) % 256 for index in range(count)])
}

let payload = fill(4096)?
var flow = session.new_stream()
let accepted = session.accept_data(flow, payload)
flow = accepted.flow
let first = session.pump(flow, 1000)
flow = first.flow
if first.frames.len() != 4 {
  eprint f"window-probe fail initial_frames={first.frames.len()}"
  exit 1
}
let ack0 = wire.Frame(kind: .Ack, seq: 0, ack: 0, window: 0, data: bytes.zero(0)?)
flow = session.receive_frame(flow, ack0)?
let stalled = session.pump(flow, 1400)
if !stalled.frames.is_empty() or flow.retransmits != 0 {
  eprint f"window-probe fail stalled_frames={stalled.frames.len()} retransmits={flow.retransmits}"
  exit 1
}
let d1 = session.retransmit_delay_ms(1)
let d2 = session.retransmit_delay_ms(2)
let d3 = session.retransmit_delay_ms(3)
let d4 = session.retransmit_delay_ms(4)
let d5 = session.retransmit_delay_ms(5)
let d20 = session.retransmit_delay_ms(20)
if d1 != 100 or d2 != 200 or d3 != 400 or d4 != 800 or d5 != 1600 or d20 != session.RETRANSMIT_MAX_MS {
  eprint f"window-probe fail delays={d1},{d2},{d3},{d4},{d5},{d20} cap={session.RETRANSMIT_MAX_MS}"
  exit 1
}
print f"window-probe ok retransmits=0 delays={d1},{d2},{d3},{d4},{d5} cap={d20} window_zero_frames=0"
