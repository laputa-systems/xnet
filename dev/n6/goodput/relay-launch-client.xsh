use bytes
use contracts.relay
use contracts.wire
use relay.client
use relay.frames
use time

pure bind_kind() -> wire.RelayKind { .Bind }

let ca = fp"{args[0]}/ca.pem"
let key = bytes.from_ints([31 for _ in range(32)])?
let now_ms = time.now()
let alpha_grant = relay.issue_grant(key, "relay-a", "alpha", bytes.from_ints([1 for _ in range(relay.NONCE_BYTES)])?, now_ms, now_ms + 10000)?
let beta_grant = relay.issue_grant(key, "relay-a", "beta", bytes.from_ints([2 for _ in range(relay.NONCE_BYTES)])?, now_ms, now_ms + 10000)?
let duplicate_grant = relay.issue_grant(key, "relay-a", "alpha", bytes.from_ints([3 for _ in range(relay.NONCE_BYTES)])?, now_ms, now_ms + 10000)?
let alpha = client.connect_tls("127.0.0.1", 28753, "localhost", ca, 3s)?
let beta = client.connect_tls("127.0.0.1", 28753, "localhost", ca, 3s)?
let duplicate = client.connect_tls("127.0.0.1", 28753, "localhost", ca, 3s)?
assert client.bind(alpha, "alpha", alpha_grant, 3s)? == "alpha"
assert client.bind(beta, "beta", beta_grant, 3s)? == "beta"
client.send_frame(duplicate, bind_kind(), "alpha", null, duplicate_grant, 3s)
let rejected = client.recv_frame(duplicate, 3s)?
assert rejected.kind == .Rejected
assert frames.rejected_text(rejected)? == "relay bind rejected"
let _ = duplicate.close()?
let _ = time.sleep(50ms)?
client.send_payload(alpha, "alpha", "beta", bytes.from_text("still-owner"), 3s)
let got = client.recv_deliver(beta, 3s)?
assert got.from == "alpha" and got.to == "beta" and got.payload == bytes.from_text("still-owner")
let _ = alpha.close()?
let _ = beta.close()?
print "relay-client: authenticated=2 duplicate=rejected forwarded=still-owner"
