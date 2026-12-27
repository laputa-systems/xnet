##! Dev helper: one XSH relay client exchanging opaque markers over TLS.
##! Usage: xsh relay_echo.xsh ROLE HOST PORT SERVER_NAME CA GRANT_KEY MARKER READY_FILE
##! ROLE is alpha or beta; ready_file may be "-" for alpha.

use bytes
use contracts.identity as id
use contracts.relay as relay
use random
use relay.client as client
use time

if args.len() != 8 {
  eprint "usage: xsh relay_echo.xsh ROLE HOST PORT SERVER_NAME CA GRANT_KEY MARKER READY_FILE"
  exit 2
}
let role = args[0]
let host = args[1]
let port = args[2].parse_int() ?? -1
let server_name = args[3]
let ca = args[4]
let key = id.key_from_text(args[5])?
let marker = args[6]
let ready_file = args[7]
if (role != "alpha" and role != "beta") or port < 1 or port > 65535 { exit 2 }
let peer = if role == "alpha" { "beta" } else { "alpha" }
let conn = client.connect_tls(host, port, server_name, fp"{ca}", 8s)?
defer { let _ = conn.close() }
let now_ms = time.now()
let token = relay.issue_grant(key, "relay-a", role, random.secure_bytes(relay.NONCE_BYTES)?, now_ms, now_ms + 600000)?
assert client.bind(conn, role, token, 8s)? == role
let payloads = [
  bytes.concat([bytes.from_ints([1, 0, 0, 0])?, bytes.from_text(marker)]),
  bytes.concat([bytes.from_ints([4, 0, 0, 0])?, bytes.zero(12)?, bytes.from_text(marker)]),
]
if role == "beta" {
  fp"{ready_file}".write("ready")?
  for index in range(payloads.len()) {
    let got = client.recv_deliver(conn, 10s)?
    assert got.from == "alpha" and got.to == "beta" and got.payload == payloads[index]
    print f"PASS netns-relay alpha->beta frame={index} bytes={got.payload.len()} marker_roundtrip=yes"
  }
  for index in range(payloads.len()) {
    client.send_payload(conn, "beta", "alpha", payloads[index], 8s)?
    print f"PASS netns-relay beta->alpha frame={index} bytes={payloads[index].len()} marker_embedded=yes"
  }
} else {
  for index in range(payloads.len()) {
    client.send_payload(conn, "alpha", "beta", payloads[index], 8s)?
    print f"PASS netns-relay alpha->beta frame={index} bytes={payloads[index].len()} marker_embedded=yes"
  }
  for index in range(payloads.len()) {
    let got = client.recv_deliver(conn, 10s)?
    assert got.from == "beta" and got.to == "alpha" and got.payload == payloads[index]
    print f"PASS netns-relay beta->alpha frame={index} bytes={got.payload.len()} marker_roundtrip=yes"
  }
}
