##! SDK transports: bounded relay outbox drops and relay CA pin enforcement
##! before any TLS connection.

use bytes
use contracts.error as xerr
use fs
use hash
use net
use sdk.state as state
use sdk.transport as transport

test relay_outbox_is_bounded_and_counts_drops {
  let listener = net.listen("127.0.0.1", 0)?
  let conn = net.connect("127.0.0.1", listener.port, timeout: 1s)?
  let accepted = listener.accept(timeout: 1s)?
  let link = transport.RelayLink(
    conn: conn, device: "alpha", rx: bytes.zero(0)?, outbox: bytes.zero(0)?,
    frames_rx: 0, frames_tx: 0, outbox_drops: 0, rejects: 0, closed: false,
  )
  let payload = bytes.from_ints([(index * 17 + 3) % 256 for index in range(1024)])?
  var current = link
  var sent = 0
  var full = false
  while !full {
    let queued = transport.relay_queue(current, "beta", payload)?
    current = queued.link
    if queued.accepted { sent += 1 } else { full = true }
  }
  assert sent > 0
  assert current.outbox_drops == 1
  assert current.frames_tx == sent
  assert current.outbox.len() <= transport.RELAY_OUTBOX_BYTES
  let full_size = current.outbox.len()
  let refused = transport.relay_queue(current, "beta", payload)?
  current = refused.link
  assert !refused.accepted
  assert current.outbox_drops == 2
  assert current.outbox.len() == full_size
  assert current.frames_tx == sent
  let closed = {...current, closed: true}
  let ignored = transport.relay_queue(closed, "beta", payload)?
  assert !ignored.accepted and ignored.link.outbox_drops == 2
  let _ = accepted.close()
  let _ = conn.close()
  let _ = listener.close()
}

test relay_connect_requires_matching_private_ca_pin {
  let root = fs.tempdir()?
  let dir = root.host_path()?
  let ca_file = f"{dir}/ca.pem"
  let other_ca = f"{dir}/other-ca.pem"
  let ca_path = fp"{ca_file}"
  let other_path = fp"{other_ca}"
  let ca_raw = bytes.from_text("relay-ca-one\n")
  ca_path.write(ca_raw, mode: 0o600)?
  ca_path.chmod(0o600)?
  other_path.write(bytes.from_text("other-ca\n"), mode: 0o600)?
  other_path.chmod(0o600)?
  let digest = hash.sha256(ca_raw).base64()
  let wrong_digest = hash.sha256(bytes.from_text("unrelated")).base64()
  let grant = bytes.from_text("relay-grant")
  let relay = state.RelayState(
    name: "relay-a", address: "127.0.0.1", port: 1, ca_file: ca_file,
    ca_sha256: digest, grant: grant,
  )
  # Correct pin passes validation and only then attempts the connection.
  match transport.relay_connect(relay, "alpha", ca_file) {
    Ok(_) => assert false
    Err(xerr.XnetError.Denied { .. }) => assert false
    Err(_) => ()
  }
  # Wrong CA path is refused before connecting.
  let wrong_path = state.RelayState(
    name: "relay-a", address: "127.0.0.1", port: 1, ca_file: other_ca,
    ca_sha256: digest, grant: grant,
  )
  assert transport.relay_connect(wrong_path, "alpha", ca_file) is Err(_)
  match transport.relay_connect(wrong_path, "alpha", ca_file) {
    Err(xerr.XnetError.Denied { .. }) => ()
    Err(_) => assert false
    Ok(_) => assert false
  }
  # Wrong CA digest is refused before connecting.
  let wrong_pin = state.RelayState(
    name: "relay-a", address: "127.0.0.1", port: 1, ca_file: ca_file,
    ca_sha256: wrong_digest, grant: grant,
  )
  match transport.relay_connect(wrong_pin, "alpha", ca_file) {
    Err(xerr.XnetError.Denied { .. }) => ()
    Err(_) => assert false
    Ok(_) => assert false
  }
  # Missing configured CA path and non-private CA file are refused.
  assert transport.relay_connect(relay, "alpha", null) is Err(_)
  ca_path.chmod(0o644)?
  assert transport.relay_connect(relay, "alpha", ca_file) is Err(_)
  ca_path.chmod(0o600)?
  let _ = root.close()
}
