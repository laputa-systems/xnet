##! Controller control-channel client: TLS pin, challenge signing, enrollment,
##! map sync and key rotation.
##!
##! The client verifies the pinned controller CA digest before connecting,
##! passes the CA bundle and pinned controller name to TLS, then signs each
##! fresh server challenge with the device control key through keytool. Every
##! controller refusal and network failure becomes a bounded XnetError.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id
use contracts.wire as wire
use control.keys as keys
use control.protocol as proto
use hash
use net
use random

const NET_TIMEOUT = 5s
const IO_TIMEOUT = 10s

## One connected session after the server Hello challenge.
export type Session = {conn: TcpConnection, challenge: Bytes}

## Map payload fields returned with a sync response.
export type Payloads = proto.Payloads

## Relay offer returned with a sync response.
export type RelayOffer = proto.RelayOffer

## One sync response as the node agent consumes it.
export type MapResponse = {update: ctl.Update?, payloads: Payloads, relay: RelayOffer?}

## Canonical challenge authentication bytes.
export pure auth_message(challenge: Bytes, nonce: Bytes, device: Str) -> Result[Bytes, Error] {
  proto.auth_message(challenge, nonce, device)
}

## Signs one message with the Ed25519 control seed through keytool.
export proc sign(
  keytool: Path,
  seed: Bytes,
  message: Bytes,
  tmp_dir: Path,
) -> Result[Bytes, Error] {
  let raw = id.key_bytes(seed)?
  keys.sign(keytool, raw.base64(), message, tmp_dir)
}

## Maps one controller refusal to a bounded XnetError with its reason text.
export pure refusal_error(refusal: proto.Refusal) -> Error {
  let text = refusal.text
  match refusal.reason {
    proto.Unauthenticated => xerr.XnetError.Denied(f"controller refused: unauthenticated: {text}")
    proto.Revoked => xerr.XnetError.Denied(f"controller refused: revoked: {text}")
    proto.Expired => xerr.XnetError.Denied(f"controller refused: expired: {text}")
    proto.Stale => xerr.XnetError.Stale(generation: 0, current: 0)
    proto.Malformed => xerr.XnetError.Invalid(f"controller refused malformed request: {text}")
    proto.Denied => xerr.XnetError.Denied(f"controller refused: {text}")
    proto.Internal => xerr.XnetError.Denied(f"controller internal error: {text}")
  }
}

## Connects, verifies the CA digest pin, completes TLS and reads the server Hello.
export proc connect(anchor: ctl.TrustAnchor, ca_file: Path) -> Result[Session, Error] {
  let checked = ctl.validate_trust_anchor(anchor)?
  let kind = ca_file.kind()?
  if kind != "file" {
    return Err(xerr.XnetError.Invalid(f"CA file {ca_file.display()} is not a regular file"))
  }
  let digest = hash.sha256(ca_file)?
  let raw = digest.base64().base64_decode()?
  if raw != checked.ca_sha256 {
    return Err(xerr.XnetError.Denied("controller CA file does not match the pinned trust anchor"))
  }
  let conn = match net.connect(checked.endpoint.address, checked.endpoint.port, timeout: NET_TIMEOUT) {
    Ok(connection) => connection,
    Err(failure) => {
      return Err(xerr.XnetError.Denied(f"controller connect failed: {failure.message}"))
    }
  }
  match conn.tls_connect(server_name: checked.controller, ca_certificate: ca_file, timeout: NET_TIMEOUT) {
    Ok(_) => ()
    Err(failure) => {
      let _ = conn.close()
      return Err(xerr.XnetError.Denied(f"controller TLS handshake failed: {failure.message}"))
    }
  }
  let reply = match proto.read_frame(conn, IO_TIMEOUT) {
    Ok(frame) => frame,
    Err(failure) => {
      let _ = conn.close()
      return Err(failure)
    }
  }
  if reply.kind != .Hello {
    let _ = conn.close()
    return Err(xerr.XnetError.Invalid("controller did not start with Hello"))
  }
  let challenge = match proto.decode_hello(reply.body) {
    Ok(found) => found,
    Err(failure) => {
      let _ = conn.close()
      return Err(failure)
    }
  }
  Ok(Session(conn:, challenge:))
}

proc request_session(
  session: Session,
  kind: wire.ControlKind,
  body: Bytes,
) -> Result[wire.ControlFrame, Error] {
  proto.send_frame(session.conn, kind, body, IO_TIMEOUT)?
  let reply = proto.read_frame(session.conn, IO_TIMEOUT)?
  if reply.kind == .Refused {
    let refusal = proto.decode_refused(reply.body)?
    return Err(refusal_error(refusal))
  }
  Ok(reply)
}

proc enroll_on(
  session: Session,
  keytool: Path,
  invitation_id: Str,
  device: Str,
  seed: Bytes,
  public_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  proof: Bytes,
  tmp_dir: Path,
) -> Result[ctl.Snapshot, Error] {
  let auth_nonce = random.secure_bytes(proto.AUTH_NONCE_BYTES)?
  let message = auth_message(session.challenge, auth_nonce, device)?
  let auth_signature = sign(keytool, seed, message, tmp_dir)?
  let request = proto.EnrollRequest(
    invitation_id:, device:, control_key: public_key, wg_key:, binding:,
    enroll_proof: proof, auth_nonce:, auth_signature:,
  )
  let body = proto.encode_enroll(request)?
  let reply = request_session(session, .Enroll, body)?
  if reply.kind != .EnrollResult {
    return Err(xerr.XnetError.Invalid("controller did not return an enrollment snapshot"))
  }
  proto.decode_enroll_result(reply.body)
}

proc fetch_on(
  session: Session,
  keytool: Path,
  seed: Bytes,
  device: Str,
  has_generation: Int,
  tmp_dir: Path,
) -> Result[MapResponse, Error] {
  let nonce = random.secure_bytes(proto.AUTH_NONCE_BYTES)?
  let message = auth_message(session.challenge, nonce, device)?
  let signature = sign(keytool, seed, message, tmp_dir)?
  let request = proto.AuthRequest(device:, nonce:, signature:, has_generation:)
  let body = proto.encode_acknowledge(request)?
  let reply = request_session(session, .Acknowledge, body)?
  if proto.kind_status(reply.kind) == null {
    return Err(xerr.XnetError.Invalid("controller replied with a non-map frame"))
  }
  let decoded = match proto.decode_map_response(reply.kind, reply.body, [], [device]) {
    Ok(strict) => strict,
    Err(_) => proto.decode_map_response_relaxed(reply.kind, reply.body)?
  }
  Ok(MapResponse(update: decoded.update, payloads: decoded.payloads, relay: decoded.relay))
}

proc rotate_on(
  session: Session,
  keytool: Path,
  seed: Bytes,
  device: Str,
  new_control_key: Bytes,
  new_wg_key: Bytes,
  new_binding: Bytes,
  proof: Bytes,
  tmp_dir: Path,
) -> Result[ctl.Snapshot, Error] {
  let nonce = random.secure_bytes(proto.AUTH_NONCE_BYTES)?
  let message = auth_message(session.challenge, nonce, device)?
  let auth_signature = sign(keytool, seed, message, tmp_dir)?
  let request = proto.RotateRequest(
    device:, new_control_key:, new_wg_key:, new_binding:, rotation_proof: proof,
    nonce:, auth_signature:,
  )
  let body = proto.encode_rotate(request)?
  let reply = request_session(session, .Rotate, body)?
  if reply.kind != .MapSnapshot {
    return Err(xerr.XnetError.Invalid("controller did not return a rotation snapshot"))
  }
  let decoded = proto.decode_map_response_relaxed(reply.kind, reply.body)?
  guard let update = decoded.update else {
    return Err(xerr.XnetError.Invalid("rotation response carries no snapshot"))
  }
  match update {
    ctl.Full(snapshot) => Ok(snapshot)
    ctl.Incremental(delta) => {
      let _ = delta
      Err(xerr.XnetError.Invalid("controller returned a delta for rotation"))
    }
  }
}

## Enrolls `device` with a live invitation and returns the initial snapshot.
## `control_key` is the 32-byte Ed25519 control seed (not the public key): the
## public key is derived through keytool, verifies the supplied binding and
## enrollment proof, and is sent in the Enroll body.
export proc enroll(
  anchor: ctl.TrustAnchor,
  ca_file: Path,
  keytool: Path,
  invitation: ctl.Invitation,
  device: Str,
  control_key: Bytes,
  wg_key: Bytes,
  binding: Bytes,
  proof: Bytes,
  tmp_dir: Path,
) -> Result[ctl.Snapshot, Error] {
  let checked = ctl.validate_invitation(invitation)?
  ctl.require_anchor(anchor, checked.controller)?
  let seed = id.key_bytes(control_key)?
  let public_text = keys.ed_public(keytool, seed.base64())?
  let public_key = id.key_from_text(public_text)?
  guard ctl.verify_binding(public_key, device, wg_key, binding)? else {
    return Err(xerr.XnetError.Denied("binding does not verify for the control key"))
  }
  guard ctl.verify_enroll_proof(checked, device, public_key, proof)? else {
    return Err(xerr.XnetError.Denied("enrollment proof does not verify for the invitation"))
  }
  let session = connect(anchor, ca_file)?
  let outcome = enroll_on(
    session, keytool, checked.id, device, seed, public_key, wg_key, binding, proof, tmp_dir,
  )
  let _ = session.conn.close()
  outcome
}

## Fetches one authenticated map update and payload set.
export proc fetch(
  anchor: ctl.TrustAnchor,
  ca_file: Path,
  keytool: Path,
  seed: Bytes,
  device: Str,
  has_generation: Int,
  tmp_dir: Path,
) -> Result[MapResponse, Error] {
  let raw = id.key_bytes(seed)?
  if has_generation < 0 {
    return Err(xerr.XnetError.Invalid("has_generation is not negative"))
  }
  let session = connect(anchor, ca_file)?
  let outcome = fetch_on(session, keytool, raw, device, has_generation, tmp_dir)
  let _ = session.conn.close()
  outcome
}

## Rotates the device keys online and returns the resulting map snapshot.
export proc rotate(
  anchor: ctl.TrustAnchor,
  ca_file: Path,
  keytool: Path,
  old_seed: Bytes,
  device: Str,
  new_control_key: Bytes,
  new_wg_key: Bytes,
  new_binding: Bytes,
  proof: Bytes,
  tmp_dir: Path,
) -> Result[ctl.Snapshot, Error] {
  let seed = id.key_bytes(old_seed)?
  let session = connect(anchor, ca_file)?
  let outcome = rotate_on(
    session, keytool, seed, device, new_control_key, new_wg_key, new_binding, proof, tmp_dir,
  )
  let _ = session.conn.close()
  outcome
}
