##! Fixed Ed25519 and pairing vectors shared by the N4 integration tests.
##!
##! The signatures are fixed Ed25519 vectors for these fixed seeds and
##! messages, so the pure tests verify real Ed25519 signatures without
##! generating keys or depending on the environment. Provenance: produced
##! once with the reviewed OpenSSL xnet-keytool (removed in the N6 migration);
##! they still verify under in-process XSH crypto.ed25519_verify/sign.

use bytes
use contracts.identity as id
use integrations.n4.pairing as pairing

## Public key of the fixed session host device.
export pure host_key() -> Result[Bytes, Error] {
  id.key_from_text("ULFNhYmA/WYQTjJrhV3sXD+h1Wfqz5hE6vx/HsPta2s=")
}

## Public key of the fixed subject device.
export pure subject_key() -> Result[Bytes, Error] {
  id.key_from_text("Ym0kWRi6iuIuZxRR5w/tL+eHOABdz3xsf2pr/4M6750=")
}

## Fixed WireGuard key bound by the ticket.
export pure wg_key() -> Result[Bytes, Error] {
  id.key_from_text("iAHZAWp01R3LtS3f9kDbtGMKWjC4xSc5EtgTkjqaKo8=")
}

## Fixed sixteen-byte ticket and token nonce.
export pure nonce() -> Bytes {
  bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?
}

## Fixed per-connection server challenge matching the vector signatures.
export pure challenge() -> Bytes {
  nonce()
}

## A different per-connection challenge used to show replay refusal.
export pure other_challenge() -> Bytes {
  bytes.from_ints([1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?
}

## Fixed ticket id.
export pure ticket_id() -> Str { "pair-0123456789abcdef" }

## Fixed session id.
export pure session_id() -> Str { "sess-0123456789abcdef" }

## Fixed ticket draft carried by the test vectors.
export pure draft() -> Result[pairing.TicketDraft, Error] {
  Ok(pairing.TicketDraft(
    ticket_id: ticket_id(),
    controller: "ctrl",
    host: "host-a",
    subject: "client-a",
    subject_control_key: subject_key()?,
    subject_wg_key: wg_key()?,
    ops: [1, 2, 3, 4, 5, 6, 7, 8],
    issued_ms: 1000,
    expires_ms: 400000,
    nonce: nonce(),
  ))
}

## Fixed host signature over the ticket draft.
export pure ticket_signature() -> Result[Bytes, Error] {
  "EDxzM1xNMpizpF4k2RMbhaTK9zpaYJk9dUHioxxOvHtoq9xdpeOY/J8R8ro2hw0987q/iX1lc4E5SsE9F7N5CQ==".base64_decode()
}

## Fixed encoded ticket bytes.
export pure ticket_bytes() -> Result[Bytes, Error] {
  "ARVwYWlyLTAxMjM0NTY3ODlhYmNkZWYEY3RybAZob3N0LWEIY2xpZW50LWFibSRZGLqK4i5nFFHnD+0v54c4AF3PfGx/amv/gzrvnYgB2QFqdNUdy7Ut3/ZA27RjClowuMUnORLYE5I6miqPAAgAAQACAAMABAAFAAYABwAIAAAAAAAAA+gAAAAAAAYagAABAgMEBQYHCAkKCwwNDg8QPHMzXE0ymLOkXiTZExuFpMr3OlpgmT11QeKjHE68e2ir3F2l45j8nxHyujaHDT3zur+JfWVzgTlKwT0Xs3kJ".base64_decode()
}

## Fixed decoded ticket.
export pure ticket() -> Result[pairing.Ticket, Error] {
  pairing.decode_ticket(ticket_bytes()?)
}

## Fixed subject signature authorizing ticket kind 1 at now_ms 1500.
export pure auth1_signature() -> Result[Bytes, Error] {
  "4zyXpCatshPaYx16FGpPTWKQYDt0KYqxWMCbYZGbmrcJxxws1cgiPH71y2az5yoC+xdykfl6KSMS+HSnDi4GBQ==".base64_decode()
}

## Fixed encoded session token bytes.
export pure token_bytes() -> Result[Bytes, Error] {
  "ARVzZXNzLTAxMjM0NTY3ODlhYmNkZWYIY2xpZW50LWEACAABAAIAAwAEAAUABgAHAAgAAAAAAAAF3AAAAAAABJPgAAECAwQFBgcICQoLDA0ODw==".base64_decode()
}

## Fixed session token issued at 1500 and expiring at 300000.
export pure token() -> Result[pairing.SessionToken, Error] {
  pairing.decode_token(token_bytes()?)
}

## Fixed subject signature authorizing token kind 2 at now_ms 2500.
export pure auth2_signature() -> Result[Bytes, Error] {
  "GO2NvzGoZXg38RAR7JPaYLpZhTcLTlxnI2amxZ0jNL4VoBpMwDlzxbhVSjRtLlHc0orgTU6bNj1vzaohULyRBw==".base64_decode()
}

## Builds any fixed-window session token without a signature.
export pure make_token(
  session_id: Str,
  device: Str,
  ops: List[Int],
  issued_ms: Int,
  expires_ms: Int,
) -> Result[pairing.SessionToken, Error] {
  pairing.validate_token(pairing.SessionToken(
    session_id:, device:, ops:, issued_ms:, expires_ms:, nonce: nonce(),
  ))
}
