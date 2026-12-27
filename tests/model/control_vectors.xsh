##! Fixed control-plane key-binding vectors and trust anchor for model tests.

use bytes
use contracts.control as ctl
use contracts.identity as id

type Vector = {public: Str, wg: Str, sig: Str}

pure vector(name: Str) -> Vector {
  match name {
    "self" => Vector(
      public: "6oinNyyTLZi1D/MJEXdmBl6dB1gU5Nb4ykxCb4JM8Pk=",
      wg: "Sx1BYbv6MI0R+zkqt24gNv7WDBlYmXlc4XWrgRDZj5s=",
      sig: "xeZTeo6EbIrBmtB+q3bl8vnt+y+l4yQiRM3CTJEubPd9/mdUZuxeqqLGRP0xE5dZjH8GC65IcglY/ouw/ZE6AQ==",
    )
    "alpha" => Vector(
      public: "hbT+cmJlRpdtoTen4G3XK8ZNGGNN/LNPNRNjr1tfg0k=",
      wg: "iAHZAWp01R3LtS3f9kDbtGMKWjC4xSc5EtgTkjqaKo8=",
      sig: "0wl8oGur0xsq4xiQa0dPBY8UuUfyIaddHtv0wsZ0EhogV1ahHdS8MVfoDmcD7YlVYUupJTzWfiVIY+NBKfWHAQ==",
    )
    "beta" => Vector(
      public: "Y249L2/H4RYKHZL6bz00JYUFKhilLCRBLfqr5OqRqF8=",
      wg: "KVPe+iC2WFO8qllRZXEtqK/NhWejBFoJzm7/AMDQUts=",
      sig: "OlBJ8OuQkSWYXPiNFsfs1J+F0u6m7PPyswSOpVvLS73GeuppNnThnhnoIolr3/eLTz9S0fEwZH2KbZQpnBqFDw==",
    )
    "gamma" => Vector(
      public: "JrzO+n6vPZ6xidjGsFOxhG0wynExRn6ABQqkEEKAjLM=",
      wg: "OU7CFyA7hK+tIZ0jlA4TuHokgjWXhHSXXRw3QFPEoCU=",
      sig: "r7CSghZC16KXDmhr2dALnU+yqRwnuPa1yvisZ/0W8jzxn0Z/6urjVNThVxNsjqRSjXSOAOXVrs2I5WLkI9KWBQ==",
    )
    "ghost" => Vector(
      public: "e3gMHjT8ZzEo6CrITwv5jMV569A++q0JCFe0Y9C64gQ=",
      wg: "JX4zREW8Vq4k2xDmsbrf5ZmIk8zFtBOnoVs/IaI/6es=",
      sig: "CeT8nDHdwCwB99HwvcAckSJXX3bpRZWtRdtshjP9skzsqzvMeUe+GRGeQTYGF6g93VU8yg6OwCg2ThfZ9eu3BA==",
    )
    "alpha-rotated" => Vector(
      public: "U1irzdYAcqK+VQu31tu8NtTabeBPL39ERdGeGCz500U=",
      wg: "oYTYqwaIJgF11z+1k08+sfgDB910JHLPAMBEDqlrh94=",
      sig: "KFTpKnBnO2y7Nkmq3MLgd+fJr2m60lLW3RoWkwn9V5tUOKTmm+VkGXdSoHk2788ZFlgeuu3YxeA9wz7hYnwPCw==",
    )
    "beta-rotated" => Vector(
      public: "w0ybSVq7cqv9rkfVVlxU16as2WvXzBq/O9pLB4IWKCU=",
      wg: "jGzKj6zEL8S/GlKPj3kfmTDR6DHNcgbLkLGek/ZuQdQ=",
      sig: "e8Bkk7znHVQGWo8WukqJ2npA2ZnGDtpASdUzt0F3iAlGNoRZrBPl0bDRAXoSqABM6A+k31qBK/jwMpfaepfeAg==",
    )
    else => Vector(public: "", wg: "", sig: "")
  }
}

## Fixed controller trust anchor used by invitation tests.
export pure anchor() -> ctl.TrustAnchor {
  ctl.TrustAnchor(
    controller: "ctrl",
    ca_sha256: id.key_from_text("XMyw0A+Po7uqsQEaoUZtMGiyoWdxzE4Zvrigqaz8ujk=") ?? bytes.zero(32)?,
    endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: id.V4),
  )
}

## Fixed 16-byte invitation nonce.
export pure nonce() -> Bytes {
  bytes.from_ints([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(16)?
}

## Builds one invitation with the fixed anchor and nonce.
export pure invitation(
  id: Str,
  issued_ms: Int,
  expires_ms: Int,
  used_by: Str? = null,
) -> ctl.Invitation {
  ctl.Invitation(
    id:, issued_ms:, expires_ms:, used_by:, controller: anchor(), nonce: nonce(),
  )
}

## Builds and validates one peer record at `expires_ms`.
export pure peer(name: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer, Error] {
  let v = vector(name)
  ctl.validate_peer(ctl.Peer(
    device: name, control_key: id.key_from_text(v.public)?, wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?, v4:, v6:,
    endpoints: [ctl.Endpoint(address: "192.0.2.1", port: 51820, family: id.V4)],
    expires_ms:,
  ))
}

## Builds and validates a snapshot with `self` plus `peers`. The self lease
## matches the snapshot lease and every peer lease must lie inside it.
export pure snapshot(
  generation: Int,
  peers: List[ctl.Peer],
  issued_ms: Int,
  expires_ms: Int,
) -> Result[ctl.Snapshot, Error] {
  ctl.validate_snapshot(ctl.Snapshot(
    generation:, issued_ms:, expires_ms:,
    self: peer("self", "100.64.0.1", "fd00::1", expires_ms)?, peers:,
  ))
}
