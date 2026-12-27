##! Test-only Ed25519 fixtures: public keys, bindings, enrollment proofs,
##! rotation proofs and invitations for the controller tests.
##!
##! Generated offline from disposable test seeds; private keys are not stored.

use bytes
use contracts.control as ctl
use contracts.error as xerr
use contracts.identity as id

## Public control key, WireGuard key and binding signature of one fixture device.
export type Vector = {control_key: Str, wg_key: Str, binding: Str}

## One precomputed invitation: nonce, bound device and enrollment proof.
export type Invite = {id: Str, nonce: Bytes, device: Str, vector: Str, proof: Str}

## Decoded fixture key material for one vector.
export type Material = {control_key: Bytes, wg_key: Bytes, binding: Bytes}

## The fixture controller trust anchor's CA digest.
export pure ca_sha256() -> Bytes {
  bytes.from_ints([85, 169, 70, 151, 143, 53, 233, 197, 184, 152, 180, 191, 154, 16, 159, 254, 172, 98, 105, 178, 40, 0, 95, 20, 207, 168, 97, 7, 184, 66, 252, 11]) ?? bytes.zero(0)?
}

## The fixture controller trust anchor.
export pure anchor() -> ctl.TrustAnchor {
  ctl.TrustAnchor(
    controller: "ctrl", ca_sha256: ca_sha256(),
    endpoint: ctl.Endpoint(address: "192.0.2.1", port: 443, family: .V4),
  )
}

## The fixture key material of one named device vector.
export pure vector(name: Str) -> Vector {
  match name {
    "alpha" => Vector(
      control_key: "6qmdw4HjYqWWX+VWjmbUHx8SneaAIqPvwZmIfDH//00=",
      wg_key: "8gtfSQkxSWSqrBf4TyIzOZSZrs46QUYuL+voQ9Dj2UM=",
      binding: "2sF8LbBe0OIDUMTrzgQU0YxllZrXAg2cNGiiSDzGDS4W3nQ8y4FWg9d5wuK5nunP4/tcFIRBo7+SA2/r8U/YDw==",
    )
    "alpha-rotated" => Vector(
      control_key: "eHtY7o0aAPYDVg5lpd6XPd7ba18CDoAHjQEcW3uLCQk=",
      wg_key: "cCnq6J7sMhi7iLobvU4Nxz4D6C8We924WbejqO+u5O0=",
      binding: "ABLh7x8/tikJl8xRyz1nMnpQLw2YgZRfpA1pykkOdqb54qlfpjtdegexq3kqhWl0S5IVKEdk66nOvkVIfgklAQ==",
    )
    "alpha-next" => Vector(
      control_key: "sWqX3ItWf8jIbBwm98rOgUSmPo/5JdjYKJgzdEnb4qw=",
      wg_key: "/BtXX1QuCTBCI0mOQPblgitPVXxIErU2odN3jyJr0LE=",
      binding: "BKAFdB6nhitThE/ZkqUDPj0c5HpZc9KYmI17PZ6YvcS9rFjhk3ps91WslxrQwNbCUuFWZF+7c9ZWc6LbvWotBg==",
    )
    "beta" => Vector(
      control_key: "QB9/deKGLEzMTSgO9FFl3gA9Djvltqk6NOI/a8T7p3w=",
      wg_key: "WQib82O+IuAN1PmqH5JVW1Jr4IVDpMpcCci5KZR4ZRU=",
      binding: "nLGSSmOHVs1JsiZs+MCSDp8Z1bPWrnehE9oGOtN8P7NrUJL1MwA/wnlYcHwvkN97wQDeOmuqsxkiZDKx4Ct0Cw==",
    )
    "beta-rotated" => Vector(
      control_key: "CZcv9wWH1B83FXg7gKsYj73Ep9FV4ueWdjTpZKCX52k=",
      wg_key: "nFsciGQK8j1fwN7onEfS7thL4c8SbAbLJ9rKqYrw8uw=",
      binding: "DV4QnfKK6WpghcBNDZPti0nA9p4mrz9IYFZfLJ+mA97LcW2Ld+ZsU6p+z1uui23tC4mF+Jiy7t3xZvuuM+ZkAA==",
    )
    "gamma" => Vector(
      control_key: "ooF0duxsJDcg0bu9Nvn07PfOJ5Jm0HfdC685iaaHE08=",
      wg_key: "igC2yn4TaUgz1nujXjPhA0fdJ7xvZzWsQKWmPBS2ZUE=",
      binding: "UibBJzEy9XAzMxKlHp18PpLzD0DcP/uhk0Wjdr5/JckbQtSQ14jRSb130x/+GACt/LLCbfKftlxGGBBBbzc8Dg==",
    )
    "gamma-rotated" => Vector(
      control_key: "6oD7iq3IwaC04+jSu4rhdpt8AlifSbNHAcvtL9r1WLk=",
      wg_key: "TgUAk9Mny0Je64kt0wP1+ACnGUMurPJNHnxaGGkVjew=",
      binding: "2YuMkm3oMseqi/jsLIeQc9izQRBRl9mVztuaL8Brqwy3jeEodiu+7g9a/VJKsXcRPf1QT4kNrtWhYoACPRzQBA==",
    )
    "ghost" => Vector(
      control_key: "04Q7TfNxJnD3ibejBp4Y1sBSDEASMYXOQ1CXlJOjQk0=",
      wg_key: "UA1pt48twdpdV+AHdQ1J1/bf+zvFNolQdz7pJMMpvUQ=",
      binding: "0W7dMtmxS+6NcO6+3txr00CjYQby8z1uGtqqySgb2tKMa2AbBjVcSpoa/gpDmNFq6KzbfAxu3iIv6iDNpEU5AQ==",
    )
    else => Vector(control_key: "", wg_key: "", binding: "")
  }
}

## The fixture invitation with the given id.
export pure invite(which: Str) -> Invite {
  match which {
    "inv-1" => Invite(
      id: "inv-1", nonce: bytes.from_ints([16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "alpha", vector: "alpha",
      proof: "jCLjuohxGI/RvIZIPcM2cqvLoyKChfRivwvdumkTm7adUMLkP9jxvJuwrerp3FA5mQkD7vGYpv+JW2Oo1siwDw==",
    )
    "inv-2" => Invite(
      id: "inv-2", nonce: bytes.from_ints([17, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "beta", vector: "beta",
      proof: "bTj+sufQA7ANoveH/6suPG+B0lw8xQIxlAre2YMERTIGCU6UvAdBkfyfaGE7E8w0YyHZ5195wUrR/8JoNWpCBA==",
    )
    "inv-3" => Invite(
      id: "inv-3", nonce: bytes.from_ints([18, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "gamma", vector: "gamma",
      proof: "r9E72CUc15S8dAKnEfMCb+nu688Du9b+OtOAuQ1/BEH9Pm+Zu0yvdPQdbKnVL2ejnqUwMXEXqu5Y2KAPIVdHBw==",
    )
    "inv-4" => Invite(
      id: "inv-4", nonce: bytes.from_ints([19, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "ghost", vector: "ghost",
      proof: "RQEsUuEXZy56eXTvYQWlWVTF4EAxstEacu98m9ZjGDPlG3PmDu/q8ftlGP3MgnIDiwi3ITojlWuuH52AuZ+aBQ==",
    )
    "inv-5" => Invite(
      id: "inv-5", nonce: bytes.from_ints([20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "alpha", vector: "alpha-rotated",
      proof: "THUXQvbAz+7nfnH4BoF0m3i0pxuF/ns8ZSdQVlWyCweKCVvO1vXIJpSoI94bO0X3do7Mu3uWHJUSRbz5PsyeBg==",
    )
    "inv-6" => Invite(
      id: "inv-6", nonce: bytes.from_ints([21, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "alpha", vector: "alpha-next",
      proof: "fV2osBrZabqbm603abIDAsfEouFSVeGnucjCuE3T3SFjwXW8i7RGnNqYDusHlhadhHgXZ8BctW/b/NMTedunDw==",
    )
    "inv-7" => Invite(
      id: "inv-7", nonce: bytes.from_ints([22, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "beta", vector: "beta-rotated",
      proof: "hm71rjJeRrXef4fR8AuUZuxmLh7hlrRCTRXkdSWwiE6AKphXFAyRKuZdBDdZZx0G7Fo4/oFa3hcn6/v1O1XRBA==",
    )
    "inv-8" => Invite(
      id: "inv-8", nonce: bytes.from_ints([23, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]) ?? bytes.zero(0)?,
      device: "gamma", vector: "gamma-rotated",
      proof: "sduGCB/W2J30wMU5/Xpwkv7hR7eujGQ3gXPS1Z2KDKb5ENkGFM2v2OmNip8V8dDBaDoAGVtwVHXXtGJq4X5hAw==",
    )
    else => Invite(id: which, nonce: bytes.zero(0)?, device: "", vector: "", proof: "")
  }
}

## Builds a fixture invitation under the fixture trust anchor.
export pure invitation(which: Str, issued_ms: Int, expires_ms: Int) -> ctl.Invitation {
  let entry = invite(which)
  ctl.Invitation(
    id: entry.id, issued_ms:, expires_ms:, used_by: null,
    controller: anchor(), nonce: entry.nonce,
  )
}

## The fixture enrollment proof for an invitation id.
export pure proof(which: Str) -> Result[Bytes, Error] {
  invite(which).proof.base64_decode()
}

## The fixture rotation continuity proof for a named rotation.
export pure rotation(which: Str) -> Result[Bytes, Error] {
  match which {
    "alpha-1" => "btx7zWMjHmUYkJw/qVdHGhUjuPJXO7DYowhSTQaY7/keOi39VMtoMaParAD5I5rZmixZC69a31/8SuqHPzuKDg==".base64_decode()
    "alpha-2" => "OXPldXFQYEM2knPjK4Mp/wfQuYdOGRQA7lPChnSIBUVPcQCmCG/C79IMsnzOSqsGjBkndPWbd/Ry2FymnzjsAQ==".base64_decode()
    "beta-1" => "853iZsmF/KGUFtcc7cir4RN0FUtNVieM4C9V+aGB/WoSIU5z/lK0a8nId1DRoJDU9TD0YxztnA9Awcg9Ovp6Cg==".base64_decode()
    else => Err(xerr.XnetError.Invalid("unknown rotation fixture"))
  }
}

## Decoded fixture key material for a named vector.
export proc material(name: Str) -> Result[Material, Error] {
  let v = vector(name)
  Ok({
    control_key: id.key_from_text(v.control_key)?,
    wg_key: id.key_from_text(v.wg_key)?,
    binding: v.binding.base64_decode()?,
  })
}

