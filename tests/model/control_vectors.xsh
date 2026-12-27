##! Fixed control-plane key-binding vectors for virtual-time model tests.

use contracts.control as ctl
use contracts.identity as id

type Vector = {public: Str, wg: Str, sig: Str}

pure vector(name: Str) -> Vector {
  match name {
    "self" => Vector(
      public: "MPYJAWO1rnK4z1cQoEHYumKLDmbcc0uAggDODrk7bzM=",
      wg: "gHJXTOieI/9pWwATuiGaTnI8NpThSEOrPepXKhiu/sY=",
      sig: "JHk4WILYMA0larfgEaQeJksEL7bLfsWB5N5bR5Ap1yn7oFmwC9L15hHm9YVdbvHD39NgBKLViemCZk2W9PzFAw==",
    )
    "alpha" => Vector(
      public: "3brhyfwhAWFtslWumnNDMQtvc4A1bwau+Oik9qbYNS8=",
      wg: "wuSpXzXB22UWKfJp5lV6TcrfNx+gpYPWJGZO4Km8w8k=",
      sig: "XeACF9PBiL1YYHRlLi7CVnX9idlu1IitFc83Zmlh/nwFcJBFxgq/0IX7sEAkxU3Ri4445ICidf/lozmgxdfYBg==",
    )
    "beta" => Vector(
      public: "8CtHWs797FvQPddg2WUurUTNZixinI5D4cFHGgohM0Q=",
      wg: "GefVZ5A9324Esnj873cWI3oI+YGRuO+ek20U+HNwAbg=",
      sig: "zDSJ/hFHmj72AC3nrgp8T2OZ+AF7/SMCV5Udv3XzaIhSZx0KMyVHwCIjZT2FPQmIym4qy8/h8UMEAaZa2AeaBA==",
    )
    "gamma" => Vector(
      public: "m8OJECLdM2LcJizkCcDOGtpK1nOklVlBA9aCTLPUHLM=",
      wg: "9Wj1WCYIHWwA2K/iKCl8g6tSW5+ehFlfdb6wEit4yXc=",
      sig: "4AmKgghLRr79kwf+AqvexpirkcvcYtV2SdnTrRySyw835n39R4ZkgAieQWxxlkuUOUXWLMu3JSjkuqXviMK7CQ==",
    )
    else => Vector(public: "", wg: "", sig: "")
  }
}

## Builds and validates one peer record at `expires_ms`.
export pure peer(name: Str, v4: Str, v6: Str, expires_ms: Int) -> Result[ctl.Peer, Error] {
  let v = vector(name)
  ctl.validate_peer(ctl.Peer(
    device: name, control_key: id.key_from_text(v.public)?, wg_key: id.key_from_text(v.wg)?,
    binding: v.sig.base64_decode()?, v4:, v6:,
    endpoints: [ctl.Endpoint(address: "192.0.2.1", port: 51820, family: .V4)],
    expires_ms:,
  ))
}

## Builds and validates a snapshot with `self` plus `peers`.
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
