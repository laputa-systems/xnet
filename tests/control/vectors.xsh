##! Fixed Ed25519 controller-test vectors for the server handle tests.
##!
##! The seed, public key, bindings, proofs and auth signatures were generated
##! offline with the pinned OpenSSL Ed25519 implementation for disposable test
##! keys. They cover device "alpha" (primary and rotated) and device "beta".

use bytes

## One device's keys and signatures for the fixed challenge and nonces.
export type DeviceVectors = {
  seed: Str,
  public: Str,
  wg: Str,
  binding: Str,
  enroll_proof: Str,
  rotation_proof: Str,
  auth_ack: Str,
  auth_enroll: Str,
  auth_rotate: Str,
  auth_fetch_old: Str,
  auth_fetch_new: Str,
}

## The primary alpha device vectors.
export pure alpha() -> DeviceVectors {
  DeviceVectors(
    seed: "7/IjURASwI/IrOyVVXprn5nZIg6HJHfsfKbWvzR2lK0=",
    public: "zPZXQfRd4cEEamWJo6/wFcJsB3uQOxsOvQY/zxuwo1I=",
    wg: "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A=",
    binding: "WY94g5uaYv1gePgydhTcy9x1Kp9NRuHAvST/2gIzPbdvAvxia+5soSotM6pmgGb5w5Xj73QIplC0Rga+XBaoCA==",
    enroll_proof: "5nSj9gaXte0bEMAY9Zr29np/xdmqsa20GFRWrqru6Pj1dYUxbpGh9FuS/hkFxARRM+7despUWwMtYuX+mYKkAA==",
    rotation_proof: "U/udI8EECc4NAAhmVFCqP2Btg4xv5m0PmUr+otczj8jivnsZ+hs/HVVP2lCqW2d11jwFjEgiZ2Nv/rcivqb4Aw==",
    auth_ack: "tOT8NjGU9g2KbSj1sZFP5p/MwMMlmlWqt1Nhr7XCSgXYF2li2QAkuEkNmqgJNugofwMMla7gicGOx44tiV+WBw==",
    auth_enroll: "CbU9svfQAr8lAfvwbUe0CEjn8LggdLf6KVwuBK3j7o/ilX/DM1BUPIwypZvoX93yR0xUdy5VyR+L+pDoEVT4Aw==",
    auth_rotate: "CeTdEfHG9rnIn9lEvlJGhLSmrGHoWfvxs3ZGaV28PiNp0sWNdP62VgbeA4CuUdbYwCsJs1bxaVUIADrcRVBdAQ==",
    auth_fetch_old: "Una0ggvAewYjknE7XF60l7TJnebmdFgYD8AgJmdmS51qIAdQB96blOMb+AcOVxFHvu0HHxHENdQuKmZ/O3TcBw==",
    auth_fetch_new: "uAidhQ81v3auG429eVP/RjF4tGLJZtY6o6WN6q+eheg8mjLlL96Ubvfwvt+pmAT+7vdIvMk1FRe/VbpYTZkMBg==",
  )
}

## The rotated alpha device vectors (new keys and new binding).
export pure rotated() -> DeviceVectors {
  DeviceVectors(
    seed: "EeXY+i/nxmajVAx59+YGvgtLAlYDtHXGM/btSVPQZRg=",
    public: "Y3JDFvzLLcqlCInk1+3NCbos8ePGHc701fiBu6Y3c1k=",
    wg: "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4A=",
    binding: "QzjMjpbvNiR/RbQeynp6dlxpIWiEuwaZ/z1oxJPUNF5KKmV/Xacbk5IiifgsHovRMJ63TCrx+BRQejKHEv/OCQ==",
    enroll_proof: "",
    rotation_proof: "",
    auth_ack: "",
    auth_enroll: "",
    auth_rotate: "",
    auth_fetch_old: "",
    auth_fetch_new: "uAidhQ81v3auG429eVP/RjF4tGLJZtY6o6WN6q+eheg8mjLlL96Ubvfwvt+pmAT+7vdIvMk1FRe/VbpYTZkMBg==",
  )
}

## The beta device vectors for delta tests.
export pure beta() -> DeviceVectors {
  DeviceVectors(
    seed: "ey9te5oLPE1eb3CBkqO0xdbn+AkaKzxNXm9wgZKjtMU=",
    public: "pi7EuDcgKnkL805mfaJapJHdwpp2ek03r30tbdS6cGQ=",
    wg: "gYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6A=",
    binding: "q7nPA8Y+NKVwXfWxcwc6NjcCzyRcW8n1jOZnd9k47KrUmC5tXOEHihzvpnKipGOsHe+PwPiYgcZUmQatMFLrDQ==",
    enroll_proof: "TMjpHaWzjbANMDOCiLxURr/bVivbrXOh2SQhh8fgVYVJ8NlUt8WKeipwArbT2Jzd/WPnswhwMQEzV1flSM75DQ==",
    rotation_proof: "",
    auth_ack: "laEbueoWJg+6QC/2XqD1fzLhNhXmo+6RAp9PT7brAf7cqxOVQ6mAUVVMVggDUiXt7GBG4tg24fo+wMx2CYf6Cw==",
    auth_enroll: "du7ZqHxpiPBRz9YusoJ85Jz3oRXGnoMuz183BQ6uqnkTX/39WQmg6UQg38WUfNx86CWHHfb6n1jhlYEfdFMuAw==",
    auth_rotate: "",
    auth_fetch_old: "",
    auth_fetch_new: "",
  )
}

## Fixed challenge one, bytes 0..31.
export pure challenge_one() -> Bytes {
  bytes.from_ints([i for i in range(32)]) ?? bytes.zero(0)?
}

## Fixed challenge two, bytes 32..63.
export pure challenge_two() -> Bytes {
  bytes.from_ints([32 + i for i in range(32)]) ?? bytes.zero(0)?
}

## Nonce signed by the ack auth signature, bytes 1..16.
export pure nonce_ack() -> Bytes {
  bytes.from_ints([1 + i for i in range(16)]) ?? bytes.zero(0)?
}

## Nonce signed by the enrollment auth signature, bytes 17..32.
export pure nonce_enroll() -> Bytes {
  bytes.from_ints([17 + i for i in range(16)]) ?? bytes.zero(0)?
}

## Nonce signed by the rotation auth signature, bytes 33..48.
export pure nonce_rotate() -> Bytes {
  bytes.from_ints([33 + i for i in range(16)]) ?? bytes.zero(0)?
}

## Nonce signed by the post-enrollment fetch auth signatures, bytes 49..64.
export pure nonce_fetch() -> Bytes {
  bytes.from_ints([49 + i for i in range(16)]) ?? bytes.zero(0)?
}

## Invitation id for the alpha vector.
export pure invitation_id() -> Str { "inv-vec-1" }

## Invitation id for the beta vector.
export pure invitation_id_beta() -> Str { "inv-vec-2" }

## Invitation nonce for the alpha vector, bytes 16..31.
export pure invitation_nonce() -> Bytes {
  bytes.from_ints([16 + i for i in range(16)]) ?? bytes.zero(0)?
}

## Invitation nonce for the beta vector, bytes 32..47.
export pure invitation_nonce_beta() -> Bytes {
  bytes.from_ints([32 + i for i in range(16)]) ?? bytes.zero(0)?
}
