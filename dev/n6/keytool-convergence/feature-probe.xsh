##! Keytool convergence feature probe (case N6-B-UNIT-001).
##!
##! Detects which crypto primitives a candidate XSH runtime exposes for
##! replacing the transitional OpenSSL keytool, and checks present primitives
##! against RFC vectors and the current keytool output contract.
##!
##! Candidate functions are never referenced in this script's own source: each
##! probe runs as a generated child XSH script under the candidate xsh binary,
##! so a runtime without a primitive reports `present=no` instead of failing to
##! load. Missing features skip their checks; present features run them.
##!
##! Usage: xsh feature-probe.xsh -- <xsh-bin> [<keytool-bin>]

use fs

const ED_SEED_B64 = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A="
const ED_PUBLIC_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
const ED_SIGNATURE_HEX = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

const X25519_ALICE_PRIVATE_B64 = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
const X25519_ALICE_PUBLIC_HEX = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
const X25519_BOB_PUBLIC_HEX = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
const X25519_SHARED_HEX = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

const CHACHA_SEALED_HEX = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
const CHACHA_PLAINTEXT_HEX = "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e"

const XCHACHA_PLAINTEXT_HEX = "786e65742d6e362d786368616368612d726f756e6474726970"

const KEYTOOL_MESSAGE = "xnet keytool convergence\n"
const KEYTOOL_MESSAGE_B64 = "eG5ldCBrZXl0b29sIGNvbnZlcmdlbmNlCg=="

const ED_VERIFY_PRESENCE = """use crypto
let signature = "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw==".base64_decode()?
let public_key = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".base64_decode()?
let message = bytes.from_text("")
let _ = crypto.ed25519_verify(message, public_key, signature)
"""

const ED_PUBLIC_PRESENCE = """use crypto
let seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=".base64_decode()?
let _ = crypto.ed25519_public(seed)
"""

const ED_SIGN_PRESENCE = """use crypto
let seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=".base64_decode()?
let message = bytes.from_text("")
let _ = crypto.ed25519_sign(seed, message)
"""

const X25519_PUBLIC_PRESENCE = """use crypto
let secret = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=".base64_decode()?
let _ = crypto.x25519_public(secret)
"""

const X25519_SHARED_PRESENCE = """use crypto
let secret = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=".base64_decode()?
let peer = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=".base64_decode()?
let _ = crypto.x25519_shared(secret, peer)
"""

const CHACHA_SEAL_PRESENCE = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = "BwAAAEBBQkNERUZH".base64_decode()?
let aad = "UFFSU8DBwsPExcbH".base64_decode()?
let plaintext = "TGFkaWVzIGFuZCBHZW50bGVtZW4gb2YgdGhlIGNsYXNzIG9mICc5OTogSWYgSSBjb3VsZCBvZmZlciB5b3Ugb25seSBvbmUgdGlwIGZvciB0aGUgZnV0dXJlLCBzdW5zY3JlZW4gd291bGQgYmUgaXQu".base64_decode()?
let _ = crypto.chacha20poly1305_seal(key, nonce, aad, plaintext)
"""

const CHACHA_OPEN_PRESENCE = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = "BwAAAEBBQkNERUZH".base64_decode()?
let aad = "UFFSU8DBwsPExcbH".base64_decode()?
let sealed = "0xqNNGSOYNt7hq+8U+9+wqSt7VEpbgj+qeK1pzbuYtY9vqRejKlnEoL6+2naknKLGnHeCp4GCykF1qW2fs07NpLdvX8td4uMmAOu4ygJG1j6syTk+tZ1lFWFgItIMde8P/Te8I5Lep3ldtJlhs7GS2EWGuELWU8J4mp+kC7L0GAGkQ==".base64_decode()?
let _ = crypto.chacha20poly1305_open(key, nonce, aad, sealed)
"""

const XCHACHA_SEAL_PRESENCE = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = bytes.zero(24)?
let aad = bytes.from_text("")
let plaintext = bytes.from_text("xnet")
let _ = crypto.xchacha20poly1305_seal(key, nonce, aad, plaintext)
"""

const XCHACHA_OPEN_PRESENCE = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = bytes.zero(24)?
let aad = bytes.from_text("")
let sealed = bytes.zero(32)?
let _ = crypto.xchacha20poly1305_open(key, nonce, aad, sealed)
"""

const ED_VERIFY_CHECK = """use crypto
let signature = "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw==".base64_decode()?
let public_key = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".base64_decode()?
let message = bytes.from_text("")
print f"verify={crypto.ed25519_verify(message, public_key, signature)?}"
"""

const ED_VERIFY_MODIFIED_CHECK = """use crypto
let signature = "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc+bRr0lv18FlbviRlUUFDjnoQCw==".base64_decode()?
let public_key = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=".base64_decode()?
let message = bytes.from_text("x")
print f"verify={crypto.ed25519_verify(message, public_key, signature)?}"
"""

const ED_PUBLIC_CHECK = """use crypto
let seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=".base64_decode()?
let public_key = crypto.ed25519_public(seed)?
print f"ed_public={public_key.hex()}"
"""

const ED_SIGN_CHECK = """use crypto
let seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=".base64_decode()?
let message = bytes.from_text("")
let signature = crypto.ed25519_sign(seed, message)?
print f"signature={signature.hex()}"
"""

const ED_SIGN_KEYTOOL_MESSAGE_CHECK = """use crypto
let seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=".base64_decode()?
let message = "eG5ldCBrZXl0b29sIGNvbnZlcmdlbmNlCg==".base64_decode()?
let signature = crypto.ed25519_sign(seed, message)?
print f"signature={signature.hex()}"
"""

const X25519_PUBLIC_CHECK = """use crypto
let alice_private = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=".base64_decode()?
let bob_private = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=".base64_decode()?
let alice_public = crypto.x25519_public(alice_private)?
let bob_public = crypto.x25519_public(bob_private)?
print f"alice={alice_public.hex()}"
print f"bob={bob_public.hex()}"
print "note=raw-rfc7748-private-accepted"
"""

const X25519_SHARED_CHECK = """use crypto
let alice_private = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=".base64_decode()?
let alice_public = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=".base64_decode()?
let bob_private = "XasIfmJKikt54X+Lg4AO5m87sSkmGLb9HC+LJ/+I4Os=".base64_decode()?
let bob_public = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=".base64_decode()?
let ab = crypto.x25519_shared(alice_private, bob_public)?
let ba = crypto.x25519_shared(bob_private, alice_public)?
print f"ab={ab.hex()}"
print f"ba={ba.hex()}"
"""

const CHACHA_SEAL_CHECK = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = "BwAAAEBBQkNERUZH".base64_decode()?
let aad = "UFFSU8DBwsPExcbH".base64_decode()?
let plaintext = "TGFkaWVzIGFuZCBHZW50bGVtZW4gb2YgdGhlIGNsYXNzIG9mICc5OTogSWYgSSBjb3VsZCBvZmZlciB5b3Ugb25seSBvbmUgdGlwIGZvciB0aGUgZnV0dXJlLCBzdW5zY3JlZW4gd291bGQgYmUgaXQu".base64_decode()?
let sealed = crypto.chacha20poly1305_seal(key, nonce, aad, plaintext)?
print f"sealed={sealed.hex()}"
"""

const CHACHA_OPEN_CHECK = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = "BwAAAEBBQkNERUZH".base64_decode()?
let aad = "UFFSU8DBwsPExcbH".base64_decode()?
let sealed = "0xqNNGSOYNt7hq+8U+9+wqSt7VEpbgj+qeK1pzbuYtY9vqRejKlnEoL6+2naknKLGnHeCp4GCykF1qW2fs07NpLdvX8td4uMmAOu4ygJG1j6syTk+tZ1lFWFgItIMde8P/Te8I5Lep3ldtJlhs7GS2EWGuELWU8J4mp+kC7L0GAGkQ==".base64_decode()?
match crypto.chacha20poly1305_open(key, nonce, aad, sealed) {
  Ok(v) => {
    if v == null { print "open=null" } else { print f"open={v.hex()}" }
  },
  Err(_) => print "open=error",
}
"""

const CHACHA_TAMPER_CHECK = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = "BwAAAEBBQkNERUZH".base64_decode()?
let aad = "UFFSU8DBwsPExcbH".base64_decode()?
let sealed = "0xqNNGSOYNt7hq+8U+9+wqSt7VEpbgj+qeK1pzbuYtY9vqRejKlnEoL6+2naknKLGnHeCp4GCykF1qW2fs07NpLdvX8td4uNmAOu4ygJG1j6syTk+tZ1lFWFgItIMde8P/Te8I5Lep3ldtJlhs7GS2EWGuELWU8J4mp+kC7L0GAGkA==".base64_decode()?
match crypto.chacha20poly1305_open(key, nonce, aad, sealed) {
  Ok(v) => {
    if v == null { print "tamper=rejected"; print "tamper_kind=auth-fail" } else { print "tamper=plaintext" }
  },
  Err(_) => { print "tamper=rejected"; print "tamper_kind=error" },
}
"""

const XCHACHA_ROUNDTRIP_CHECK = """use crypto
let key = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8=".base64_decode()?
let nonce = bytes.zero(24)?
let nonce2 = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".base64_decode()?
let aad = bytes.from_text("")
let plaintext = bytes.from_text("xnet-n6-xchacha-roundtrip")
let sealed = crypto.xchacha20poly1305_seal(key, nonce, aad, plaintext)?
print f"sealed_len={sealed.len()}"
match crypto.xchacha20poly1305_open(key, nonce, aad, sealed) {
  Ok(v) => {
    if v == null { print "open=null" } else { print f"open={v.hex()}" }
  },
  Err(_) => print "open=error",
}
match crypto.xchacha20poly1305_open(key, nonce2, aad, sealed) {
  Ok(v) => {
    if v == null { print "tamper=rejected"; print "tamper_kind=auth-fail" } else { print "tamper=plaintext" }
  },
  Err(_) => { print "tamper=rejected"; print "tamper_kind=error" },
}
"""

type FeatureProbe = {api: Str, slug: Str, script: Str}
type Expectation = {key: Str, value: Str}
type CheckSpec = {name: Str, requires: List[Str], script: Str, expected: List[Expectation], behavior: Str}
type CommandResult = {code: Int, stdout: Str, stderr: Str}
type ProbeState = {state: Str, detail: Str}

pure flatten(text: Str) -> Str {
  text.trim().replace("\n", with: " | ")
}

pure line_value(text: Str, name: Str) -> Str? {
  let prefix = name + "="
  for raw_line in text.split("\n") {
    let line = raw_line.trim()
    return line[prefix.byte_len()..line.byte_len()] when line.starts_with(prefix)
  }
  null
}

pure b64_hex(text: Str) -> Str? {
  if let Ok(raw) = text.base64_decode() {
    raw.hex()
  } else {
    null
  }
}

proc capture_command(binary: Str, arguments: List[Str]) -> Result[CommandResult, Error] {
  let out = run.capture --text --timeout=30s $binary @arguments
  let code = if out.status.exited() { out.status.exit_code() ?? -1 } else { -1 }
  Ok(CommandResult(code, stdout: out.stdout, stderr: out.stderr))
}

proc run_script(xsh_bin: Str, dir: Path, slug: Str, script: Str) -> Result[CommandResult, Error] {
  let path = dir / f"{slug}.xsh"
  path.write(script)
  capture_command(xsh_bin, [path.display()])
}

proc probe_presence(xsh_bin: Str, dir: Path, probe: FeatureProbe) -> Result[ProbeState, Error] {
  let result = run_script(xsh_bin, dir, probe.slug, probe.script)?
  return Ok(ProbeState(state: "yes", detail: "")) when result.code == 0
  let missing = (result.stderr.find("unknown module API") ?? -1) >= 0
    and (result.stderr.find(probe.api) ?? -1) >= 0
  return Ok(ProbeState(state: "no", detail: "")) when missing
  Ok(ProbeState(state: "error", detail: f"exit={result.code} {flatten(result.stderr)}"))
}

proc run_check(
  xsh_bin: Str, dir: Path, present: Map[Str], spec: CheckSpec,
) -> Result[Bool, Error] {
  for api in spec.requires {
    let state = present.get(api) ?? "no"
    if state != "yes" {
      print f"check=skipped name={spec.name} reason=feature-{api}-{state}"
      return Ok(true)
    }
  }
  let result = run_script(xsh_bin, dir, spec.name, spec.script)?
  if result.code != 0 {
    print f"check=fail name={spec.name} reason=exit-{result.code} detail={flatten(result.stderr)}"
    return Ok(false)
  }
  for expectation in spec.expected {
    let actual = line_value(result.stdout, expectation.key) ?? "<missing>"
    if actual != expectation.value {
      print f"check=fail name={spec.name} field={expectation.key} expected={expectation.value} actual={actual}"
      return Ok(false)
    }
  }
  if spec.behavior != "" {
    let note = line_value(result.stdout, spec.behavior) ?? "<missing>"
    print f"behavior={spec.name} {spec.behavior}={note}"
  }
  print f"check=pass name={spec.name}"
  Ok(true)
}

proc keytool_checks(
  xsh_bin: Str, dir: Path, keytool: Str, present: Map[Str],
) -> Result[Bool, Error] {
  let ed_public_check = "ed25519_public_matches_keytool"
  let ed_sign_check = "ed25519_sign_matches_keytool"
  let x25519_public_check = "x25519_public_matches_keytool"
  if keytool == "" {
    print f"check=skipped name={ed_public_check} reason=keytool-absent"
    print f"check=skipped name={ed_sign_check} reason=keytool-absent"
    print f"check=skipped name={x25519_public_check} reason=keytool-absent"
    return Ok(true)
  }
  let seed_file = dir / "kt-ed25519-seed.b64"
  seed_file.write(f"{ED_SEED_B64}\n", mode: 0o600)
  let x25519_file = dir / "kt-x25519-private.b64"
  x25519_file.write(f"{X25519_ALICE_PRIVATE_B64}\n", mode: 0o600)
  let message_file = dir / "kt-message.txt"
  message_file.write(KEYTOOL_MESSAGE)
  var ok = true

  let ed_public_state = present.get("crypto.ed25519_public") ?? "no"
  if ed_public_state != "yes" {
    print f"check=skipped name={ed_public_check} reason=feature-crypto.ed25519_public-{ed_public_state}"
  } else {
    let child = run_script(xsh_bin, dir, "kt-crypto-ed25519-public", ED_PUBLIC_CHECK)?
    let keytool_out = capture_command(keytool, ["ed-public", seed_file.display()])?
    if child.code != 0 {
      print f"check=fail name={ed_public_check} reason=crypto-exit-{child.code} detail={flatten(child.stderr)}"
      ok = false
    } else {
      if keytool_out.code != 0 {
        print f"check=fail name={ed_public_check} reason=keytool-exit-{keytool_out.code} detail={flatten(keytool_out.stderr)}"
        ok = false
      } else {
        let crypto_hex = line_value(child.stdout, "ed_public") ?? "<missing>"
        let keytool_hex = b64_hex(line_value(keytool_out.stdout, "ed_public") ?? "") ?? "<missing>"
        if crypto_hex != keytool_hex or keytool_hex != ED_PUBLIC_HEX {
          print f"check=fail name={ed_public_check} crypto={crypto_hex} keytool={keytool_hex} rfc={ED_PUBLIC_HEX}"
          ok = false
        } else {
          print f"behavior={ed_public_check} crypto_equals_keytool=true rfc8032_1=true keytool_field=ed_public"
          print f"check=pass name={ed_public_check}"
        }
      }
    }
  }

  let ed_sign_state = present.get("crypto.ed25519_sign") ?? "no"
  if ed_sign_state != "yes" {
    print f"check=skipped name={ed_sign_check} reason=feature-crypto.ed25519_sign-{ed_sign_state}"
  } else {
    let child = run_script(xsh_bin, dir, "kt-crypto-ed25519-sign", ED_SIGN_KEYTOOL_MESSAGE_CHECK)?
    let keytool_out = capture_command(keytool, ["ed-sign", seed_file.display(), message_file.display()])?
    if child.code != 0 {
      print f"check=fail name={ed_sign_check} reason=crypto-exit-{child.code} detail={flatten(child.stderr)}"
      ok = false
    } else {
      if keytool_out.code != 0 {
        print f"check=fail name={ed_sign_check} reason=keytool-exit-{keytool_out.code} detail={flatten(keytool_out.stderr)}"
        ok = false
      } else {
        let crypto_hex = line_value(child.stdout, "signature") ?? "<missing>"
        let keytool_hex = b64_hex(line_value(keytool_out.stdout, "signature") ?? "") ?? "<missing>"
        if crypto_hex != keytool_hex {
          print f"check=fail name={ed_sign_check} crypto={crypto_hex} keytool={keytool_hex}"
          ok = false
        } else {
          print f"behavior={ed_sign_check} crypto_equals_keytool=true keytool_field=signature message={KEYTOOL_MESSAGE_B64} signature_bytes=64"
          print f"check=pass name={ed_sign_check}"
        }
      }
    }
  }

  let x25519_state = present.get("crypto.x25519_public") ?? "no"
  if x25519_state != "yes" {
    print f"check=skipped name={x25519_public_check} reason=feature-crypto.x25519_public-{x25519_state}"
  } else {
    let child = run_script(xsh_bin, dir, "kt-crypto-x25519-public", X25519_PUBLIC_CHECK)?
    let keytool_out = capture_command(keytool, ["wg-public", x25519_file.display()])?
    if child.code != 0 {
      print f"check=fail name={x25519_public_check} reason=crypto-exit-{child.code} detail={flatten(child.stderr)}"
      ok = false
    } else {
      if keytool_out.code != 0 {
        print f"check=fail name={x25519_public_check} reason=keytool-exit-{keytool_out.code} detail={flatten(keytool_out.stderr)}"
        ok = false
      } else {
        let crypto_hex = line_value(child.stdout, "alice") ?? "<missing>"
        let keytool_hex = b64_hex(line_value(keytool_out.stdout, "wg_public") ?? "") ?? "<missing>"
        if crypto_hex != keytool_hex or keytool_hex != X25519_ALICE_PUBLIC_HEX {
          print f"check=fail name={x25519_public_check} crypto={crypto_hex} keytool={keytool_hex} rfc7748={X25519_ALICE_PUBLIC_HEX}"
          ok = false
        } else {
          print f"behavior={x25519_public_check} crypto_equals_keytool=true keytool_field=wg_public raw_rfc7748_private_clamped=true"
          print f"check=pass name={x25519_public_check}"
        }
      }
    }
  }
  Ok(ok)
}

if args.len() < 1 {
  eprint "usage: xsh feature-probe.xsh -- <xsh-bin> [<keytool-bin>]"
  exit 2
}
let xsh_bin = args[0]
var keytool_bin = if args.len() >= 2 { args[1] } else { "" }
let xsh_path = fp"{xsh_bin}"
if !(xsh_path.exists() ?? false) {
  eprint f"feature-probe: xsh binary not found: {xsh_bin}"
  exit 2
}
let keytool_path = fp"{keytool_bin}"
if keytool_bin != "" and !(keytool_path.exists() ?? false) {
  print f"note=keytool-binary-missing path={keytool_bin}"
  keytool_bin = ""
}

let feature_probes: List[FeatureProbe] = [
  FeatureProbe(api: "crypto.ed25519_verify", slug: "presence-ed25519-verify", script: ED_VERIFY_PRESENCE),
  FeatureProbe(api: "crypto.ed25519_public", slug: "presence-ed25519-public", script: ED_PUBLIC_PRESENCE),
  FeatureProbe(api: "crypto.ed25519_sign", slug: "presence-ed25519-sign", script: ED_SIGN_PRESENCE),
  FeatureProbe(api: "crypto.x25519_public", slug: "presence-x25519-public", script: X25519_PUBLIC_PRESENCE),
  FeatureProbe(api: "crypto.x25519_shared", slug: "presence-x25519-shared", script: X25519_SHARED_PRESENCE),
  FeatureProbe(api: "crypto.chacha20poly1305_seal", slug: "presence-chacha20poly1305-seal", script: CHACHA_SEAL_PRESENCE),
  FeatureProbe(api: "crypto.chacha20poly1305_open", slug: "presence-chacha20poly1305-open", script: CHACHA_OPEN_PRESENCE),
  FeatureProbe(api: "crypto.xchacha20poly1305_seal", slug: "presence-xchacha20poly1305-seal", script: XCHACHA_SEAL_PRESENCE),
  FeatureProbe(api: "crypto.xchacha20poly1305_open", slug: "presence-xchacha20poly1305-open", script: XCHACHA_OPEN_PRESENCE),
]

let check_specs: List[CheckSpec] = [
  CheckSpec(name: "ed25519_verify_rfc8032_1", requires: ["crypto.ed25519_verify"], script: ED_VERIFY_CHECK, expected: [Expectation(key: "verify", value: "true")], behavior: ""),
  CheckSpec(name: "ed25519_verify_modified_message", requires: ["crypto.ed25519_verify"], script: ED_VERIFY_MODIFIED_CHECK, expected: [Expectation(key: "verify", value: "false")], behavior: ""),
  CheckSpec(name: "ed25519_public_rfc8032_1", requires: ["crypto.ed25519_public"], script: ED_PUBLIC_CHECK, expected: [Expectation(key: "ed_public", value: ED_PUBLIC_HEX)], behavior: ""),
  CheckSpec(name: "ed25519_sign_rfc8032_1", requires: ["crypto.ed25519_sign"], script: ED_SIGN_CHECK, expected: [Expectation(key: "signature", value: ED_SIGNATURE_HEX)], behavior: ""),
  CheckSpec(name: "x25519_public_rfc7748", requires: ["crypto.x25519_public"], script: X25519_PUBLIC_CHECK, expected: [Expectation(key: "alice", value: X25519_ALICE_PUBLIC_HEX), Expectation(key: "bob", value: X25519_BOB_PUBLIC_HEX)], behavior: "note"),
  CheckSpec(name: "x25519_shared_rfc7748", requires: ["crypto.x25519_shared"], script: X25519_SHARED_CHECK, expected: [Expectation(key: "ab", value: X25519_SHARED_HEX), Expectation(key: "ba", value: X25519_SHARED_HEX)], behavior: ""),
  CheckSpec(name: "chacha20poly1305_seal_rfc8439", requires: ["crypto.chacha20poly1305_seal"], script: CHACHA_SEAL_CHECK, expected: [Expectation(key: "sealed", value: CHACHA_SEALED_HEX)], behavior: ""),
  CheckSpec(name: "chacha20poly1305_open_rfc8439", requires: ["crypto.chacha20poly1305_open"], script: CHACHA_OPEN_CHECK, expected: [Expectation(key: "open", value: CHACHA_PLAINTEXT_HEX)], behavior: ""),
  CheckSpec(name: "chacha20poly1305_open_tampered", requires: ["crypto.chacha20poly1305_open"], script: CHACHA_TAMPER_CHECK, expected: [Expectation(key: "tamper", value: "rejected")], behavior: "tamper_kind"),
  CheckSpec(name: "xchacha20poly1305_roundtrip", requires: ["crypto.xchacha20poly1305_seal", "crypto.xchacha20poly1305_open"], script: XCHACHA_ROUNDTRIP_CHECK, expected: [Expectation(key: "sealed_len", value: "41"), Expectation(key: "open", value: XCHACHA_PLAINTEXT_HEX), Expectation(key: "tamper", value: "rejected")], behavior: "tamper_kind"),
]

let root = fs.tempdir()?
let dir = root.host_path()?
defer { let _ = root.close() }

var ok = true
var present: Map[Str] = {}
for probe in feature_probes {
  let outcome = probe_presence(xsh_bin, dir, probe)?
  print f"feature={probe.api} present={outcome.state}"
  if outcome.detail != "" {
    print f"detail={probe.api} {outcome.detail}"
    ok = false
  }
  present[probe.api] = outcome.state
}
for spec in check_specs {
  let passed = run_check(xsh_bin, dir, present, spec)?
  if !passed { ok = false }
}
let keytool_passed = keytool_checks(xsh_bin, dir, keytool_bin, present)?
if !keytool_passed { ok = false }
if !ok {
  print "probe-complete result=failed"
  exit 1
}
print "probe-complete result=ok"
