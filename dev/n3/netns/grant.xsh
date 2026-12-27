##! Dev helper: issue one relay grant for a device and write its raw token bytes.
##! Usage: xsh dev/n3/netns/grant.xsh GRANT_KEY_B64 DEVICE OUT_FILE

use contracts.identity as id
use contracts.relay as relay
use random
use time

if args.len() != 3 {
  eprint "usage: xsh dev/n3/netns/grant.xsh GRANT_KEY_B64 DEVICE OUT_FILE"
  exit 2
}
let key = id.key_from_text(args[0])?
let now_ms = time.now()
let grant = relay.issue_grant(
  key, "relay-a", args[1], random.secure_bytes(relay.NONCE_BYTES)?, now_ms, now_ms + 600000,
)?
let out = fp"{args[2]}"
out.write(grant)?
out.chmod(0o600)?
print f"grant device={args[1]} bytes={grant.len()} file={args[2]}"
