##! Dev helper: in-process Ed25519/X25519 key generation for the N3 netns
##! harness. Prints the retired keytool key=value line format on stdout.
##!
##! Usage: xsh dev/n3/netns/keygen.xsh ed-keygen|wg-keygen

use control.keys as keys

if args.len() != 1 {
  eprint "usage: xsh dev/n3/netns/keygen.xsh ed-keygen|wg-keygen"
  exit 2
}
match args[0] {
  "ed-keygen" => {
    let pair = keys.ed_keygen()?
    print f"ed_seed={pair.seed}"
    print f"ed_public={pair.public}"
  }
  "wg-keygen" => {
    let pair = keys.wg_keygen()?
    print f"wg_private={pair.private}"
    print f"wg_public={pair.public}"
  }
  else => {
    eprint f"unknown keygen command {args[0]}"
    exit 2
  }
}
