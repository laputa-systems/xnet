##! Dev helper: observe this host's endpoint through a STUN service.
##! Usage: xsh dev/n3/netns/stun_client.xsh SERVER_HOST SERVER_PORT TIMEOUT_MS

use contracts.control as ctl
use contracts.identity as id
use discovery.stun as stun
use time

if args.len() != 3 {
  eprint "usage: xsh dev/n3/netns/stun_client.xsh SERVER_HOST SERVER_PORT TIMEOUT_MS"
  exit 2
}
let port = args[1].parse_int() ?? -1
let timeout_ms = args[2].parse_int() ?? -1
if !id.ipv4_ok(args[0]) or port < 1 or port > 65535 or timeout_ms < 1 { exit 2 }
let observed = stun.observe(ctl.Endpoint(address: args[0], port:, family: .V4), time.millis(timeout_ms))?
print f"stun observed={observed.address}:{observed.port} family=v4"
