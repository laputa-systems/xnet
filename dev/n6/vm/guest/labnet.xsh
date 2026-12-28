##! Guest lab network bootstrap for the N6 installed-VM drill.
##!
##! The installed Laputa guest (qemu-maintained profile) has two NICs: eth0 is
##! QEMU user-mode networking (slirp, DHCP from laputa-net) and eth1 is the
##! QEMU socket-netdev point-to-point LAN between the two VMs, which has no
##! DHCP. This helper brings eth1 up, assigns the static lab address from
##! lab.env through XSH rtnetlink (`platform.linux.rtnetlink`), then waits up
##! to 30 s for eth0 to acquire its slirp IPv4 address.
##!
##! Usage: `XSH_MODULE_PATH=/tmp/xnet-lab/src /tmp/xnet-lab/bin/xsh labnet.xsh`
##! Reads `<XNET_LAB_DIR or /tmp/xnet-lab>/lab.env` (`XNET_LAN_IP`).
##! Prints `eth0=<ip> eth1=<ip> XNET_LABNET_OK` and exits 0; on failure prints
##! a reason to stderr and exits 1.

use contracts.identity as id
use env
use io
use platform.linux.rtnetlink as rt
use time

const WAN_DEVICE = "eth0"
const LAN_DEVICE = "eth1"
const LAN_PREFIX = 24
const WAN_WAIT_MS = 30000

proc read_lab_env() -> Result[Map[Str], Error] {
  let lab_dir = env.get("XNET_LAB_DIR") ?? "/tmp/xnet-lab"
  let path = fp"{lab_dir}/lab.env"
  let text = path.read_text()?
  var values: Map[Str] = {}
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.is_empty() or line.starts_with("#") { continue }
    let at = line.find("=")
    if let index = at {
      let key = line[0..index].trim()
      let value = line[index + 1..line.byte_len()].trim()
      if key.starts_with("XNET_") { values[key] = value }
    }
  }
  Ok(values)
}

proc is_unicast_ipv4(text: Str) -> Bool {
  !text.is_empty() and text != "0.0.0.0" and !text.starts_with("169.254.")
}

proc run_labnet() -> Result[Unit, Error] {
  let settings = read_lab_env()?
  let lan_ip = settings.get("XNET_LAN_IP") ?? ""
  if lan_ip.is_empty() {
    fail "XNET_LAN_IP is missing from lab.env"
  }
  let links = rt.links()?
  var have_wan = false
  var have_lan = false
  var known: List[Str] = []
  for link in links {
    known = [@known, link.name]
    if link.name == WAN_DEVICE { have_wan = true }
    if link.name == LAN_DEVICE { have_lan = true }
  }
  let link_names = known |> sort() |> join(",")
  if !have_lan {
    fail f"{LAN_DEVICE} is not present (links: {link_names})"
  }
  if !have_wan {
    fail f"{WAN_DEVICE} is not present (links: {link_names})"
  }
  rt.link_up(LAN_DEVICE)?
  let lan_cidr = f"{lan_ip}/{LAN_PREFIX}"
  rt.address_add(LAN_DEVICE, lan_cidr)?
  guard let link_lan = rt.link_named(LAN_DEVICE)? else { fail f"{LAN_DEVICE} disappeared after link_up" }
  let lan_index = link_lan.ifindex
  guard let link_wan = rt.link_named(WAN_DEVICE)? else { fail f"{WAN_DEVICE} disappeared" }
  let wan_index = link_wan.ifindex
  let rows = rt.addresses()?
  var lan_ok = false
  for entry in rows {
    if entry.ifindex == lan_index and entry.family == id.V4
      and entry.address == lan_ip and entry.prefix_length == LAN_PREFIX {
      lan_ok = true
    }
  }
  if !lan_ok {
    fail f"{LAN_DEVICE} lacks {lan_cidr} after address_add"
  }
  var wan_ip = ""
  let started = time.monotonic()?
  var running = true
  while running {
    let current = rt.addresses()?
    for entry in current {
      if entry.ifindex == wan_index and entry.family == id.V4 and is_unicast_ipv4(entry.address) {
        wan_ip = entry.address
        break
      }
    }
    if !wan_ip.is_empty() { break }
    let elapsed_ms = (time.monotonic()? - started) / 1000000
    if elapsed_ms >= WAN_WAIT_MS {
      fail f"{WAN_DEVICE} did not acquire an IPv4 address within {WAN_WAIT_MS} ms"
    }
    let _ = time.sleep(time.millis(500))?
    running = true
  }
  print f"eth0={wan_ip} eth1={lan_ip} XNET_LABNET_OK"
  let _ = io.flush_stdout()
  Ok(())
}

let outcome = try { run_labnet()? }
match outcome {
  Ok(_) => exit 0,
  Err(problem) => {
    eprint f"labnet: {problem.message}"
    let _ = io.flush_stderr()
    exit 1
  }
}
