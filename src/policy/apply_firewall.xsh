##! CLI front end for the xnet ingress firewall.
##!
##! Usage:
##!   xsh src/policy/apply_firewall.xsh --interface wg0 --self alpha --policy policy.json --devices devices.json
##!   xsh src/policy/apply_firewall.xsh --clear
##!
##! `devices.json` is a JSON list of contracts.policy.DeviceAddress;
##! `policy.json` is a contracts.policy.Policy. Both inputs must be regular,
##! non-symlink files of at most 4 MiB; they are opened with O_NOFOLLOW and
##! O_NONBLOCK, checked with fstat, read with a byte bound before JSON decode
##! and validated before any kernel request. `--clear` removes the xnet table
##! and succeeds when it is absent.

use bytes
use contracts.error as xerr
use contracts.policy as pol
use json
use policy.firewall
use unix

const MAX_INPUT_BYTES = 4194304
const READ_CHUNK_BYTES = 65536

proc read_bounded_text(path: Path) -> Result[Str, Error] {
  let fd = unix.open_fd(path, flags: ["nofollow", "nonblock"])?
  defer unix.close_fd(fd)
  let info = unix.fd_stat(fd)?
  if info.kind != "file" {
    return Err(xerr.XnetError.Invalid(f"{path.display()} is not a regular file"))
  }
  if info.size < 0 or info.size > MAX_INPUT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_INPUT_BYTES, received: info.size))
  }
  var chunks: List[Bytes] = []
  var total = 0
  var offset = 0
  var running = true
  while running {
    var want = READ_CHUNK_BYTES
    if MAX_INPUT_BYTES + 1 - offset < want { want = MAX_INPUT_BYTES + 1 - offset }
    let chunk = unix.read_fd(fd, want)?
    if chunk.len() == 0 {
      running = false
    } else {
      offset += chunk.len()
      if offset > MAX_INPUT_BYTES {
        return Err(xerr.XnetError.Bounds(limit: MAX_INPUT_BYTES, received: offset))
      }
      chunks = [@chunks, chunk]
      total = offset
    }
  }
  let raw = if total == 0 { bytes.zero(0)? } else { bytes.concat(chunks) }
  raw.utf8()
}

proc read_policy(path: Path) -> Result[pol.Policy, Error] {
  let text = read_bounded_text(path)?
  let policy = json.decode(text)?.require(pol.Policy)?
  let _ = pol.validate_policy(policy)?
  Ok(policy)
}

proc read_devices(path: Path) -> Result[List[pol.DeviceAddress], Error] {
  let text = read_bounded_text(path)?
  Ok(json.decode(text)?.require()?)
}

proc apply_files(
  interface: Str,
  self_device: Str,
  policy_path: Str,
  devices_path: Str,
) {
  if interface == "" or self_device == "" or policy_path == "" or devices_path == "" {
    return Err(xerr.XnetError.Invalid("--interface, --self, --policy and --devices are required unless --clear is given"))
  }
  let policy = read_policy(fp"{policy_path}")?
  let devices = read_devices(fp"{devices_path}")?
  firewall.apply(interface, self_device, policy, devices)
}

cli main(
  clear = false,
  interface = "",
  self_device = "",
  policy = "",
  devices = "",
) with {
  name: "apply_firewall",
  help: "usage: xsh src/policy/apply_firewall.xsh --interface IFACE --self DEVICE --policy FILE --devices FILE | --clear",
  parameters: {
    clear: {form: "--clear"},
    interface: {form: "--interface NAME"},
    self_device: {form: "--self DEVICE"},
    policy: {form: "--policy FILE"},
    devices: {form: "--devices FILE"},
  },
} {
  let outcome = if clear {
    firewall.clear()
  } else {
    apply_files(interface, self_device, policy, devices)
  }
  match outcome {
    Ok(_) => {}
    Err(failure) => {
      eprint f"apply_firewall: {failure.message}"
      exit 1
    }
  }
}
