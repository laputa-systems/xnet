##! CLI front end for the xnet ingress firewall.
##!
##! Usage:
##!   xsh src/policy/apply_firewall.xsh --interface wg0 --self alpha --policy policy.json --devices devices.json
##!   xsh src/policy/apply_firewall.xsh --clear
##!
##! `devices.json` is a JSON list of contracts.policy.DeviceAddress;
##! `policy.json` is a contracts.policy.Policy. Both inputs are size-bounded
##! and validated before any kernel request. `--clear` removes the xnet table
##! and succeeds when it is absent.

use contracts.error as xerr
use contracts.policy as pol
use fs
use json
use policy.firewall

const MAX_INPUT_BYTES = 1048576

proc read_policy(path: Path) -> Result[pol.Policy, Error] {
  let info = fs.stat(path)?
  if info.size > MAX_INPUT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_INPUT_BYTES, received: info.size))
  }
  let policy = json.read(path)?.require(pol.Policy)?
  let _ = pol.validate_policy(policy)?
  Ok(policy)
}

proc read_devices(path: Path) -> Result[List[pol.DeviceAddress], Error] {
  let info = fs.stat(path)?
  if info.size > MAX_INPUT_BYTES {
    return Err(xerr.XnetError.Bounds(limit: MAX_INPUT_BYTES, received: info.size))
  }
  Ok(json.read(path)?.require()?)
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
