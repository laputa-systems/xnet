##! Attempts a real TUNSETIFF on /dev/net/tun when the device exists; run in a
##! privileged Linux context. Prints whether the interface appeared.

use bytes
use fs
use linux
use unix

let device = p"/dev/net/tun"
if !(device.exists() ?? false) {
  print "tun-device-absent"
  exit 0
}
let fd = unix.open_fd(device, write: true)?
let name = bytes.from_text("xntun0")
let input = bytes.concat([name, bytes.zero(10)?, bytes.pack_le(4097, 2)?, bytes.zero(22)?])
let tried = try { linux.ioctl(fd, 1074025674, input, 40) }
match tried {
  Ok(out) => print f"tun-ioctl-ok out_len={out.len()}"
  Err(failure) => print f"tun-ioctl-refused {failure.message}"
}
let seen = p"/sys/class/net/xntun0" |> { |entry| entry.exists() ?? false }
print f"tun-interface-present={seen}"
let _ = unix.close_fd(fd)
