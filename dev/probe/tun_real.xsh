##! Opens /dev/net/tun when present and attempts TUNSETIFF through the guarded
##! Linux ioctl; the pinned runtime is expected to refuse the request.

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
let out = linux.ioctl(fd, 1074025674, input, 40)?
print f"tun-ioctl-accepted out_len={out.len()}"
let _ = unix.close_fd(fd)
