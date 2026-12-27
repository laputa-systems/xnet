##! Shows whether the guarded Linux ioctl admits TUNSETIFF; success is unexpected.

use bytes
use linux
use unix

let constants = linux.net_constants()
let fd = linux.socket(constants.AF_INET, constants.SOCK_DGRAM)?
let tried = try { linux.ioctl(fd, 1074025674, bytes.zero(40)?, 40) }
let _ = unix.close_fd(fd)
match tried {
  Ok(_) => print "tun-ioctl-accepted"
  Err(failure) => print f"tun-ioctl-refused {failure.message}"
}
