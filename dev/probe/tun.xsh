##! Attempts TUNSETIFF through the guarded Linux ioctl; the pinned runtime is
##! expected to refuse the request as not in its guarded catalogue.

use bytes
use linux
use unix

let constants = linux.net_constants()
let fd = linux.socket(constants.AF_INET, constants.SOCK_DGRAM)?
let out = linux.ioctl(fd, 1074025674, bytes.zero(40)?, 40)?
let _ = unix.close_fd(fd)
print f"tun-ioctl-accepted out_len={out.len()}"
