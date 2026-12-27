##! Exercises the raw Linux socket primitives: socket, bind, getsockname,
##! setsockopt IP_PKTINFO, sendto and recvfrom with an ancillary message.

use bytes
use linux
use unix

let constants = linux.net_constants()
let fd = linux.socket(constants.AF_INET, constants.SOCK_DGRAM + constants.SOCK_NONBLOCK, constants.IPPROTO_UDP)?
let bound = linux.bind(fd, {family: "inet", address: "127.0.0.1", port: 0, scope_id: 0})
let me = linux.getsockname(fd)?
linux.setsockopt_int(fd, constants.IPPROTO_IP, constants.IP_PKTINFO, 1)?
let payload = bytes.from_text("xnet-linux-udp-probe")
let sent = linux.sendto(fd, payload, {family: "inet", address: "127.0.0.1", port: me.port, scope_id: 0})?
let got = linux.recvfrom(fd, 2048, flags: constants.MSG_DONTWAIT)?
let _ = unix.close_fd(fd)
assert got.data == payload
assert got.control.len() >= 1
print f"linux-udp-ok bound={bound is Ok(_)} local={me.address}:{me.port} sent={sent} control={got.control.len()} first_type={got.control[0].type}"
