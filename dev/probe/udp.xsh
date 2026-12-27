##! Proves owner UDP sockets send and receive datagrams over loopback.

use net

let server = net.udp_bind("127.0.0.1", 0)?
let port = server.port
let client = net.udp_bind("127.0.0.1", 0)?
let sent = client.send_to(bytes.from_text("xnet-udp-probe"), "127.0.0.1", port)?
let got = server.recv_from(2s)?
assert got.data == bytes.from_text("xnet-udp-probe")
print f"udp-ok sent={sent} server_port={port} client_port={client.port} from={got.host}:{got.port}"
