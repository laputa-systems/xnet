#!/bin/xsh
##! Prints wg0 peer state for the N6 installed-VM drill diagnostics.
use platform.linux.wg as wg

match wg.get_device("wg0") {
  Ok(device) => {
    print f"wgdiag listen_port={device.listen_port} peers={device.peers.len()}"
    for peer in device.peers {
      let endpoint = peer.endpoint ?? "-"
      print f"wgdiag peer endpoint={endpoint} last_handshake_sec={peer.last_handshake_sec} rx_bytes={peer.rx_bytes} tx_bytes={peer.tx_bytes} allowed={peer.allowed_ips.join(",")}"
    }
  }
  Err(problem) => print f"wgdiag error {problem.message}"
}
