#!/bin/xsh
##! Serves one file over one TCP connection on the lab LAN (N6-F-UNIT-003 drill helper).
##! Usage: xsh net_serve.xsh FILE PORT WAIT_MS
use fs
use net
use time

let a = args
if a.len() != 3 {
  eprint "usage: net_serve.xsh FILE PORT WAIT_MS"
  exit 2
}
let data = fp"{a[0]}".read_bytes()?
let port = a[1].parse_int() ?? 0
let wait_ms = a[2].parse_int() ?? 30000

match net.listen("0.0.0.0", port) {
  Ok(listener) => {
    match listener.accept(timeout: time.millis(wait_ms)) {
      Ok(connection) => {
        let _ = connection.send(data, timeout: time.millis(5000))
        let _ = connection.close()
        let _ = listener.close()
        exit 0
      }
      Err(_) => {
        let _ = listener.close()
        exit 1
      }
    }
  }
  Err(_) => exit 3
}
