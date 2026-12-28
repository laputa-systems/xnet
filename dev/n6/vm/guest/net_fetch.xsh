#!/bin/xsh
##! Fetches one file over one TCP connection from the lab LAN (N6-F-UNIT-003 drill helper).
##! Usage: xsh net_fetch.xsh HOST PORT OUT_PATH TIMEOUT_MS
use bytes
use fs
use net
use time

let a = args
if a.len() != 4 {
  eprint "usage: net_fetch.xsh HOST PORT OUT_PATH TIMEOUT_MS"
  exit 2
}
let host = a[0]
let port = a[1].parse_int() ?? 0
let out_path = fp"{a[2]}"
let timeout_ms = a[3].parse_int() ?? 5000

match net.connect(host, port, timeout: time.millis(timeout_ms)) {
  Ok(connection) => {
    var data = bytes.zero(0)?
    var done = false
    while !done {
      match connection.recv(65536, timeout: time.millis(timeout_ms)) {
        Ok(chunk) => {
          if chunk.len() == 0 {
            done = true
          } else {
            data = bytes.concat([data, chunk])
          }
        }
        Err(_) => done = true
      }
    }
    let _ = connection.close()
    if data.len() == 0 { exit 4 }
    out_path.write(data)?
    exit 0
  }
  Err(_) => exit 3
}
