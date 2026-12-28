#!/bin/xsh
##! Repeats `probe <proto>-server` so the peer can run echo checks over the mesh
##! (N6-F-UNIT-003 drill helper; runs in the beta guest).
##! Usage: xsh echo_loop.xsh PROTO V4 PORT DURATION_S PROBE XSH
use process
use time

let a = args
if a.len() != 6 {
  eprint "usage: echo_loop.xsh PROTO V4 PORT DURATION_S PROBE XSH"
  exit 2
}
let proto = a[0]
let v4 = a[1]
let port = a[2]
let duration_s = a[3].parse_int() ?? 60
let probe = a[4]
let xsh = a[5]
let deadline = time.now() + duration_s * 1000

while time.now() < deadline {
  let command = process.command_argv(Path(xsh), ["xsh", probe, f"{proto}-server", v4, port, "3000"], timeout: time.millis(6000))
  match process.capture(command) {
    Ok(result) => {
      let text = result.stdout.utf8() ?? ""
      if !text.is_empty() {
        for line in text.trim().split("\n") {
          print $line
        }
      }
    }
    Err(_) => ()
  }
  let _ = time.sleep(time.millis(100))
}
