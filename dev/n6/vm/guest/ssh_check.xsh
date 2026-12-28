#!/bin/xsh
##! One native-XSH-SSH exec into the peer's oxish-server over the mesh
##! (N6-F-UNIT-003 drill helper; runs in the beta guest with the staged xsh).
##! Usage: xsh ssh_check.xsh HOST PORT USER KEY HOST_KEY MARKER
use fs
use ssh

let a = args
if a.len() != 6 {
  eprint "usage: ssh_check.xsh HOST PORT USER KEY HOST_KEY MARKER"
  exit 2
}
let host = a[0]
let port = a[1].parse_int() ?? 22
let user = a[2]
let key = fp"{a[3]}"
let host_key = a[4]
let marker = a[5]

match ssh.connect({host: host, port: port, user: user, key: key, host_key: host_key, timeout_ms: 10000}) {
  Ok(session) => {
    let command = f"print \"{marker}\""
    let outcome = ssh.exec(session, command, {timeout_ms: 10000})
    let _ = ssh.close(session)
    match outcome {
      Ok(result) => {
        let text = result.stdout.utf8() ?? ""
        print f"exit_code={result.exit_code} stdout={text}"
        exit 0
      }
      Err(_) => {
        print "exec-error"
        exit 4
      }
    }
  }
  Err(_) => {
    print "connect-error"
    exit 3
  }
}
