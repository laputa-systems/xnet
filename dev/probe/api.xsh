##! Probes the pinned xsht API catalogue for primitives the control and packet
##! paths need; prints present or missing for each query.

let queries = [
  "api:crypto.ed25519_verify", "api:crypto.ed25519_sign", "api:random.secure_bytes",
  "api:linux.socket", "api:linux.sendto", "api:linux.recvfrom", "api:linux.setsockopt_int",
  "api:linux.netlink_open", "api:linux.netlink_route_request", "api:linux.genl_family_id",
  "api:linux.ioctl", "api:linux.run_in_namespaces", "api:net.udp_bind", "api:net.listen",
  "method:TcpConnection.tls_accept", "method:TcpConnection.tls_connect", "api:sqlite.open",
]
for query in queries {
  let out = run.capture --text xsht api $query
  let line = out.stdout.lines() |> where { .starts_with("status:") } |> take(1)
  let status = if line.is_empty() { "unknown" } else { line[0].replace("status: ", with: "") }
  print f"{query} {status}"
}
