# XSH networking primitives xnet needs: allocation-free receive, send and framing

Request to the XSH captain (principal steering 2027-01-02 ~10:30Z: prioritize
allocation-free networking primitives). Measured on xnet main `eaf9d87`
(XSH pin `release-07c42cdad`), threadripper, 2027-01-02. Evidence:
`dev/n6/goodput/receipts/xsh-adapter-07c4/sampler/` (`profile-table.txt`,
`profile-table.json`, `profile-sites.json`, `alpha.json`, `beta.json`,
`profile.json`) and `dev/n6/goodput/receipts/xsh-adapter-07c4/summary.md`.

## What the profile shows

Run: relay-xsh saturation with the hybrid-compiled XSH adapter (`0a721944…`,
73/77 functions compiled) and the optimized relay, 1 kHz
`XSH_NATIVE_PROFILE` sampler; sink 223.21 Mbps median under the sampler.
16,384 samples, 354 dropped, **15,364 attributed (93.8%)**, 1,020 unattributed,
compiled share of attributed samples 100%. Because 73/77 functions are now
compiled, allocation counters land on real functions.

The compiled hot path (samples / calls / cumulative allocation, rows include
callees):

| Function | Samples | Calls | Alloc (cumulative) | per call |
| --- | ---: | ---: | ---: | ---: |
| `drain_wg_nonblocking` | 832 (5.42%) | 458,873 | 42.36 GB | 92.3 kB |
| `relay_io_nonblocking` | 706 (4.60%) | 459,345 | 33.97 GB | 74.0 kB |
| `drain_underlay_nonblocking` | 529 (3.44%) | 458,832 | 31.26 GB | 68.1 kB |
| `relay_flush_tx` | 969 (6.31%) | 377,107 | 1.62 GB | 4.3 kB |
| `is_timeout` | 181 (1.18%) | 1,373,015 | 0.97 GB | 708 B |
| `relay_process_rx` | 868 (5.65%) | 22,224 | 0.69 GB | 31.2 kB |
| `wire.encode_relay` | 70 (0.46%) | 272,146 | 0.48 GB | **1,748 B** |
| `relay_queue_send` | 214 (1.39%) | 272,144 | 0.14 GB | 504 B |
| `wire.decode_relay` | 49 (0.32%) | 272,146 | 0.09 GB | 344 B |
| `looplib.decode_stream` | 49 (0.32%) | 289,081 | 0.09 GB | 294 B |
| `looplib.frame_decision` | 29 (0.19%) | 272,146 | 0.05 GB | 184 B |
| `handle_wg_datagram` | 230 (1.50%) | 272,144 | 0.05 GB | 178 B |
| `identity.name_ok` | 284 (1.85%) | 1,088,584 | 0.03 GB | 24 B |
| `mono_ms` | 63 (0.41%) | 238,196 | 0.02 GB | 98 B |
| all rows | 15,364 | 8,603,993 | **111.9 GB** | — |

The three drain functions alone record **107.6 GB** over the run. Most of it
is not payload copies: it is the pinned runtime's receive path.

## Where the bytes go (pinned XSH `07c42cdad`)

`xsh/src/runtime/eval/lowered_run/module_net_socket.rs`:

- `net_udp_recv_from` (line ~804): `let mut buffer = vec![0; MAX_DATAGRAM];`
  with `MAX_DATAGRAM = 1 << 16` — a **fresh zeroed 64 KiB buffer per call**,
  then `buffer[..count].into()` copies the datagram again, then
  `sender.ip().to_string()` allocates a `Str` host and a fresh 3-key record
  is built. 917,705 `recv_from` calls → **60.1 GB** of the 107.6 GB.
- `net_tcp_recv` (line ~284): `let mut buffer = vec![0; max_bytes];` and the
  adapter asks `want = READ_CHUNK_BYTES = 65536` → **64 KiB per `conn.recv`**,
  then `buffer.as_slice().into()` copies. 459,345 calls → **30.1 GB**.
- `net_udp_send_to` (line ~761-779): `lowered_bytes_arg(...).to_vec()` copies
  the payload, then `resolve(&host, port)` resolves the `host: Str` on every
  send (no cached address value).
- `net_tcp_send` / `net_tcp_send_some` (lines ~300, ~320): `to_vec()` copies
  the bytes to send; `send_some` on a partially sent TLS buffer copies the
  remaining slice each call.
- The timeout path allocates: `recv_from(timeout: 0ms)` / `recv(want, timeout: 0ms)`
  return `Err(.Timeout)` per empty poll. Adapter's `is_timeout` row: 1.37M
  calls, 972 MB (708 B per call — the `Error`, the `Time.millis(0)` argument,
  the record).

Adapter-side copying (xnet source, `src/adapter/loop.xsh`,
`src/contracts/wire.xsh`, `src/adapter/looplib.xsh`):

- `wire.encode_relay`: `bytes.concat([size, prefix, device_bytes, peer_bytes, payload])`
  → **1,748 B per Send frame**, 272,146 frames → 476 MB.
- `looplib.decode_stream`: `data.slice(0, total)` (copy), then
  `wire.decode_relay` does `data.slice(...)` for device, peer and payload
  (344 B per frame) and `relay_name_value` builds a `Str` per name.
- `relay_process_rx`: `session = {...session, rx: session.rx.slice(consume, rest)}`
  copies the remaining rx per frame; `relay_io_nonblocking` does
  `bytes.concat([session.rx, chunk])` per recv (copy of the whole rx buffer).
- `relay_flush_tx`: `session.tx.slice(tx_off, remaining)` copies the un-sent
  tail before `conn.send_some(pending)`.
- Record spread updates `counters = {...counters, ...}` / `session = {...session, ...}`
  allocate a fresh record per update on every datagram (`relay_queue_send`
  504 B/call, `handle_wg_datagram` 178 B/call).
- `identity.name_ok` is `pure` and still allocates 24 B/call (1.09M calls,
  26 MB) — likely the regex match state; low priority.

## Asks, in priority order

### 1. Receive without a per-call buffer: borrow from a caller/reusable buffer

```xsh
# Option A: caller-owned reusable buffer (BytesBuf/ReceiveBuffer value)
let buf = net.recv_buffer(65536)          # one allocation, reused
match sock.recv_from_into(buf, timeout: 0ms) {
  Ok(got) => { got.len; got.host; got.port }   # data lives in buf; buf.view(0, got.len)
  ...
}
# Option B: socket-owned scratch, view valid until the next recv on that socket
match sock.recv_from_view(timeout: 0ms) {
  Ok(got) => got.data.is_view()          # Bytes view into socket scratch
}
```

At minimum: no `vec![0; 65536]` per call — size the buffer from the socket's
configured receive size or a `recv_buffer_bytes` option. xnet never reads
more than its `RELAY_BYTES` (16 KiB envelope) per datagram. **This one change
removes ~90 GB of the 108 GB** (60.1 GB `recv_from` + 30.1 GB `conn.recv`).

Same for `TcpConnection`: `conn.recv_into(buf, max_bytes, timeout)` returning
a length (or a view), not a new `vec![0; max_bytes]` + copy per read.

### 2. Typed endpoint value: no `host: Str` format/parse per datagram

```xsh
match sock.recv_from(timeout: 0ms) {
  Ok(got) => got.addr          # SocketAddr value (IPv4/IPv6 + port, Copy-sized)
}
sock.send_to_addr(addr, data)  # no resolve() per send
```

Today `recv_from` formats `sender.ip().to_string()` per datagram and
`send_to(host: Str, port)` resolves the string every call; xnet's wire format
already stores endpoints as 4-byte addresses (`identity.ipv4_bytes`). A
`SocketAddr` value (constructible from bytes/text once at config parse) ends
both.

### 3. Batched datagram operations: `recvmmsg` / `sendmmsg`-style

```xsh
# drain up to N datagrams per syscall into one buffer / list of views
let batch = sock.recv_batch(max: 16, timeout: 0ms)?  # list of {data view, addr}
let sent = sock.send_batch(list_of {addr, data})?     # one syscall, partial count
```

xnet drains in a loop up to `DRAIN_BUDGET` datagrams per readiness wake
(`drain_wg_nonblocking`, `drain_underlay_nonblocking`) and sends frames from
4 flows. Batching cuts syscall count and the per-call record/err allocations.

### 4. Borrowed byte views (`Bytes.view`) and copy-free framing

- `Bytes.view(start, len) -> Bytes` — O(1) borrowed slice (the runtime
  already carries `LoweredValue::BytesView`; expose it in the language and
  accept views anywhere `Bytes` is accepted: `send_to`, `send_some`,
  `concat`, comparisons, `byte_at`).
- Frame decode: `decode_stream` / `decode_relay` should slice views, not copy
  (3 slices per frame today).
- Frame encode without assembly: a builder or scatter-gather send —
  `bytes.concat_into(buf, parts)` or `sock.send_to_parts(addr, [header, payload])`
  / `conn.send_some_parts([...])` (writev / iovec). A relay Send frame is
  `size(4) | prefix | device | peer | payload` — today `bytes.concat` copies
  the 1,200 B payload into a 1,748 B frame 272,146 times per run.
- A growable stream buffer with consume (`BytesBuf`: `append`, `view`,
  `consume(n)`) for `session.rx` so `bytes.concat([rx, chunk])` and
  `rx.slice(consume, rest)` stop copying the whole rx per recv/frame.

### 5. A non-allocating "would block" result

```xsh
# Poll-shaped result for non-blocking probes
sock.try_recv_from() -> Result[Option[Datagram], NetError]   # Ok(null) on EAGAIN
# or: recv_from(timeout: 0ms) returns Err(.WouldBlock) as an interned/zero-size error
```

Every empty poll currently allocates `Err(.Timeout)` (1.37M `is_timeout`
calls, 972 MB, 708 B/call). A `WouldBlock`/`Option` result (and a scalar
`time.millis(0)` with no allocation) removes that.

### 6. Cheap record field updates on the hot path

`counters = {...counters, field: counters.field + 1}` allocates the whole
record per update (20+ Int fields; `relay_queue_send` 504 B/call,
`handle_wg_datagram` 178 B/call). Field assignment on `var` records
(`counters.from_wg_pkts += 1`) or unboxed mutable locals would remove the
per-datagram record copies.

### 7. Lower priority

- `identity.name_ok` (pure, 24 B/call, 1.09M calls): allocate nothing in
  `rx.matches` or `Str.byte_len`.
- `mono_ms` 98 B/call (238,196 calls): `time.monotonic` result as a scalar,
  not an allocating record.

## Out of scope / not asked

- The last four uncompiled adapter functions (`identity.key_from_text`,
  `identity.key_text`, `bytes_text`, `looplib.backoff_failed`) have zero
  samples; compiling them is not where the time or allocations are.
- No new xnet feature scope; this is the measured cost of the current
  datapath.

## Evidence index

- `dev/n6/goodput/receipts/xsh-adapter-07c4/sampler/profile-table.txt` (ranked
  per-function table, 73/77 compiled, 15,364/16,384 attributed)
- `dev/n6/goodput/receipts/xsh-adapter-07c4/sampler/profile-table.json`,
  `profile-sites.json`, `alpha.json`, `beta.json`, `profile.json`
- `dev/n6/goodput/receipts/xsh-adapter-07c4/summary.md` (dual-optimized
  saturation/sweep/idle-PSS context, rebuilt binaries)
- Pinned XSH source at `release-07c42cdad`:
  `src/runtime/eval/lowered_run/module_net_socket.rs` (lines 27, 284, 300,
  320, 761, 804, 820)
