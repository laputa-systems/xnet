//! Dev-only compiled UDP saturation traffic generator for xnet throughput
//! measurements (`N5-E-BENCH-002` / `N6-B-UNIT-003` receipts).
//!
//! The interpreted XSH `net_bench` probe is paced (1 ms per 20 packets, ~170
//! Mbps offered) and cannot drive a datapath to saturation. This binary is a
//! std-only Rust generator with a tight send/recv loop:
//!
//! - `sink`: receive datagrams, decode the 8-byte little-endian sequence
//!   number at offset 0, report sink-received goodput over the first-to-last
//!   packet window, sequence-gap loss, reordering and duplicates.
//!   `--wait-for-one` passes `MSG_WAITFORONE` to `recvmmsg` so a partial tail
//!   does not wait out the 200 ms socket read timeout (used by the paced
//!   sweep; default sink behavior is unchanged).
//! - `blast`: send datagrams as fast as possible (or for a bounded duration)
//!   and report offered goodput and send errors; `--rate-mbps F` paces the
//!   offered payload rate with a token bucket over the batched sends.
//! - `echo-server` / `echo-client`: 64-byte request/response RTT probe with
//!   the shape of `net_bench` `rtt64x500` (500 samples at 1 ms spacing).
//! - `selftest`: in-process loopback checks for the sink/blast accounting
//!   (including a deliberate skipped sequence) and the echo mode.
//!
//! Each process reports its own user+system CPU time from `getrusage`, so
//! CPU per GiB is the generator's real cost. A unit of "payload bytes" is
//! the datagram size on the wire inside the tunnel (the sequence header is
//! part of the payload, so a 1200-byte datagram is 1200 payload bytes, the
//! same accounting as `net_bench`). Lab measurement tool only; no product
//! claim.

use std::env;
use std::io::Write as _;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const SEQ_BYTES: usize = 8;
const GIB: f64 = 1073741824.0;

fn usage() -> ! {
    eprintln!("usage:");
    eprintln!("  goodput sink --bind HOST:PORT [--count N] [--idle-ms N] [--max-ms N] [--rcvbuf BYTES] [--wait-for-one]");
    eprintln!("  goodput blast --dst HOST:PORT [--local HOST[:PORT]] [--payload BYTES]");
    eprintln!("      [--count N] [--duration-ms N] [--sndbuf BYTES] [--rate-mbps F]");
    eprintln!("  goodput echo-server --bind HOST:PORT [--count N]");
    eprintln!("  goodput echo-client --dst HOST:PORT [--local HOST[:PORT]] [--payload BYTES]");
    eprintln!("      [--count N] [--interval-us N]");
    eprintln!("  goodput selftest [--count N] [--payload BYTES]");
    std::process::exit(2);
}

fn next_value(args: &[String], index: &mut usize, option: &str) -> String {
    if *index + 1 >= args.len() {
        eprintln!("{option} requires a value");
        usage();
    }
    let value = args[*index + 1].clone();
    *index += 2;
    value
}

fn parse_u64(text: &str, option: &str) -> u64 {
    text.parse::<u64>().unwrap_or_else(|_| {
        eprintln!("{option} requires a non-negative integer, got {text}");
        usage();
    })
}

fn parse_i32(text: &str, option: &str) -> i32 {
    text.parse::<i32>().unwrap_or_else(|_| {
        eprintln!("{option} requires an integer, got {text}");
        usage();
    })
}

fn parse_f64(text: &str, option: &str) -> f64 {
    text.parse::<f64>().unwrap_or_else(|_| {
        eprintln!("{option} requires a number, got {text}");
        usage();
    })
}

fn resolve(addr: &str) -> SocketAddr {
    match addr.to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(found) => found,
            None => {
                eprintln!("cannot resolve address {addr}");
                usage();
            }
        },
        Err(problem) => {
            eprintln!("cannot resolve address {addr}: {problem}");
            usage();
        }
    }
}

fn bind_addr(local: Option<&str>) -> String {
    match local {
        Some(text) if text.contains(':') => text.to_string(),
        Some(text) => format!("{text}:0"),
        None => "0.0.0.0:0".to_string(),
    }
}

fn format_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

// getrusage(RUSAGE_SELF) on Linux: two timevals followed by 14 longs. The
// microsecond precision is needed because a short saturation run is well
// under a /proc stat tick.
#[cfg(target_os = "linux")]
fn cpu_ms() -> (f64, f64) {
    #[repr(C)]
    struct Timeval {
        tv_sec: i64,
        tv_usec: i64,
    }
    #[repr(C)]
    struct Rusage {
        ru_utime: Timeval,
        ru_stime: Timeval,
        rest: [i64; 14],
    }
    extern "C" {
        fn getrusage(who: i32, usage: *mut Rusage) -> i32;
    }
    const RUSAGE_SELF: i32 = 0;
    let mut usage = Rusage {
        ru_utime: Timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        ru_stime: Timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        rest: [0; 14],
    };
    let rc = unsafe { getrusage(RUSAGE_SELF, &mut usage) };
    if rc == 0 {
        let user = usage.ru_utime.tv_sec as f64 * 1000.0 + usage.ru_utime.tv_usec as f64 / 1000.0;
        let sys = usage.ru_stime.tv_sec as f64 * 1000.0 + usage.ru_stime.tv_usec as f64 / 1000.0;
        (user, sys)
    } else {
        (0.0, 0.0)
    }
}

#[cfg(not(target_os = "linux"))]
fn cpu_ms() -> (f64, f64) {
    (0.0, 0.0)
}

// Linux SOL_SOCKET / SO_SNDBUF / SO_RCVBUF. Buffers are best-effort: the
// kernel clamps them to net.core.{r,w}mem_max, and the harness raises those
// per-namespace sysctls when it wants multi-MiB queues.
#[cfg(target_os = "linux")]
fn set_buf(sock: &UdpSocket, optname: i32, bytes: i32) {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32)
            -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    let fd = sock.as_raw_fd();
    let value = bytes;
    unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            optname,
            &value as *const i32 as *const u8,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

// SO_RCVBUFFORCE (33) / SO_SNDBUFFORCE (32) bypass net.core.{r,w}mem_max
// and need CAP_NET_ADMIN in the owning user namespace; the harness runs
// inside a privileged container so a multi-MiB socket buffer is available
// without changing sysctls (which the container's /proc/sys does not allow).
#[cfg(target_os = "linux")]
fn set_rcvbuf(sock: &UdpSocket, bytes: i32) {
    set_buf(sock, 33, bytes);
    if get_rcvbuf(sock) < bytes {
        set_buf(sock, 8, bytes);
    }
}

#[cfg(target_os = "linux")]
fn set_sndbuf(sock: &UdpSocket, bytes: i32) {
    set_buf(sock, 32, bytes);
    if get_sndbuf(sock) < bytes {
        set_buf(sock, 7, bytes);
    }
}

#[cfg(not(target_os = "linux"))]
fn set_rcvbuf(_sock: &UdpSocket, _bytes: i32) {}

#[cfg(not(target_os = "linux"))]
fn set_sndbuf(_sock: &UdpSocket, _bytes: i32) {}

#[cfg(target_os = "linux")]
fn get_rcvbuf(sock: &UdpSocket) -> i32 {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut u8, optlen: *mut u32)
            -> i32;
    }
    let mut value: i32 = 0;
    let mut len: u32 = 4;
    unsafe {
        if getsockopt(sock.as_raw_fd(), 1, 8, &mut value as *mut i32 as *mut u8, &mut len) == 0 {
            value
        } else {
            0
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn get_rcvbuf(_sock: &UdpSocket) -> i32 {
    0
}

#[cfg(target_os = "linux")]
fn get_sndbuf(sock: &UdpSocket) -> i32 {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut u8, optlen: *mut u32)
            -> i32;
    }
    let mut value: i32 = 0;
    let mut len: u32 = 4;
    unsafe {
        if getsockopt(sock.as_raw_fd(), 1, 7, &mut value as *mut i32 as *mut u8, &mut len) == 0 {
            value
        } else {
            0
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn get_sndbuf(_sock: &UdpSocket) -> i32 {
    0
}

// Batched UDP I/O through sendmmsg/recvmmsg on Linux IPv4 sockets. A single
// syscall moves up to BATCH datagrams, which lifts the generator well above
// the measured datapaths (single-packet sendto/recvfrom caps out around
// 0.5-0.7 Mpps on threadripper, ~5-6 Gbps at 1200 B).
const BATCH: usize = 64;
const RECV_SLOT: usize = 2048;
// Linux MSG_WAITFORONE: recvmmsg returns as soon as one datagram is available
// instead of waiting for the full vlen batch (or the socket read timeout).
const MSG_WAITFORONE: i32 = 0x10000;

#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *const u8,
    msg_namelen: u32,
    _pad1: u32,
    msg_iov: *mut Iovec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    _pad2: i32,
}

#[repr(C)]
struct MMshdr {
    msg_hdr: MsgHdr,
    msg_len: u32,
    _pad: u32,
}

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

fn empty_msghdr(name: *const u8, namelen: u32, iov: *mut Iovec) -> MsgHdr {
    MsgHdr {
        msg_name: name,
        msg_namelen: namelen,
        _pad1: 0,
        msg_iov: iov,
        msg_iovlen: 1,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
        _pad2: 0,
    }
}

struct SendBatch {
    bufs: Vec<u8>,
    iovecs: Vec<Iovec>,
    msgs: Vec<MMshdr>,
    dst: Vec<u8>,
    #[cfg(not(target_os = "linux"))]
    dst_addr: SocketAddr,
    per: usize,
    slots: usize,
}

impl SendBatch {
    fn new(per: usize, dst: SocketAddr) -> Self {
        let slots = BATCH;
        let mut bufs = vec![0u8; slots * per];
        fill_pattern(&mut bufs);
        let mut iovecs: Vec<Iovec> = Vec::with_capacity(slots);
        let base = bufs.as_mut_ptr();
        for index in 0..slots {
            iovecs.push(Iovec {
                iov_base: unsafe { base.add(index * per) },
                iov_len: per,
            });
        }
        let mut dst_bytes: Vec<u8> = vec![0u8; 16];
        match dst {
            SocketAddr::V4(v4) => {
                let sa = SockAddrIn {
                    sin_family: 2,
                    sin_port: v4.port().to_be(),
                    sin_addr: v4.ip().octets(),
                    sin_zero: [0; 8],
                };
                let raw = unsafe {
                    std::slice::from_raw_parts(
                        &sa as *const SockAddrIn as *const u8,
                        std::mem::size_of::<SockAddrIn>(),
                    )
                };
                dst_bytes[..raw.len()].copy_from_slice(raw);
            }
            SocketAddr::V6(_) => {}
        }
        let iov_ptr = iovecs.as_mut_ptr();
        let dst_ptr = dst_bytes.as_ptr();
        let mut msgs: Vec<MMshdr> = Vec::with_capacity(slots);
        for index in 0..slots {
            let header = empty_msghdr(
                dst_ptr,
                16,
                unsafe { iov_ptr.add(index) },
            );
            msgs.push(MMshdr {
                msg_hdr: header,
                msg_len: 0,
                _pad: 0,
            });
        }
        SendBatch {
            bufs,
            iovecs,
            msgs,
            dst: dst_bytes,
            #[cfg(not(target_os = "linux"))]
            dst_addr: dst,
            per,
            slots,
        }
    }

    fn put_seq(&mut self, slot: usize, seq: u64) {
        let offset = slot * self.per;
        self.bufs[offset..offset + 8].copy_from_slice(&seq.to_le_bytes());
    }

    #[cfg(target_os = "linux")]
    fn send(&mut self, sock: &UdpSocket, slots: usize) -> i32 {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn sendmmsg(
                fd: i32,
                msgvec: *mut MMshdr,
                vlen: u32,
                flags: i32,
            ) -> i32;
        }
        let _ = self.dst.len();
        let _ = &self.iovecs;
        let _ = &self.msgs;
        unsafe {
            sendmmsg(
                sock.as_raw_fd(),
                self.msgs.as_mut_ptr(),
                slots as u32,
                0,
            )
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn send(&mut self, sock: &UdpSocket, slots: usize) -> i32 {
        let mut sent = 0i32;
        for slot in 0..slots {
            let offset = slot * self.per;
            if sock
                .send_to(&self.bufs[offset..offset + self.per], self.dst_addr)
                .is_ok()
            {
                sent += 1;
            }
        }
        sent
    }
}

struct RecvBatch {
    bufs: Vec<u8>,
    iovecs: Vec<Iovec>,
    msgs: Vec<MMshdr>,
}

impl RecvBatch {
    fn new() -> Self {
        let slots = BATCH;
        let bufs = vec![0u8; slots * RECV_SLOT];
        let base = bufs.as_ptr() as *mut u8;
        let mut iovecs: Vec<Iovec> = Vec::with_capacity(slots);
        for index in 0..slots {
            iovecs.push(Iovec {
                iov_base: unsafe { base.add(index * RECV_SLOT) },
                iov_len: RECV_SLOT,
            });
        }
        let iov_ptr = iovecs.as_mut_ptr();
        let mut msgs: Vec<MMshdr> = Vec::with_capacity(slots);
        for index in 0..slots {
            let header = empty_msghdr(std::ptr::null(), 0, unsafe { iov_ptr.add(index) });
            msgs.push(MMshdr {
                msg_hdr: header,
                msg_len: 0,
                _pad: 0,
            });
        }
        RecvBatch {
            bufs,
            iovecs,
            msgs,
        }
    }

    #[cfg(target_os = "linux")]
    fn recv(&mut self, sock: &UdpSocket, flags: i32) -> i32 {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn recvmmsg(
                fd: i32,
                msgvec: *mut MMshdr,
                vlen: u32,
                flags: i32,
                timeout: *const u8,
            ) -> i32;
        }
        for msg in self.msgs.iter_mut() {
            msg.msg_len = 0;
            msg.msg_hdr.msg_namelen = 0;
            msg.msg_hdr.msg_flags = 0;
            msg.msg_hdr.msg_control = std::ptr::null_mut();
            msg.msg_hdr.msg_controllen = 0;
        }
        let _ = &self.iovecs;
        unsafe {
            recvmmsg(
                sock.as_raw_fd(),
                self.msgs.as_mut_ptr(),
                BATCH as u32,
                flags,
                std::ptr::null(),
            )
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn recv(&mut self, _sock: &UdpSocket, _flags: i32) -> i32 {
        -1
    }
}

#[derive(Default)]
struct Seen {
    words: Vec<u64>,
}

impl Seen {
    fn new(capacity_hint: u64) -> Self {
        let words = ((capacity_hint / 64) + 2) as usize;
        Seen {
            words: vec![0u64; words],
        }
    }

    fn grow(&mut self, seq: u64) {
        let words = (seq / 64 + 2) as usize;
        if self.words.len() < words {
            self.words.resize(words, 0);
        }
    }

    fn test(&self, seq: u64) -> bool {
        let index = (seq / 64) as usize;
        if index >= self.words.len() {
            return false;
        }
        (self.words[index] & (1u64 << (seq % 64))) != 0
    }

    fn set(&mut self, seq: u64) {
        self.grow(seq);
        let index = (seq / 64) as usize;
        self.words[index] |= 1u64 << (seq % 64);
    }
}

struct SinkResult {
    received: u64,
    unique: u64,
    malformed: u64,
    bytes: u64,
    elapsed_ms: f64,
    goodput_mbps: f64,
    pps: f64,
    first_seq: u64,
    max_seq: u64,
    gaps: u64,
    out_of_order: u64,
    duplicates: u64,
    cpu_user_ms: f64,
    cpu_sys_ms: f64,
}

fn run_sink(
    sock: &UdpSocket,
    requested: u64,
    idle_ms: u64,
    max_ms: u64,
    wait_for_one: bool,
    progress: Option<&AtomicU64>,
) -> Result<SinkResult, String> {
    let mut buf = [0u8; 2048];
    let mut seen = Seen::new(if requested > 0 {
        requested.min(4_000_000)
    } else {
        1_000_000
    });
    let mut received: u64 = 0;
    let mut unique: u64 = 0;
    let mut malformed: u64 = 0;
    let mut bytes: u64 = 0;
    let mut out_of_order: u64 = 0;
    let mut duplicates: u64 = 0;
    let mut first_seq: Option<u64> = None;
    let mut max_seq: u64 = 0;
    let mut first_at: Option<Instant> = None;
    let mut last_at: Option<Instant> = None;
    let deadline = Instant::now() + Duration::from_millis(max_ms.max(1));
    let (cpu_user_start, cpu_sys_start) = cpu_ms();
    let mut batch: Option<RecvBatch> = if cfg!(target_os = "linux") {
        Some(RecvBatch::new())
    } else {
        None
    };
    let finished = false;

    while !finished {
        let mut record = |data: &[u8]| {
            let now = Instant::now();
            if data.len() < SEQ_BYTES {
                malformed += 1;
                return;
            }
            received += 1;
            bytes += data.len() as u64;
            if first_at.is_none() {
                first_at = Some(now);
            }
            last_at = Some(now);
            let seq = u64::from_le_bytes(data[0..8].try_into().unwrap());
            match first_seq {
                None => {
                    first_seq = Some(seq);
                    max_seq = seq;
                }
                Some(_) => {
                    if seq > max_seq {
                        max_seq = seq;
                    } else if seq < max_seq {
                        out_of_order += 1;
                    }
                }
            }
            if seen.test(seq) {
                duplicates += 1;
            } else {
                seen.set(seq);
                unique += 1;
                if let Some(counter) = progress {
                    counter.store(unique, Ordering::Relaxed);
                }
            }
        };
        if let Some(ref mut rb) = batch {
            let recv_flags = if wait_for_one { MSG_WAITFORONE } else { 0 };
            let got = rb.recv(sock, recv_flags);
            if got > 0 {
                for index in 0..got as usize {
                    let offset = index * RECV_SLOT;
                    let len = rb.msgs[index].msg_len as usize;
                    record(&rb.bufs[offset..offset + len]);
                }
            } else if got < 0 {
                use std::io::Error;
                let err = Error::last_os_error();
                use std::io::ErrorKind;
                match err.kind() {
                    ErrorKind::WouldBlock | ErrorKind::TimedOut => {}
                    ErrorKind::Interrupted => continue,
                    _ => return Err(format!("recvmmsg failed: {err}")),
                }
            }
        } else {
            match sock.recv_from(&mut buf) {
                Ok((len, _from)) => record(&buf[..len]),
                Err(problem) => {
                    use std::io::ErrorKind;
                    match problem.kind() {
                        ErrorKind::WouldBlock | ErrorKind::TimedOut => {}
                        ErrorKind::Interrupted => continue,
                        _ => return Err(format!("recv_from failed: {problem}")),
                    }
                }
            }
        }
        if requested > 0 && unique >= requested {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if let Some(last) = last_at {
            if now.duration_since(last) >= Duration::from_millis(idle_ms) {
                break;
            }
        }
    }

    let (cpu_user_end, cpu_sys_end) = cpu_ms();
    let elapsed_ms = match (first_at, last_at) {
        (Some(start), Some(end)) => end.duration_since(start).as_secs_f64() * 1000.0,
        _ => 0.0,
    };
    let goodput_mbps = if elapsed_ms > 0.0 {
        bytes as f64 * 8.0 / (elapsed_ms * 1000.0)
    } else {
        0.0
    };
    let pps = if elapsed_ms > 0.0 {
        received as f64 * 1000.0 / elapsed_ms
    } else {
        0.0
    };
    let gaps = match first_seq {
        Some(first) if unique > 0 => (max_seq - first + 1).saturating_sub(unique),
        _ => 0,
    };
    Ok(SinkResult {
        received,
        unique,
        malformed,
        bytes,
        elapsed_ms,
        goodput_mbps,
        pps,
        first_seq: first_seq.unwrap_or(0),
        max_seq,
        gaps,
        out_of_order,
        duplicates,
        cpu_user_ms: cpu_user_end - cpu_user_start,
        cpu_sys_ms: cpu_sys_end - cpu_sys_start,
    })
}

struct BlastResult {
    sent: u64,
    bytes: u64,
    elapsed_ms: f64,
    sent_window_ms: f64,
    offered_mbps: f64,
    pps: f64,
    send_errors: u64,
    rate_target_mbps: f64,
    rate_actual_mbps: f64,
    cpu_user_ms: f64,
    cpu_sys_ms: f64,
}

// Token-bucket pacer for `blast --rate-mbps`. The bucket refills with wall
// time from a monotonic `Instant`, releases whole datagrams in bursts and
// sleeps to the deadline instead of spinning. A wake-up burst is about 3 ms
// of offered payload (at least one datagram): the receiver processes a burst
// in a few microseconds, but a blocked `recvmmsg` costs a scheduler wake-up,
// so shorter inter-burst gaps let a paced blast outrun the sink and stretch
// the sink's first-to-last read window. The bucket holds one extra
// millisecond of credit so timer overshoot is spent on the next burst
// instead of lowering the rate.
struct Pacer {
    bytes_per_sec: f64,
    payload: f64,
    target_bytes: f64,
    capacity_bytes: f64,
    tokens: f64,
    awake: bool,
    last_refill: Instant,
}

impl Pacer {
    fn new(rate_mbps: f64, payload: usize) -> Self {
        let bytes_per_sec = rate_mbps * 1_000_000.0 / 8.0;
        let payload_f = payload.max(1) as f64;
        let target_bytes = (bytes_per_sec * 0.003).max(payload_f);
        let capacity_bytes = target_bytes + bytes_per_sec * 0.001 + payload_f;
        Pacer {
            bytes_per_sec,
            payload: payload_f,
            target_bytes,
            capacity_bytes,
            tokens: target_bytes,
            awake: false,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, now: Instant) {
        let delta = now.duration_since(self.last_refill).as_secs_f64();
        if delta > 0.0 {
            self.tokens = (self.tokens + delta * self.bytes_per_sec).min(self.capacity_bytes);
        }
        self.last_refill = now;
    }

    // True when the caller may release datagrams now: either a wake-up burst
    // is in progress, or enough tokens accumulated to start one.
    fn ready(&mut self) -> bool {
        self.refill(Instant::now());
        if !self.awake && self.tokens >= self.target_bytes {
            self.awake = true;
        }
        self.awake
    }

    // Releases up to max_slots datagrams from the bucket; 0 ends the burst.
    fn release(&mut self, max_slots: usize) -> usize {
        let available = (self.tokens / self.payload).floor() as usize;
        if available == 0 {
            self.awake = false;
            return 0;
        }
        let slots = available.min(max_slots.max(1));
        self.tokens -= slots as f64 * self.payload;
        slots
    }

    fn wait_secs(&self) -> f64 {
        if self.tokens >= self.target_bytes {
            0.0
        } else {
            (self.target_bytes - self.tokens) / self.bytes_per_sec
        }
    }
}

fn fill_pattern(buf: &mut [u8]) {
    for (index, byte) in buf.iter_mut().enumerate() {
        *byte = ((index as u32 * 31 + 7) & 0xff) as u8;
    }
}

#[allow(clippy::too_many_arguments)]
fn run_blast(
    sock: &UdpSocket,
    dst: SocketAddr,
    payload: usize,
    count: u64,
    duration_ms: u64,
    start_seq: u64,
    skip_seq: Option<u64>,
    pause_every: u64,
    pause_us: u64,
    progress: Option<&AtomicU64>,
    max_batch: usize,
    rate_mbps: f64,
) -> Result<BlastResult, String> {
    let started = Instant::now();
    let duration = if duration_ms > 0 {
        Some(Duration::from_millis(duration_ms))
    } else {
        None
    };
    let paced = rate_mbps > 0.0;
    let (cpu_user_start, cpu_sys_start) = cpu_ms();
    let mut attempted: u64 = 0;
    let mut sent: u64 = 0;
    let mut send_errors: u64 = 0;
    let mut first_sent_at: Option<Instant> = None;
    let mut last_sent_at: Option<Instant> = None;
    let mut used_batch = false;
    if cfg!(target_os = "linux") {
        if let SocketAddr::V4(_) = dst {
            used_batch = true;
            let mut sb = SendBatch::new(payload.max(SEQ_BYTES), dst);
            let slots_cap = max_batch.min(BATCH).max(1);
            let mut pacer = if paced {
                Some(Pacer::new(rate_mbps, payload.max(SEQ_BYTES)))
            } else {
                None
            };
            loop {
                if count > 0 && attempted >= count {
                    break;
                }
                if let Some(limit) = duration {
                    if started.elapsed() >= limit {
                        break;
                    }
                }
                let mut this_cap = slots_cap;
                if let Some(ref mut bucket) = pacer {
                    if !bucket.ready() {
                        let mut wait = Duration::from_secs_f64(bucket.wait_secs().max(0.0));
                        if let Some(limit) = duration {
                            let elapsed = started.elapsed();
                            if elapsed >= limit {
                                break;
                            }
                            let remaining = limit - elapsed;
                            if wait > remaining {
                                wait = remaining;
                            }
                        }
                        if !wait.is_zero() {
                            thread::sleep(wait);
                        }
                        continue;
                    }
                    let allowed = bucket.release(slots_cap);
                    if allowed == 0 {
                        continue;
                    }
                    this_cap = allowed;
                }
                let mut slots = 0usize;
                while slots < this_cap && (count == 0 || attempted < count) {
                    let seq = start_seq + attempted;
                    attempted += 1;
                    if skip_seq == Some(seq) {
                        continue;
                    }
                    sb.put_seq(slots, seq);
                    slots += 1;
                }
                if slots == 0 {
                    break;
                }
                let ret = sb.send(sock, slots);
                let sent_at = Instant::now();
                if ret >= 0 {
                    let done = ret as usize;
                    sent += done as u64;
                    if done > 0 {
                        if first_sent_at.is_none() {
                            first_sent_at = Some(sent_at);
                        }
                        last_sent_at = Some(sent_at);
                    }
                    if done < slots {
                        send_errors += (slots - done) as u64;
                    }
                } else {
                    send_errors += slots as u64;
                }
                let pause_due = pause_every > 0 && attempted / pause_every > (attempted - slots as u64) / pause_every;
                if pause_due {
                    match progress {
                        Some(counter) => {
                            let mut spins = 0;
                            while counter.load(Ordering::Relaxed) < sent && spins < 5000 {
                                thread::sleep(Duration::from_micros(100));
                                spins += 1;
                            }
                        }
                        None => thread::sleep(Duration::from_micros(pause_us)),
                    }
                }
            }
        }
    }
    if !used_batch {
        let mut buf = vec![0u8; payload];
        fill_pattern(&mut buf);
        let mut pacer = if paced {
            Some(Pacer::new(rate_mbps, payload.max(SEQ_BYTES)))
        } else {
            None
        };
        loop {
            if count > 0 && attempted >= count {
                break;
            }
            if paced {
                if let Some(limit) = duration {
                    if started.elapsed() >= limit {
                        break;
                    }
                }
                if let Some(ref mut bucket) = pacer {
                    if !bucket.ready() {
                        let mut wait = Duration::from_secs_f64(bucket.wait_secs().max(0.0));
                        if let Some(limit) = duration {
                            let elapsed = started.elapsed();
                            if elapsed >= limit {
                                break;
                            }
                            let remaining = limit - elapsed;
                            if wait > remaining {
                                wait = remaining;
                            }
                        }
                        if !wait.is_zero() {
                            thread::sleep(wait);
                        }
                        continue;
                    }
                    if bucket.release(1) == 0 {
                        continue;
                    }
                }
            } else if let Some(limit) = duration {
                if attempted & 63 == 0 && started.elapsed() >= limit {
                    break;
                }
            }
            let seq = start_seq + attempted;
            attempted += 1;
            if skip_seq == Some(seq) {
                continue;
            }
            buf[0..8].copy_from_slice(&seq.to_le_bytes());
            match sock.send_to(&buf, dst) {
                Ok(_) => {
                    sent += 1;
                    let sent_at = Instant::now();
                    if first_sent_at.is_none() {
                        first_sent_at = Some(sent_at);
                    }
                    last_sent_at = Some(sent_at);
                }
                Err(_) => send_errors += 1,
            }
            let pause_due = pause_every > 0 && attempted % pause_every == 0;
            if pause_due {
                match progress {
                    Some(counter) => {
                        while counter.load(Ordering::Relaxed) < sent {
                            thread::sleep(Duration::from_micros(100));
                        }
                    }
                    None => thread::sleep(Duration::from_micros(pause_us)),
                }
            }
        }
    }
    let finished = Instant::now();
    let (cpu_user_end, cpu_sys_end) = cpu_ms();
    let elapsed_ms = finished.duration_since(started).as_secs_f64() * 1000.0;
    let bytes = sent * payload as u64;
    let sent_window_ms = match (first_sent_at, last_sent_at) {
        (Some(first), Some(last)) => last.duration_since(first).as_secs_f64() * 1000.0,
        _ => 0.0,
    };
    let paced_window_ms = if sent_window_ms > 0.0 {
        sent_window_ms
    } else {
        elapsed_ms
    };
    let offered_mbps = if paced {
        if paced_window_ms > 0.0 {
            bytes as f64 * 8.0 / (paced_window_ms * 1000.0)
        } else {
            0.0
        }
    } else if elapsed_ms > 0.0 {
        bytes as f64 * 8.0 / (elapsed_ms * 1000.0)
    } else {
        0.0
    };
    let rate_target_mbps = if paced { rate_mbps } else { 0.0 };
    let rate_actual_mbps = if paced { offered_mbps } else { 0.0 };
    let pps = if elapsed_ms > 0.0 {
        sent as f64 * 1000.0 / elapsed_ms
    } else {
        0.0
    };
    Ok(BlastResult {
        sent,
        bytes,
        elapsed_ms,
        sent_window_ms,
        offered_mbps,
        pps,
        send_errors,
        rate_target_mbps,
        rate_actual_mbps,
        cpu_user_ms: cpu_user_end - cpu_user_start,
        cpu_sys_ms: cpu_sys_end - cpu_sys_start,
    })
}

fn cmd_sink(args: &[String]) {
    let mut bind = String::new();
    let mut count: u64 = 0;
    let mut idle_ms: u64 = 500;
    let mut max_ms: u64 = 60000;
    let mut rcvbuf: i32 = 16 * 1024 * 1024;
    let mut wait_for_one = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--bind" => {
                bind = next_value(args, &mut index, "--bind");
            }
            "--count" => {
                count = parse_u64(&next_value(args, &mut index, "--count"), "--count");
            }
            "--idle-ms" => {
                idle_ms = parse_u64(&next_value(args, &mut index, "--idle-ms"), "--idle-ms");
            }
            "--max-ms" => {
                max_ms = parse_u64(&next_value(args, &mut index, "--max-ms"), "--max-ms");
            }
            "--rcvbuf" => {
                rcvbuf = parse_i32(&next_value(args, &mut index, "--rcvbuf"), "--rcvbuf");
            }
            "--wait-for-one" => {
                wait_for_one = true;
                index += 1;
            }
            other => {
                eprintln!("sink: unknown option {other}");
                usage();
            }
        }
    }
    if bind.is_empty() {
        eprintln!("sink: --bind is required");
        usage();
    }
    let sock = match UdpSocket::bind(&bind) {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("sink: bind {bind} failed: {problem}");
            std::process::exit(1);
        }
    };
    set_rcvbuf(&sock, rcvbuf);
    if let Err(problem) = sock.set_read_timeout(Some(Duration::from_millis(200))) {
        eprintln!("sink: set_read_timeout failed: {problem}");
        std::process::exit(1);
    }
    let local = match sock.local_addr() {
        Ok(addr) => addr,
        Err(problem) => {
            eprintln!("sink: local_addr failed: {problem}");
            std::process::exit(1);
        }
    };
    println!("ready addr={}", format_addr(local));
    let _ = std::io::stdout().flush();
    match run_sink(&sock, count, idle_ms, max_ms, wait_for_one, None) {
        Ok(result) => {
            let cpu_ms = result.cpu_user_ms + result.cpu_sys_ms;
            let cpu_ms_per_gib = if result.bytes > 0 {
                cpu_ms / (result.bytes as f64 / GIB)
            } else {
                0.0
            };
            println!(
                "result mode=sink received={} unique={} requested={} malformed={} bytes={} elapsed_ms={:.3} goodput_mbps={:.2} pps={:.1} first_seq={} max_seq={} seq_gaps={} out_of_order={} duplicates={} cpu_user_ms={:.3} cpu_sys_ms={:.3} cpu_ms={:.3} cpu_ms_per_gib={:.2}",
                result.received,
                result.unique,
                count,
                result.malformed,
                result.bytes,
                result.elapsed_ms,
                result.goodput_mbps,
                result.pps,
                result.first_seq,
                result.max_seq,
                result.gaps,
                result.out_of_order,
                result.duplicates,
                result.cpu_user_ms,
                result.cpu_sys_ms,
                cpu_ms,
                cpu_ms_per_gib,
            );
            let _ = std::io::stdout().flush();
        }
        Err(problem) => {
            eprintln!("sink: {problem}");
            std::process::exit(1);
        }
    }
}

fn cmd_blast(args: &[String]) {
    let mut dst = String::new();
    let mut local: Option<String> = None;
    let mut payload: usize = 1200;
    let mut count: u64 = 0;
    let mut duration_ms: u64 = 0;
    let mut sndbuf: i32 = 16 * 1024 * 1024;
    let mut rate: Option<f64> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dst" => {
                dst = next_value(args, &mut index, "--dst");
            }
            "--local" => {
                local = Some(next_value(args, &mut index, "--local"));
            }
            "--payload" => {
                payload = parse_u64(&next_value(args, &mut index, "--payload"), "--payload") as usize;
            }
            "--count" => {
                count = parse_u64(&next_value(args, &mut index, "--count"), "--count");
            }
            "--duration-ms" => {
                duration_ms = parse_u64(&next_value(args, &mut index, "--duration-ms"), "--duration-ms");
            }
            "--sndbuf" => {
                sndbuf = parse_i32(&next_value(args, &mut index, "--sndbuf"), "--sndbuf");
            }
            "--rate-mbps" => {
                rate = Some(parse_f64(&next_value(args, &mut index, "--rate-mbps"), "--rate-mbps"));
            }
            other => {
                eprintln!("blast: unknown option {other}");
                usage();
            }
        }
    }
    if dst.is_empty() {
        eprintln!("blast: --dst is required");
        usage();
    }
    if count == 0 && duration_ms == 0 {
        eprintln!("blast: --count or --duration-ms is required");
        usage();
    }
    if payload < SEQ_BYTES {
        eprintln!("blast: --payload must be at least {SEQ_BYTES} bytes");
        usage();
    }
    let rate_mbps = match rate {
        Some(value) if value.is_finite() && value > 0.0 => value,
        Some(_) => {
            eprintln!("blast: --rate-mbps must be a positive number of Mbps");
            usage();
        }
        None => 0.0,
    };
    let dst_addr = resolve(&dst);
    let local_text = bind_addr(local.as_deref());
    let sock = match UdpSocket::bind(&local_text) {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("blast: bind {local_text} failed: {problem}");
            std::process::exit(1);
        }
    };
    set_sndbuf(&sock, sndbuf);
    let bound = match sock.local_addr() {
        Ok(addr) => addr,
        Err(problem) => {
            eprintln!("blast: local_addr failed: {problem}");
            std::process::exit(1);
        }
    };
    println!("ready addr={}", format_addr(bound));
    let _ = std::io::stdout().flush();
    match run_blast(&sock, dst_addr, payload, count, duration_ms, 0, None, 0, 0, None, BATCH, rate_mbps) {
        Ok(result) => {
            let cpu_ms = result.cpu_user_ms + result.cpu_sys_ms;
            let cpu_ms_per_gib = if result.bytes > 0 {
                cpu_ms / (result.bytes as f64 / GIB)
            } else {
                0.0
            };
            let mut line = format!(
                "result mode=blast sent={} bytes={} elapsed_ms={:.3} offered_mbps={:.2} pps={:.1} send_errors={} duration_ms={} cpu_user_ms={:.3} cpu_sys_ms={:.3} cpu_ms={:.3} cpu_ms_per_gib={:.2}",
                result.sent,
                result.bytes,
                result.elapsed_ms,
                result.offered_mbps,
                result.pps,
                result.send_errors,
                duration_ms,
                result.cpu_user_ms,
                result.cpu_sys_ms,
                cpu_ms,
                cpu_ms_per_gib,
            );
            if result.rate_target_mbps > 0.0 {
                let rate_error_percent = (result.rate_actual_mbps - result.rate_target_mbps)
                    / result.rate_target_mbps
                    * 100.0;
                line.push_str(&format!(
                    " rate_target_mbps={:.3} rate_actual_mbps={:.2} rate_error_percent={:.2} sent_window_ms={:.3}",
                    result.rate_target_mbps,
                    result.rate_actual_mbps,
                    rate_error_percent,
                    result.sent_window_ms,
                ));
            }
            println!("{line}");
            let _ = std::io::stdout().flush();
        }
        Err(problem) => {
            eprintln!("blast: {problem}");
            std::process::exit(1);
        }
    }
}

fn cmd_echo_server(args: &[String]) {
    let mut bind = String::new();
    let mut count: u64 = 0;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--bind" => {
                bind = next_value(args, &mut index, "--bind");
            }
            "--count" => {
                count = parse_u64(&next_value(args, &mut index, "--count"), "--count");
            }
            other => {
                eprintln!("echo-server: unknown option {other}");
                usage();
            }
        }
    }
    if bind.is_empty() || count == 0 {
        eprintln!("echo-server: --bind and --count are required");
        usage();
    }
    let sock = match UdpSocket::bind(&bind) {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("echo-server: bind {bind} failed: {problem}");
            std::process::exit(1);
        }
    };
    if let Err(problem) = sock.set_read_timeout(Some(Duration::from_millis(10000))) {
        eprintln!("echo-server: set_read_timeout failed: {problem}");
        std::process::exit(1);
    }
    let local = match sock.local_addr() {
        Ok(addr) => addr,
        Err(problem) => {
            eprintln!("echo-server: local_addr failed: {problem}");
            std::process::exit(1);
        }
    };
    println!("ready addr={}", format_addr(local));
    let _ = std::io::stdout().flush();
    let (cpu_user_start, cpu_sys_start) = cpu_ms();
    let mut buf = [0u8; 2048];
    let mut received: u64 = 0;
    let mut bytes: u64 = 0;
    while received < count {
        match sock.recv_from(&mut buf) {
            Ok((len, from)) => {
                received += 1;
                bytes += len as u64;
                let _ = sock.send_to(&buf[..len], from);
            }
            Err(_) => {
                eprintln!("echo-server: recv failed after {received} datagrams");
                std::process::exit(1);
            }
        }
    }
    let (cpu_user_end, cpu_sys_end) = cpu_ms();
    println!(
        "result mode=echo-server received={} bytes={} cpu_ms={:.3}",
        received,
        bytes,
        (cpu_user_end - cpu_user_start) + (cpu_sys_end - cpu_sys_start)
    );
    let _ = std::io::stdout().flush();
}

fn cmd_echo_client(args: &[String]) {
    let mut dst = String::new();
    let mut local: Option<String> = None;
    let mut payload: usize = 64;
    let mut count: u64 = 500;
    let mut interval_us: u64 = 1000;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--dst" => {
                dst = next_value(args, &mut index, "--dst");
            }
            "--local" => {
                local = Some(next_value(args, &mut index, "--local"));
            }
            "--payload" => {
                payload = parse_u64(&next_value(args, &mut index, "--payload"), "--payload") as usize;
            }
            "--count" => {
                count = parse_u64(&next_value(args, &mut index, "--count"), "--count");
            }
            "--interval-us" => {
                interval_us = parse_u64(&next_value(args, &mut index, "--interval-us"), "--interval-us");
            }
            other => {
                eprintln!("echo-client: unknown option {other}");
                usage();
            }
        }
    }
    if dst.is_empty() || count == 0 {
        eprintln!("echo-client: --dst and --count are required");
        usage();
    }
    if payload < SEQ_BYTES || payload > 65000 {
        eprintln!("echo-client: --payload must be between {SEQ_BYTES} and 65000 bytes");
        usage();
    }
    let dst_addr = resolve(&dst);
    let local_text = bind_addr(local.as_deref());
    let sock = match UdpSocket::bind(&local_text) {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("echo-client: bind {local_text} failed: {problem}");
            std::process::exit(1);
        }
    };
    let bound = match sock.local_addr() {
        Ok(addr) => addr,
        Err(problem) => {
            eprintln!("echo-client: local_addr failed: {problem}");
            std::process::exit(1);
        }
    };
    println!("ready addr={}", format_addr(bound));
    let _ = std::io::stdout().flush();
    let mut send_buf = vec![0u8; payload];
    fill_pattern(&mut send_buf);
    let mut recv_buf = [0u8; 2048];
    let mut samples: Vec<f64> = Vec::with_capacity(count as usize);
    let mut failed: u64 = 0;
    let (cpu_user_start, cpu_sys_start) = cpu_ms();
    for sample in 0..count {
        send_buf[0..8].copy_from_slice(&sample.to_le_bytes());
        let started = Instant::now();
        if sock.send_to(&send_buf, dst_addr).is_err() {
            failed += 1;
            continue;
        }
        let deadline = started + Duration::from_millis(1500);
        let mut got = false;
        while !got {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.duration_since(now);
            let _ = sock.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
            match sock.recv_from(&mut recv_buf) {
                Ok((len, _)) => {
                    if len == payload {
                        let reply_seq = u64::from_le_bytes(recv_buf[0..8].try_into().unwrap());
                        if reply_seq == sample {
                            let elapsed = Instant::now().duration_since(started);
                            samples.push(elapsed.as_secs_f64() * 1_000_000.0);
                            got = true;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        if !got {
            failed += 1;
        }
        if interval_us > 0 {
            thread::sleep(Duration::from_micros(interval_us));
        }
    }
    let (cpu_user_end, cpu_sys_end) = cpu_ms();
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min_us = samples.first().copied().unwrap_or(0.0);
    let max_us = samples.last().copied().unwrap_or(0.0);
    let p50_us = if samples.is_empty() {
        0.0
    } else {
        samples[samples.len() / 2]
    };
    let p95_index = if samples.is_empty() {
        0
    } else {
        ((samples.len() * 95) / 100).min(samples.len() - 1)
    };
    let p95_us = samples.get(p95_index).copied().unwrap_or(0.0);
    let mean_us = if samples.is_empty() {
        0.0
    } else {
        samples.iter().sum::<f64>() / samples.len() as f64
    };
    let cpu_ms = (cpu_user_end - cpu_user_start) + (cpu_sys_end - cpu_sys_start);
    println!(
        "result mode=echo-client sent={} received={} failed={} bytes_tx={} rtt_us_min={:.1} rtt_us_p50={:.1} rtt_us_p95={:.1} rtt_us_max={:.1} rtt_us_mean={:.1} cpu_ms={:.3}",
        count,
        samples.len(),
        failed,
        count * payload as u64,
        min_us,
        p50_us,
        p95_us,
        max_us,
        mean_us,
        cpu_ms,
    );
    let _ = std::io::stdout().flush();
}

fn cmd_selftest(args: &[String]) {
    let mut count: u64 = 20000;
    let mut payload: usize = 1200;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--count" => {
                count = parse_u64(&next_value(args, &mut index, "--count"), "--count");
            }
            "--payload" => {
                payload = parse_u64(&next_value(args, &mut index, "--payload"), "--payload") as usize;
            }
            other => {
                eprintln!("selftest: unknown option {other}");
                usage();
            }
        }
    }
    let skip_seq: u64 = count / 2;
    let sink_sock = match UdpSocket::bind("127.0.0.1:0") {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("selftest: sink bind failed: {problem}");
            std::process::exit(1);
        }
    };
    let sink_addr = match sink_sock.local_addr() {
        Ok(addr) => addr,
        Err(problem) => {
            eprintln!("selftest: sink local_addr failed: {problem}");
            std::process::exit(1);
        }
    };
    let sink_clone = match sink_sock.try_clone() {
        Ok(clone) => clone,
        Err(problem) => {
            eprintln!("selftest: clone failed: {problem}");
            std::process::exit(1);
        }
    };
    let _ = sink_clone.set_read_timeout(Some(Duration::from_millis(200)));
    let progress = Arc::new(AtomicU64::new(0));
    let sink_progress = Arc::clone(&progress);
    let handle = thread::spawn(move || run_sink(&sink_clone, 0, 500, 15000, false, Some(&sink_progress)));
    let blast_sock = match UdpSocket::bind("127.0.0.1:0") {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("selftest: blast bind failed: {problem}");
            std::process::exit(1);
        }
    };
    // Keep one batch far inside the socket buffer accounting (skb truesize
    // is several times the payload): the self-test sends one batch and waits
    // for the sink to observe it, so a dropped packet would stall the wait.
    let rcvbuf = get_rcvbuf(&sink_sock).max(65536) as u64;
    let batch = ((rcvbuf / 8) / payload as u64).min(BATCH as u64).max(16);
    let blast_result = match run_blast(
        &blast_sock,
        sink_addr,
        payload,
        count,
        0,
        0,
        Some(skip_seq),
        batch,
        5000,
        Some(&progress),
        BATCH,
        0.0,
    ) {
        Ok(result) => result,
        Err(problem) => {
            eprintln!("selftest: blast failed: {problem}");
            std::process::exit(1);
        }
    };
    let sink_result = match handle.join() {
        Ok(Ok(result)) => result,
        Ok(Err(problem)) => {
            eprintln!("selftest: sink failed: {problem}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("selftest: sink thread panicked");
            std::process::exit(1);
        }
    };
    let expected_unique = count - 1;
    let mut failures: Vec<String> = Vec::new();
    if blast_result.sent != expected_unique {
        failures.push(format!(
            "blast sent={} expected={}",
            blast_result.sent, expected_unique
        ));
    }
    if sink_result.unique != expected_unique {
        failures.push(format!(
            "sink unique={} expected={}",
            sink_result.unique, expected_unique
        ));
    }
    if sink_result.gaps != 1 {
        failures.push(format!("sink seq_gaps={} expected=1", sink_result.gaps));
    }
    if sink_result.duplicates != 0 {
        failures.push(format!("sink duplicates={} expected=0", sink_result.duplicates));
    }
    if sink_result.out_of_order != 0 {
        failures.push(format!(
            "sink out_of_order={} expected=0",
            sink_result.out_of_order
        ));
    }
    if sink_result.bytes != expected_unique * payload as u64 {
        failures.push(format!(
            "sink bytes={} expected={}",
            sink_result.bytes,
            expected_unique * payload as u64
        ));
    }
    if sink_result.first_seq != 0 {
        failures.push(format!("sink first_seq={} expected=0", sink_result.first_seq));
    }
    if sink_result.max_seq != count - 1 {
        failures.push(format!(
            "sink max_seq={} expected={}",
            sink_result.max_seq,
            count - 1
        ));
    }

    // Echo round trip on loopback.
    let echo_count: u64 = 100;
    let echo_sock = match UdpSocket::bind("127.0.0.1:0") {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("selftest: echo server bind failed: {problem}");
            std::process::exit(1);
        }
    };
    let echo_addr = match echo_sock.local_addr() {
        Ok(addr) => addr,
        Err(problem) => {
            eprintln!("selftest: echo server local_addr failed: {problem}");
            std::process::exit(1);
        }
    };
    let echo_thread = thread::spawn(move || -> Result<u64, String> {
        let _ = echo_sock.set_read_timeout(Some(Duration::from_millis(5000)));
        let mut buf = [0u8; 2048];
        let mut received: u64 = 0;
        while received < echo_count {
            match echo_sock.recv_from(&mut buf) {
                Ok((len, from)) => {
                    received += 1;
                    echo_sock
                        .send_to(&buf[..len], from)
                        .map_err(|problem| format!("echo send failed: {problem}"))?;
                }
                Err(problem) => return Err(format!("echo recv failed: {problem}")),
            }
        }
        Ok(received)
    });
    let client_sock = match UdpSocket::bind("127.0.0.1:0") {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("selftest: echo client bind failed: {problem}");
            std::process::exit(1);
        }
    };
    let _ = client_sock.set_read_timeout(Some(Duration::from_millis(1500)));
    let mut echo_payload = [0x5au8; 64];
    let mut echo_received: u64 = 0;
    for sample in 0..echo_count {
        echo_payload[0..8].copy_from_slice(&sample.to_le_bytes());
        if client_sock.send_to(&echo_payload, echo_addr).is_err() {
            continue;
        }
        let mut buf = [0u8; 128];
        if let Ok((len, _)) = client_sock.recv_from(&mut buf) {
            if len == echo_payload.len()
                && u64::from_le_bytes(buf[0..8].try_into().unwrap()) == sample
            {
                echo_received += 1;
            }
        }
    }
    let server_received = echo_thread.join().unwrap_or(Err("thread panicked".to_string()));
    match server_received {
        Ok(value) => {
            if value != echo_count {
                failures.push(format!("echo server received={value} expected={echo_count}"));
            }
        }
        Err(problem) => failures.push(problem),
    }
    if echo_received != echo_count {
        failures.push(format!(
            "echo client received={echo_received} expected={echo_count}"
        ));
    }

    // Paced blast on loopback: 50 Mbps for 500 ms must offer 50 Mbps +-10%
    // over its first-to-last sent window.
    let paced_target_mbps: f64 = 50.0;
    let paced_duration_ms: u64 = 500;
    let paced_sink = match UdpSocket::bind("127.0.0.1:0") {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("selftest: paced sink bind failed: {problem}");
            std::process::exit(1);
        }
    };
    let paced_addr = match paced_sink.local_addr() {
        Ok(addr) => addr,
        Err(problem) => {
            eprintln!("selftest: paced sink local_addr failed: {problem}");
            std::process::exit(1);
        }
    };
    let paced_stop = Arc::new(AtomicBool::new(false));
    let paced_stop_thread = Arc::clone(&paced_stop);
    let paced_drain = thread::spawn(move || {
        use std::io::ErrorKind;
        let _ = paced_sink.set_read_timeout(Some(Duration::from_millis(100)));
        let mut buf = [0u8; 2048];
        while !paced_stop_thread.load(Ordering::Relaxed) {
            match paced_sink.recv_from(&mut buf) {
                Ok(_) => {}
                Err(problem) => match problem.kind() {
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted => {}
                    _ => break,
                },
            }
        }
    });
    let paced_sock = match UdpSocket::bind("127.0.0.1:0") {
        Ok(sock) => sock,
        Err(problem) => {
            eprintln!("selftest: paced blast bind failed: {problem}");
            std::process::exit(1);
        }
    };
    let paced_result = match run_blast(
        &paced_sock,
        paced_addr,
        payload,
        0,
        paced_duration_ms,
        0,
        None,
        0,
        0,
        None,
        BATCH,
        paced_target_mbps,
    ) {
        Ok(result) => result,
        Err(problem) => {
            eprintln!("selftest: paced blast failed: {problem}");
            std::process::exit(1);
        }
    };
    paced_stop.store(true, Ordering::Relaxed);
    let _ = paced_drain.join();
    let paced_error_percent = (paced_result.offered_mbps - paced_target_mbps).abs()
        / paced_target_mbps
        * 100.0;
    let paced_ok = paced_result.sent > 0 && paced_error_percent <= 10.0 && paced_result.send_errors == 0;
    if !paced_ok {
        failures.push(format!(
            "paced sent={} offered_mbps={:.2} target_mbps={:.2} error_percent={:.2} send_errors={}",
            paced_result.sent,
            paced_result.offered_mbps,
            paced_target_mbps,
            paced_error_percent,
            paced_result.send_errors
        ));
    }
    println!(
        "paced_selftest={} target_mbps={:.2} offered_mbps={:.2} rate_actual_mbps={:.2} error_percent={:.2} sent={} send_errors={} window_ms={:.3}",
        if paced_ok { "ok" } else { "FAIL" },
        paced_target_mbps,
        paced_result.offered_mbps,
        paced_result.rate_actual_mbps,
        paced_error_percent,
        paced_result.sent,
        paced_result.send_errors,
        paced_result.sent_window_ms,
    );
    let _ = std::io::stdout().flush();
    if failures.is_empty() {
        println!(
            "result mode=selftest status=PASS blast_sent={} sink_unique={} sink_seq_gaps={} sink_duplicates={} sink_out_of_order={} echo_received={}",
            blast_result.sent,
            sink_result.unique,
            sink_result.gaps,
            sink_result.duplicates,
            sink_result.out_of_order,
            echo_received
        );
        let _ = std::io::stdout().flush();
    } else {
        println!(
            "result mode=selftest status=FAIL failures={}",
            failures.join(",")
        );
        let _ = std::io::stdout().flush();
        std::process::exit(1);
    }
}

fn main() {
    let all: Vec<String> = env::args().skip(1).collect();
    if all.is_empty() {
        usage();
    }
    let mode = all[0].as_str();
    let rest = &all[1..];
    match mode {
        "sink" => cmd_sink(rest),
        "blast" => cmd_blast(rest),
        "echo-server" => cmd_echo_server(rest),
        "echo-client" => cmd_echo_client(rest),
        "selftest" => cmd_selftest(rest),
        "--help" | "-h" | "help" => {
            println!("goodput: compiled UDP saturation traffic generator (sink, blast, echo-server, echo-client, selftest)");
        }
        other => {
            eprintln!("unknown mode {other}");
            usage();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_batches_scale_with_rate() {
        let mut low = Pacer::new(50.0, 1200);
        assert!(low.capacity_bytes >= low.target_bytes);
        drain_released(&mut low);
        assert!(low.wait_secs() > 0.0);
        let mut high = Pacer::new(5000.0, 1200);
        let released = drain_released(&mut high);
        assert!(released > 1500, "released={released}");
    }

    fn drain_released(pacer: &mut Pacer) -> usize {
        let mut released = 0;
        while pacer.ready() {
            let slots = pacer.release(BATCH);
            if slots == 0 {
                break;
            }
            released += slots;
        }
        released
    }

    #[test]
    fn paced_blast_offers_target_rate() {
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sink.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let drain = thread::spawn(move || {
            use std::io::ErrorKind;
            let _ = sink.set_read_timeout(Some(Duration::from_millis(50)));
            let mut buf = [0u8; 2048];
            while !stop_thread.load(Ordering::Relaxed) {
                match sink.recv_from(&mut buf) {
                    Ok(_) => {}
                    Err(problem) => match problem.kind() {
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted => {}
                        _ => break,
                    },
                }
            }
        });
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target_mbps = 100.0;
        let result = run_blast(
            &sock,
            addr,
            1200,
            0,
            300,
            0,
            None,
            0,
            0,
            None,
            BATCH,
            target_mbps,
        )
        .unwrap();
        stop.store(true, Ordering::Relaxed);
        let _ = drain.join();
        assert!(result.sent > 0);
        assert_eq!(result.send_errors, 0);
        assert_eq!(result.rate_target_mbps, target_mbps);
        let error_percent = (result.offered_mbps - target_mbps).abs() / target_mbps * 100.0;
        assert!(
            error_percent <= 10.0,
            "offered_mbps={:.2} target_mbps={:.2} error_percent={:.2}",
            result.offered_mbps,
            target_mbps,
            error_percent
        );
    }
}
