//! Dev-only Iroh workload benchmark for N6-E-BENCH-001.
//!
//! Two endpoints over direct IP transport with relay and address lookup
//! disabled (`RelayMode::Disabled`, no address lookup, `tls-ring`, no
//! portmapper/metrics features). Measures application-level workloads that
//! correspond to the committed xnet receipts:
//!
//! - `rtt`: 64-byte request/response ping-pong over one bidirectional QUIC
//!   stream (matches `net_bench` echo-client 64B x 500 at 1 ms spacing).
//! - `blast`: one-way 1200-byte x 2000 frames over one QUIC stream with a
//!   sink acknowledgement (matches `net_bench` 1200B x 2000 blast/sink).
//! - `echo1m`: 1 MiB stream echo over one bidirectional QUIC stream (matches
//!   the rootless SDK 1 MiB named-service stream echo workload).
//! - `setup`: repeated connection establishments, reporting setup latency.
//!
//! CPU is read from `/proc/self/stat` (utime + stime, USER_HZ=100 on Linux)
//! around the workload; the shell driver also samples the server process.
//! This is a lab measurement tool, not a product claim.

use std::io::Write as _;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{Duration, Instant};

use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};
use tokio::io::AsyncWriteExt;

const ALPN: &[u8] = b"xnet/iroh-bench/1";
const MIB: f64 = 1048576.0;

fn usage() -> ! {
    eprintln!("usage:");
    eprintln!("  iroh-bench server --bind IP:PORT");
    eprintln!(
        "  iroh-bench client --server-id ID --server-addr IP:PORT --mode rtt|blast|echo1m|setup"
    );
    eprintln!("      [--local-bind IP:PORT] [--payload-bytes N] [--count N]");
    eprintln!("      [--interval-us N] [--connections N] [--size-bytes N]");
    std::process::exit(2);
}

fn arg_value(args: &[String], index: &mut usize, option: &str) -> String {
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

fn proc_cpu_ms() -> (f64, f64) {
    // getrusage(RUSAGE_SELF) gives microsecond resolution; /proc/self/stat
    // ticks (10 ms) are too coarse for a 10 ms blast.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 {
            let user = usage.ru_utime.tv_sec as f64 * 1000.0
                + usage.ru_utime.tv_usec as f64 / 1000.0;
            let sys = usage.ru_stime.tv_sec as f64 * 1000.0
                + usage.ru_stime.tv_usec as f64 / 1000.0;
            return (user, sys);
        }
    }
    (0.0, 0.0)
}

fn flush() {
    let _ = std::io::stdout().flush();
}

fn io_other<E: std::fmt::Display>(err: E) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Other, err.to_string())
}

async fn bind_endpoint(bind: SocketAddr) -> Result<Endpoint, Box<dyn std::error::Error>> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .bind_addr(bind)?
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    Ok(endpoint)
}

fn sorted_stats(mut samples_us: Vec<u64>) -> (u64, u64, u64, u64, f64) {
    samples_us.sort_unstable();
    if samples_us.is_empty() {
        return (0, 0, 0, 0, 0.0);
    }
    let min = samples_us[0];
    let max = samples_us[samples_us.len() - 1];
    let p50 = samples_us[samples_us.len() / 2];
    let p95_idx = (samples_us.len() * 95 / 100).min(samples_us.len() - 1);
    let p95 = samples_us[p95_idx];
    let sum: u64 = samples_us.iter().sum();
    let mean = sum as f64 / samples_us.len() as f64;
    (min, p50, p95, max, mean)
}

async fn handle_stream(send: SendStream, recv: RecvStream) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut send = send;
    let mut recv = recv;
    let mut op = [0u8; 1];
    if recv.read_exact(&mut op).await.is_err() {
        return Ok(());
    }
    let (cpu_user_start, cpu_sys_start) = proc_cpu_ms();
    match op[0] {
        0x01 => {
            let mut total = 0u64;
            loop {
                let mut lenb = [0u8; 4];
                if recv.read_exact(&mut lenb).await.is_err() {
                    break;
                }
                let len = u32::from_le_bytes(lenb) as usize;
                let mut buf = vec![0u8; len];
                recv.read_exact(&mut buf).await?;
                send.write_all(&lenb).await?;
                send.write_all(&buf).await?;
                send.flush().await?;
                total += len as u64;
            }
            let _ = send.finish();
            let (cpu_user_end, cpu_sys_end) = proc_cpu_ms();
            let user_ms = cpu_user_end - cpu_user_start;
            let sys_ms = cpu_sys_end - cpu_sys_start;
            println!(
                "SERVER op=echo bytes={total} cpu_ms={:.3} user_ms={user_ms:.3} sys_ms={sys_ms:.3}",
                user_ms + sys_ms
            );
            flush();
        }
        0x02 => {
            let started = Instant::now();
            let mut total = 0u64;
            let mut buf = vec![0u8; 65536];
            loop {
                match recv.read(&mut buf).await {
                    Ok(Some(n)) => total += n as u64,
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            let elapsed_us = started.elapsed().as_micros();
            send.write_all(&total.to_le_bytes()).await?;
            let _ = send.finish();
            let (cpu_user_end, cpu_sys_end) = proc_cpu_ms();
            let user_ms = cpu_user_end - cpu_user_start;
            let sys_ms = cpu_sys_end - cpu_sys_start;
            println!(
                "SERVER op=sink bytes={total} elapsed_us={elapsed_us} cpu_ms={:.3} user_ms={user_ms:.3} sys_ms={sys_ms:.3}",
                user_ms + sys_ms
            );
            flush();
        }
        0x03 => {
            let started = Instant::now();
            let copied = tokio::io::copy(&mut recv, &mut send).await?;
            let _ = send.finish();
            let elapsed_us = started.elapsed().as_micros();
            let (cpu_user_end, cpu_sys_end) = proc_cpu_ms();
            let user_ms = cpu_user_end - cpu_user_start;
            let sys_ms = cpu_sys_end - cpu_sys_start;
            println!(
                "SERVER op=echo1m bytes={copied} elapsed_us={elapsed_us} cpu_ms={:.3} user_ms={user_ms:.3} sys_ms={sys_ms:.3}",
                user_ms + sys_ms
            );
            flush();
        }
        _ => {}
    }
    Ok(())
}

async fn handle_conn(conn: Connection) {
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                tokio::spawn(async move {
                    if let Err(err) = handle_stream(send, recv).await {
                        eprintln!("SERVER stream-error error={err}");
                    }
                });
            }
            Err(_) => break,
        }
    }
}

async fn run_server(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut bind: SocketAddr = "10.99.1.2:0".parse()?;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--bind" => {
                let value = arg_value(args, &mut index, "--bind");
                bind = value.parse()?;
            }
            other => {
                eprintln!("unknown server option {other}");
                usage();
            }
        }
    }
    let endpoint = bind_endpoint(bind).await?;
    let sockets = endpoint.bound_sockets();
    let bound = sockets.first().copied().unwrap_or(bind);
    println!("READY id={} bind={bound}", endpoint.id());
    flush();
    while let Some(incoming) = endpoint.accept().await {
        match incoming.accept() {
            Ok(accepting) => match accepting.await {
                Ok(conn) => {
                    tokio::spawn(handle_conn(conn));
                }
                Err(err) => {
                    eprintln!("SERVER accept-error error={err}");
                }
            },
            Err(err) => {
                eprintln!("SERVER incoming-error error={err}");
            }
        }
    }
    Ok(())
}

async fn connect_once(
    endpoint: &Endpoint,
    addr: &EndpointAddr,
) -> Result<(Connection, u64), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let conn = endpoint.connect(addr.clone(), ALPN).await?;
    let setup_us = started.elapsed().as_micros() as u64;
    Ok((conn, setup_us))
}

async fn run_client(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut server_id = String::new();
    let mut server_addr = String::new();
    let mut local_bind: SocketAddr = "0.0.0.0:0".parse()?;
    let mut mode = String::from("rtt");
    let mut payload_bytes: u64 = 64;
    let mut count: u64 = 500;
    let mut interval_us: u64 = 1000;
    let mut connections: u64 = 20;
    let mut size_bytes: u64 = 1048576;

    let mut index = 0;
    while index < args.len() {
        let option = args[index].as_str();
        match option {
            "--server-id" => server_id = arg_value(args, &mut index, option),
            "--server-addr" => server_addr = arg_value(args, &mut index, option),
            "--local-bind" => {
                local_bind = arg_value(args, &mut index, option).parse()?;
            }
            "--mode" => mode = arg_value(args, &mut index, option),
            "--payload-bytes" => {
                payload_bytes = parse_u64(&arg_value(args, &mut index, option), option);
            }
            "--count" => count = parse_u64(&arg_value(args, &mut index, option), option),
            "--interval-us" => {
                interval_us = parse_u64(&arg_value(args, &mut index, option), option);
            }
            "--connections" => {
                connections = parse_u64(&arg_value(args, &mut index, option), option);
            }
            "--size-bytes" => {
                size_bytes = parse_u64(&arg_value(args, &mut index, option), option);
            }
            other => {
                eprintln!("unknown client option {other}");
                usage();
            }
        }
    }
    if server_id.is_empty() || server_addr.is_empty() {
        eprintln!("--server-id and --server-addr are required");
        usage();
    }
    let server_id = EndpointId::from_str(&server_id)?;
    let server_addr: SocketAddr = server_addr.parse()?;
    let target = EndpointAddr::new(server_id).with_ip_addr(server_addr);

    let bind_started = Instant::now();
    let endpoint = bind_endpoint(local_bind).await?;
    let bind_us = bind_started.elapsed().as_micros() as u64;

    // Workload CPU window covers connect + workload (endpoint bind excluded).
    let (cpu_user_start, cpu_sys_start) = proc_cpu_ms();

    match mode.as_str() {
        "setup" => {
            let mut samples: Vec<u64> = Vec::new();
            for _ in 0..connections {
                let (conn, setup_us) = connect_once(&endpoint, &target).await?;
                samples.push(setup_us);
                conn.close(0u32.into(), b"setup");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let (cpu_user_end, cpu_sys_end) = proc_cpu_ms();
            let (min, p50, p95, max, mean) = sorted_stats(samples.clone());
            let list = samples
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "CLIENT mode=setup connections={connections} bind_us={bind_us} setup_us_min={min} setup_us_p50={p50} setup_us_p95={p95} setup_us_max={max} setup_us_mean={mean:.1} setup_us_samples={list} user_ms={:.1} sys_ms={:.1} cpu_ms={:.1}",
                cpu_user_end - cpu_user_start,
                cpu_sys_end - cpu_sys_start,
                (cpu_user_end - cpu_user_start) + (cpu_sys_end - cpu_sys_start)
            );
            flush();
        }
        "rtt" => {
            let (conn, setup_us) = connect_once(&endpoint, &target).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&[0x01u8]).await?;
            send.flush().await?;
            let mut payload = vec![0u8; payload_bytes as usize];
            let mut echo = vec![0u8; payload_bytes as usize];
            let mut samples: Vec<u64> = Vec::new();
            let mut failed = 0u64;
            for seq in 0..count {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte = ((seq as usize + index) % 251) as u8;
                }
                let lenb = (payload_bytes as u32).to_le_bytes();
                let started = Instant::now();
                if send.write_all(&lenb).await.is_err()
                    || send.write_all(&payload).await.is_err()
                    || send.flush().await.is_err()
                {
                    failed += 1;
                    continue;
                }
                let mut got_lenb = [0u8; 4];
                if recv.read_exact(&mut got_lenb).await.is_err() {
                    failed += 1;
                    continue;
                }
                let got_len = u32::from_le_bytes(got_lenb) as u64;
                if got_len != payload_bytes {
                    failed += 1;
                    continue;
                }
                if recv.read_exact(&mut echo).await.is_err() {
                    failed += 1;
                    continue;
                }
                if echo != payload {
                    failed += 1;
                    continue;
                }
                samples.push(started.elapsed().as_micros() as u64);
                if interval_us > 0 {
                    tokio::time::sleep(Duration::from_micros(interval_us)).await;
                }
            }
            let _ = send.finish();
            let (cpu_user_end, cpu_sys_end) = proc_cpu_ms();
            let (min, p50, p95, max, mean) = sorted_stats(samples.clone());
            let mib = (count * payload_bytes) as f64 / MIB;
            let user_ms = cpu_user_end - cpu_user_start;
            let sys_ms = cpu_sys_end - cpu_sys_start;
            let cpu_ms = user_ms + sys_ms;
            println!(
                "CLIENT mode=rtt sent={count} received={} failed={failed} payload_bytes={payload_bytes} interval_us={interval_us} bind_us={bind_us} setup_us={setup_us} rtt_us_min={min} rtt_us_p50={p50} rtt_us_p95={p95} rtt_us_max={max} rtt_us_mean={mean:.3} payload_mib={mib:.6} user_ms={user_ms:.1} sys_ms={sys_ms:.1} cpu_ms={cpu_ms:.1} cpu_ms_per_mib={:.3}",
                samples.len(),
                cpu_ms / if mib > 0.0 { mib } else { 1.0 }
            );
            flush();
            conn.close(0u32.into(), b"done");
        }
        "blast" => {
            let (conn, setup_us) = connect_once(&endpoint, &target).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&[0x02u8]).await?;
            let payload = vec![0x5au8; payload_bytes as usize];
            let started = Instant::now();
            for _ in 0..count {
                send.write_all(&payload).await?;
            }
            send.finish()?;
            let offered_elapsed = started.elapsed();
            let mut ack = [0u8; 8];
            recv.read_exact(&mut ack).await?;
            let total_elapsed = started.elapsed();
            let ack_bytes = u64::from_le_bytes(ack);
            let expected = count * payload_bytes;
            let (cpu_user_end, cpu_sys_end) = proc_cpu_ms();
            let mib = expected as f64 / MIB;
            let user_ms = cpu_user_end - cpu_user_start;
            let sys_ms = cpu_sys_end - cpu_sys_start;
            let cpu_ms = user_ms + sys_ms;
            let offered_mbps = (expected as f64 * 8.0) / offered_elapsed.as_secs_f64() / 1_000_000.0;
            let sink_mbps = (expected as f64 * 8.0) / total_elapsed.as_secs_f64() / 1_000_000.0;
            println!(
                "CLIENT mode=blast sent={count} payload_bytes={payload_bytes} bytes={expected} ack_bytes={ack_bytes} verify={} bind_us={bind_us} setup_us={setup_us} offered_ms={:.3} offered_mbps={offered_mbps:.3} elapsed_ms={:.3} sink_mbps={sink_mbps:.3} payload_mib={mib:.6} user_ms={user_ms:.1} sys_ms={sys_ms:.1} cpu_ms={cpu_ms:.1} cpu_ms_per_mib={:.3}",
                ack_bytes == expected,
                offered_elapsed.as_secs_f64() * 1000.0,
                total_elapsed.as_secs_f64() * 1000.0,
                cpu_ms / if mib > 0.0 { mib } else { 1.0 }
            );
            flush();
            conn.close(0u32.into(), b"done");
        }
        "echo1m" => {
            let (conn, setup_us) = connect_once(&endpoint, &target).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&[0x03u8]).await?;
            send.flush().await?;
            let size = size_bytes as usize;
            let buf: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
            let mut echoed = vec![0u8; size];
            let started = Instant::now();
            let write_task = async {
                send.write_all(&buf).await.map_err(io_other)?;
                send.finish().map_err(io_other)?;
                Ok::<(), std::io::Error>(())
            };
            let read_task = async {
                recv.read_exact(&mut echoed).await.map_err(io_other)?;
                Ok::<(), std::io::Error>(())
            };
            let (write_result, read_result) = tokio::join!(write_task, read_task);
            write_result?;
            read_result?;
            let elapsed = started.elapsed();
            let verify = echoed == buf;
            let (cpu_user_end, cpu_sys_end) = proc_cpu_ms();
            let mib = size_bytes as f64 / MIB;
            let user_ms = cpu_user_end - cpu_user_start;
            let sys_ms = cpu_sys_end - cpu_sys_start;
            let cpu_ms = user_ms + sys_ms;
            let mbps = (size_bytes as f64 * 8.0) / elapsed.as_secs_f64() / 1_000_000.0;
            println!(
                "CLIENT mode=echo1m bytes={size_bytes} verify={verify} bind_us={bind_us} setup_us={setup_us} elapsed_ms={:.3} mbps={mbps:.3} payload_mib={mib:.6} user_ms={user_ms:.1} sys_ms={sys_ms:.1} cpu_ms={cpu_ms:.1} cpu_ms_per_mib={:.3}",
                elapsed.as_secs_f64() * 1000.0,
                cpu_ms / if mib > 0.0 { mib } else { 1.0 }
            );
            flush();
            conn.close(0u32.into(), b"done");
        }
        other => {
            eprintln!("unknown mode {other}");
            usage();
        }
    }
    endpoint.close().await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "server" => run_server(&args[2..]).await,
        "client" => run_client(&args[2..]).await,
        other => {
            eprintln!("unknown command {other}");
            usage();
        }
    }
}
