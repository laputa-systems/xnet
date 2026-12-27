##! Minimal benchmark driver skeleton for xnet qualification.
##!
##! Records the host environment, workload parameters and measured samples in a
##! versioned receipt. `loopback-udp` is a harmless self-test of the driver, not
##! a product performance claim. Additional scenarios are added in `run_scenario`.

use bytes
use cpu
use io
use json
use net
use system
use time
use unix

const qualification_claim = false

type Environment = {
  hostname: Str,
  sysname: Str,
  kernel_release: Str,
  kernel_version: Str,
  machine: Str,
  os_name: Str,
  os_version: Str,
  cpu_count: Int,
  load1: Float,
  load5: Float,
  load15: Float,
  contended: Bool,
  contention_note: Str,
  xsh_version: Str,
}

type Workload = {
  scenario: Str,
  payload_bytes: Int,
  mtu: Int,
  concurrency: Int,
  samples: Int,
}

type Measurements = {
  completed: Int,
  failed: Int,
  total_elapsed_ns: Int,
  min_ns: Int,
  median_ns: Int,
  p95_ns: Int,
  max_ns: Int,
  sample_ns: List[Int],
}

type Receipt = {
  schema: Str,
  kind: Str,
  qualification_claim: Bool,
  status: Str,
  scenario: Str,
  environment: Environment,
  workload: Workload,
  measurements: Measurements,
}

proc usage() {
  eprint "usage: xsh dev/bench/run.xsh [options]"
  eprint "  --scenario NAME       scenario to run (default loopback-udp)"
  eprint "  --payload-bytes N     datagram payload size in bytes (default 64)"
  eprint "  --mtu N               modeled MTU in bytes (default 1280)"
  eprint "  --concurrency N       datagrams per sample batch (default 1)"
  eprint "  --samples N           sample batches to record (default 32)"
  eprint "  --contention TEXT     operator note overriding the automatic note"
  eprint "  --format json|text    receipt format (default json)"
  eprint "  --out PATH            receipt path (default stdout)"
  eprint "  --list-scenarios      print available scenario names"
  eprint "  --help                print this usage"
  exit 2
}

proc need_value(args: List[Str], index: Int, option: Str) -> Str {
  if index + 1 >= args.len() {
    eprint f"{option} requires a value"
    usage()
  }
  args[index + 1]
}

proc parse_int_option(option: Str, text: Str) -> Int {
  let value = text.parse_int() ?? -2147483648
  if value == -2147483648 {
    eprint f"{option} requires an integer, got {text}"
    usage()
  }
  value
}

proc scenario_names() -> List[Str] {
  ["loopback-udp"]
}

proc run_loopback_udp(
  payload_bytes: Int,
  concurrency: Int,
  samples: Int,
) -> Measurements {
  let server = net.udp_bind("127.0.0.1", 0)?
  let client = net.udp_bind("127.0.0.1", 0)?
  let server_port = server.port
  let payload = bytes.zero(payload_bytes)?
  let timeout = time.millis(2000)
  var completed = 0
  var failed = 0
  let sample_ns = collect {
    for _ in range(samples) {
      let started = time.monotonic()?
      var send_failed = false
      for _ in range(concurrency) {
        let sent = try { client.send_to(payload, "127.0.0.1", server_port)? }
        if sent is Err(_) { send_failed = true }
      }
      if send_failed {
        failed += 1
        continue
      }
      var recv_failed = false
      for _ in range(concurrency) {
        let received = try { server.recv_from(timeout)? }
        if let Ok(got) = received {
          if got.data.len() != payload_bytes {
            recv_failed = true
          } else {
            let echoed = try { server.send_to(got.data, got.host, got.port)? }
            if echoed is Err(_) { recv_failed = true }
          }
        } else {
          recv_failed = true
        }
      }
      if recv_failed {
        failed += 1
        continue
      }
      var echo_failed = false
      for _ in range(concurrency) {
        let echoed = try { client.recv_from(timeout)? }
        if let Ok(got) = echoed {
          if got.data.len() != payload_bytes { echo_failed = true }
        } else {
          echo_failed = true
        }
      }
      let finished = time.monotonic()?
      if echo_failed {
        failed += 1
      } else {
        completed += 1
        yield finished - started
      }
    }
  }
  let ordered = sample_ns |> sort()
  var total = 0
  for value in ordered { total += value }
  var min_ns = 0
  var median_ns = 0
  var p95_ns = 0
  var max_ns = 0
  if !ordered.is_empty() {
    min_ns = ordered[0]
    median_ns = ordered[ordered.len() / 2]
    let p95_index = ordered.len() * 95 / 100
    let capped = if p95_index >= ordered.len() { ordered.len() - 1 } else { p95_index }
    p95_ns = ordered[capped]
    max_ns = ordered[-1]
  }
  Measurements(
    completed:, failed:, total_elapsed_ns: total, min_ns:, median_ns:, p95_ns:, max_ns:,
    sample_ns: ordered,
  )
}

proc run_scenario(name: Str, workload: Workload) -> Measurements {
  if name == "loopback-udp" {
    return run_loopback_udp(workload.payload_bytes, workload.concurrency, workload.samples)
  }
  let available = scenario_names() |> join(",")
  eprint f"unknown scenario {name}; available: {available}"
  exit 2
}

proc format_receipt_text(receipt: Receipt) -> Str {
  let {environment: host, workload: load, measurements: measured, ..} = receipt
  let lines = [
    f"schema={receipt.schema}",
    f"kind={receipt.kind} qualification_claim={receipt.qualification_claim} status={receipt.status}",
    f"scenario={receipt.scenario}",
    f"hostname={host.hostname} sysname={host.sysname} machine={host.machine}",
    f"kernel={host.kernel_release} {host.kernel_version}",
    f"os={host.os_name} {host.os_version}",
    f"cpu_count={host.cpu_count} load1={host.load1} load5={host.load5} load15={host.load15} contended={host.contended}",
    f"contention_note={host.contention_note}",
    f"payload_bytes={load.payload_bytes} mtu={load.mtu} concurrency={load.concurrency} samples={load.samples}",
    f"completed={measured.completed} failed={measured.failed}",
    f"total_elapsed_ns={measured.total_elapsed_ns} min_ns={measured.min_ns} median_ns={measured.median_ns} p95_ns={measured.p95_ns} max_ns={measured.max_ns}",
  ]
  let body = lines |> join("\n")
  f"{body}\n"
}

var scenario = "loopback-udp"
var payload_bytes = 64
var mtu = 1280
var concurrency = 1
var samples = 32
var contention_override = ""
var format = "json"
var out_path = ""

var index = 0
while index < args.len() {
  let option = args[index]
  if option == "--help" or option == "-h" {
    usage()
  } else if option == "--list-scenarios" {
    print (scenario_names() |> join("\n"))
    exit 0
  } else if option == "--scenario" {
    scenario = need_value(args, index, option)
    index += 2
  } else if option == "--payload-bytes" {
    payload_bytes = parse_int_option(option, need_value(args, index, option))
    index += 2
  } else if option == "--mtu" {
    mtu = parse_int_option(option, need_value(args, index, option))
    index += 2
  } else if option == "--concurrency" {
    concurrency = parse_int_option(option, need_value(args, index, option))
    index += 2
  } else if option == "--samples" {
    samples = parse_int_option(option, need_value(args, index, option))
    index += 2
  } else if option == "--contention" {
    contention_override = need_value(args, index, option)
    index += 2
  } else if option == "--format" {
    format = need_value(args, index, option)
    index += 2
  } else if option == "--out" {
    out_path = need_value(args, index, option)
    index += 2
  } else {
    eprint f"unknown option {option}"
    usage()
  }
}

if !(scenario in scenario_names()) {
  let available = scenario_names() |> join(",")
  eprint f"unknown scenario {scenario}; available: {available}"
  exit 2
}
if format != "json" and format != "text" {
  eprint f"unknown format {format}; expected json or text"
  exit 2
}
if payload_bytes < 1 or payload_bytes > 65507 or mtu < payload_bytes {
  eprint f"payload-bytes must be 1..65507 and at most mtu ({mtu})"
  exit 2
}
if concurrency < 1 or samples < 1 {
  eprint "concurrency and samples must be positive"
  exit 2
}

let uname = system.uname()?
let os_info = system.os_release()
var os_name = "unknown"
var os_version = "unknown"
if let Ok(info) = os_info {
  os_name = info.name
  os_version = info.version_id
} else {
  ()
}
let hostname = system.hostname() ?? "unknown"
let load = unix.load_average()?
let cpus = cpu.count()
let contended = load.one > cpus.float()
var contention_note = contention_override
if contention_note.is_empty() {
  if contended {
    contention_note = "load1 exceeds cpu count; contended host is not qualification-grade"
  } else {
    contention_note = "load1 within cpu count; confirm the host is uncontended for qualification"
  }
}
let version_capture = run.capture --text xsh -V
let xsh_version = version_capture.stdout.trim()

let environment = Environment(
  hostname:, sysname: uname.sysname, kernel_release: uname.release,
  kernel_version: uname.version, machine: uname.machine, os_name:, os_version:,
  cpu_count: cpus, load1: load.one, load5: load.five, load15: load.fifteen,
  contended:, contention_note:, xsh_version:,
)
let workload = Workload(scenario:, payload_bytes:, mtu:, concurrency:, samples:)
let measured = run_scenario(scenario, workload)
let status = if measured.completed == samples and measured.failed == 0 { "ok" } else { "failed" }
let kind = if scenario == "loopback-udp" { "selftest" } else { "benchmark" }
let receipt = Receipt(
  schema: "xnet-bench-receipt-v1", kind:, qualification_claim:, status:, scenario:,
  environment:, workload:, measurements: measured,
)

let rendered = if format == "json" {
  f"{json.encode(receipt, pretty: true)?}\n"
} else {
  format_receipt_text(receipt)
}

if out_path.is_empty() or out_path == "-" {
  print (rendered.trim())
} else {
  let target = fp"{out_path}"
  target.write_atomic(rendered)
}

if status != "ok" {
  eprint f"benchmark scenario {scenario} failed: completed={measured.completed} failed={measured.failed}"
  exit 1
}
