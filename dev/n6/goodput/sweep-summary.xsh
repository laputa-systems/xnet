##! Summarizes N6-E-BENCH-002 offered-rate sweep receipts.
##!
##! Reads the sweep JSON receipts (schema xnet-goodput-sweep-v1) in
##! dev/n6/goodput/receipts/sweep (or --dir), groups points per path and
##! offered rate across repeats, and writes summary.md (or --out) with the
##! median delivered goodput, loss %, RTT p50/p95 and CPU per GiB per rate,
##! plus the sustainable operating points:
##!
##!   sustainable_mbps_loss1   highest offered rate whose median loss over
##!                            repeats is <= 1%
##!   sustainable_mbps_loss01  the same at <= 0.1%
##!
##! Usage: xsh dev/n6/goodput/sweep-summary.xsh [--dir DIR] [--out PATH]

use fs
use json

type ReceiptDoc = {file: Str, path: Str, doc: Map[Any]}

type RttSummary = {p50: Float, p95: Float, received: Int, count: Int}

type RateRow = {
  rate: Float,
  points_n: Int,
  per_flow_mbps: Float,
  offered_med: Float,
  offered_min: Float,
  offered_max: Float,
  actual_med: Float,
  rate_error_med: Float,
  goodput_med: Float,
  goodput_min: Float,
  goodput_max: Float,
  loss_med: Float,
  loss_min: Float,
  loss_max: Float,
  window_med: Float,
  gen_med: Float,
  adapter_med: Float,
  relay_med: Float,
  container_med: Float,
  total_med: Float,
}

proc as_float(value: Any) -> Float {
  match value.require(Float) {
    Ok(x) => x
    Err(_) => (value.require(Int) ?? 0).float()
  }
}

proc as_int(value: Any) -> Int {
  match value.require(Int) {
    Ok(x) => x
    Err(_) => {
      let raw = value.require(Float) ?? 0.0
      raw.round() ?? 0
    }
  }
}

proc as_str(value: Any) -> Str {
  value.require(Str) ?? ""
}

proc as_list(value: Any) -> List[Any] {
  value.require(List[Any]) ?? []
}

proc as_map(value: Any) -> Map[Any] {
  value.require(Map[Any]) ?? {}
}

proc field_float(value: Any, key: Str) -> Float {
  as_float(json.get(as_map(value), [key], 0))
}

proc field_int(value: Any, key: Str) -> Int {
  as_int(json.get(as_map(value), [key], 0))
}

proc field_str(value: Any, key: Str) -> Str {
  as_str(json.get(as_map(value), [key], ""))
}

proc field_bool(value: Any, key: Str) -> Bool {
  json.get(as_map(value), [key], false).require(Bool) ?? false
}

proc median(values: List[Float]) -> Float {
  if values.is_empty() { return 0.0 }
  let sorted = values |> sort()
  let n = sorted.len()
  if n % 2 == 1 { return sorted[n / 2] }
  (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
}

proc minimum(values: List[Float]) -> Float {
  if values.is_empty() { return 0.0 }
  let sorted = values |> sort()
  sorted[0]
}

proc maximum(values: List[Float]) -> Float {
  if values.is_empty() { return 0.0 }
  let sorted = values |> sort()
  sorted[sorted.len() - 1]
}

proc fnum(value: Float, precision: Int) -> Str {
  value.format_number("f", precision: precision) ?? f"{value}"
}

proc join_text(values: List[Str]) -> Str {
  var text = ""
  for value in values {
    if !text.is_empty() { text = text + ", " }
    text = text + value
  }
  if text.is_empty() { "unknown" } else { text }
}

proc rates_text(rates: List[Float]) -> Str {
  var text = ""
  for rate in rates {
    if !text.is_empty() { text = text + "," }
    text = text + (rate.format_number("g", precision: 6) ?? f"{rate}")
  }
  text
}

proc rate_rows(points: List[Any], rates: List[Float]) -> List[RateRow] {
  var rows: List[RateRow] = []
  for rate in rates {
    var offered: List[Float] = []
    var actual: List[Float] = []
    var errors: List[Float] = []
    var goodput: List[Float] = []
    var loss: List[Float] = []
    var window: List[Float] = []
    var gen: List[Float] = []
    var adapter: List[Float] = []
    var relay: List[Float] = []
    var container: List[Float] = []
    var total: List[Float] = []
    var per_flow: Float = 0.0
    for point in points {
      let point_rate = field_float(point, "rate_target_mbps")
      if (point_rate - rate).abs() < 0.0001 {
        offered = [@offered, field_float(point, "offered_mbps")]
        actual = [@actual, field_float(point, "rate_actual_mbps")]
        errors = [@errors, field_float(point, "rate_error_percent")]
        goodput = [@goodput, field_float(point, "sink_goodput_mbps")]
        loss = [@loss, field_float(point, "loss_percent")]
        window = [@window, field_float(point, "sink_elapsed_ms")]
        gen = [@gen, field_float(point, "generator_cpu_ms_per_gib")]
        adapter = [@adapter, field_float(point, "adapter_total_cpu_ms_per_gib")]
        relay = [@relay, field_float(point, "relay_cpu_ms_per_gib")]
        container = [@container, field_float(point, "container_cpu_ms_per_gib")]
        total = [@total, field_float(point, "total_userspace_cpu_ms_per_gib")]
        if per_flow <= 0.0 { per_flow = field_float(point, "per_flow_rate_mbps") }
      }
    }
    if offered.len() > 0 {
      rows = [@rows, RateRow(
        rate: rate,
        points_n: offered.len(),
        per_flow_mbps: per_flow,
        offered_med: median(offered),
        offered_min: minimum(offered),
        offered_max: maximum(offered),
        actual_med: median(actual),
        rate_error_med: median(errors),
        goodput_med: median(goodput),
        goodput_min: minimum(goodput),
        goodput_max: maximum(goodput),
        loss_med: median(loss),
        loss_min: minimum(loss),
        loss_max: maximum(loss),
        window_med: median(window),
        gen_med: median(gen),
        adapter_med: median(adapter),
        relay_med: median(relay),
        container_med: median(container),
        total_med: median(total),
      )]
    }
  }
  rows
}

proc rtt_summary(doc: Map[Any]) -> RttSummary {
  let rows = as_list(json.get(doc, ["rtt"], []))
  var p50s: List[Float] = []
  var p95s: List[Float] = []
  var received: Int = 0
  var count: Int = 0
  for row in rows {
    p50s = [@p50s, field_float(row, "rtt_us_p50")]
    p95s = [@p95s, field_float(row, "rtt_us_p95")]
    received += field_int(row, "received")
    count += field_int(row, "count")
  }
  RttSummary(p50: median(p50s), p95: median(p95s), received: received, count: count)
}

proc run_summary() -> Result[Unit, Error] {
  var dir_text = "dev/n6/goodput/receipts/sweep"
  var out_text = ""
  var index = 0
  while index < args.len() {
    let argument = args[index]
    if argument == "--dir" and index + 1 < args.len() {
      dir_text = args[index + 1]
      index += 2
    } else if argument == "--out" and index + 1 < args.len() {
      out_text = args[index + 1]
      index += 2
    } else if argument == "--help" {
      print "usage: xsh dev/n6/goodput/sweep-summary.xsh [--dir DIR] [--out PATH]"
      return Ok(())
    } else {
      fail f"bad option {argument}"
    }
  }
  if out_text.is_empty() { out_text = dir_text + "/summary.md" }
  let dir_path = fp"{dir_text}"
  let entries = fs.children(dir_path, ordered: true)?
  var docs: List[ReceiptDoc] = []
  for entry in entries {
    if entry.kind != "file" or !entry.name.ends_with(".json") { continue }
    let raw = json.read(entry.path)?
    let doc = raw.require(Map[Any])?
    let schema = as_str(json.get(doc, ["schema"], ""))
    if schema != "xnet-goodput-sweep-v1" { continue }
    let doc_path = as_str(json.get(doc, ["path"], ""))
    docs = [@docs, ReceiptDoc(file: entry.name, path: doc_path, doc: doc)]
  }
  if docs.is_empty() {
    fail ("no xnet-goodput-sweep-v1 receipts found in " + dir_text)
  }
  let ordered = docs |> sort-by .path
  var sha_seen: List[Str] = []
  var commits_seen: List[Str] = []
  var images_seen: List[Str] = []
  var reduced_notes: List[Str] = []
  var sections = ""
  for item in ordered {
    let doc = item.doc
    let points = as_list(json.get(doc, ["points"], []))
    let rate_values = as_list(json.get(doc, ["rates_mbps"], []))
    var rates: List[Float] = []
    for value in rate_values {
      rates = [@rates, as_float(value)]
    }
    let rows = rate_rows(points, rates)
    let rtt = rtt_summary(doc)
    let environment = as_map(json.get(doc, ["environment"], {}))
    let tool = as_map(json.get(doc, ["tool"], {}))
    let receipt_file = item.file
    let status = as_str(json.get(doc, ["status"], ""))
    let doc_phase = as_str(json.get(doc, ["phase"], ""))
    let doc_adapter = as_str(json.get(doc, ["adapter_mode"], ""))
    let doc_flows = field_int(doc, "flows")
    let doc_payload = field_int(doc, "payload_bytes")
    let doc_duration = field_int(doc, "duration_ms")
    let doc_repeats = field_int(doc, "repeats")
    let doc_selftest = field_str(doc, "selftest")
    let doc_paced = field_str(doc, "paced_selftest")
    let reduced = field_bool(doc, "reduced")
    let reduced_reason = field_str(doc, "reduced_reason")
    let sha = field_str(tool, "sha256")
    if !sha.is_empty() and !(sha in sha_seen) { sha_seen = [@sha_seen, sha] }
    let commit = field_str(environment, "source_commit")
    if !commit.is_empty() and !(commit in commits_seen) { commits_seen = [@commits_seen, commit] }
    let image = field_str(environment, "image_id")
    if !image.is_empty() and !(image in images_seen) { images_seen = [@images_seen, image] }
    if reduced {
      reduced_notes = [@reduced_notes, "`" + receipt_file + "` reduced=true (" + reduced_reason + ")"]
    }
    let load1_before = as_float(json.get(environment, ["load1_before"], 0))
    let load1_after = as_float(json.get(environment, ["load1_after"], 0))
    let load_gate = as_float(json.get(environment, ["load_gate"], 0))
    var sustainable_loss1 = 0.0
    var sustainable_loss01 = 0.0
    var loss1_loss = 0.0
    var loss1_goodput = 0.0
    var loss1_window = 0.0
    var loss01_loss = 0.0
    var loss01_goodput = 0.0
    var loss01_window = 0.0
    var next_rate = 0.0
    var next_loss = 0.0
    var has_next = false
    for row in rows {
      if row.loss_med <= 1.0 {
        if row.rate > sustainable_loss1 {
          sustainable_loss1 = row.rate
          loss1_loss = row.loss_med
          loss1_goodput = row.goodput_med
          loss1_window = row.window_med
        }
      } else if !has_next {
        next_rate = row.rate
        next_loss = row.loss_med
        has_next = true
      }
      if row.loss_med <= 0.1 {
        if row.rate > sustainable_loss01 {
          sustainable_loss01 = row.rate
          loss01_loss = row.loss_med
          loss01_goodput = row.goodput_med
          loss01_window = row.window_med
        }
      }
    }
    let duration_float = doc_duration.float()
    var drop1 = "none tested (lowest rate already above 1% median loss)"
    if sustainable_loss1 > 0.0 {
      if has_next {
        drop1 = fnum(sustainable_loss1, 2) + " Mbps (median loss " + fnum(loss1_loss, 3) + "%; next tested " + fnum(next_rate, 2) + " Mbps -> " + fnum(next_loss, 3) + "%)"
      } else {
        drop1 = "at least " + fnum(sustainable_loss1, 2) + " Mbps (highest tested; median loss " + fnum(loss1_loss, 3) + "%)"
      }
      if duration_float > 0.0 and loss1_window > duration_float * 1.05 {
        drop1 = drop1 + " — loss-only: arrivals queue, median sink window " + fnum(loss1_window, 1) + " ms over a " + f"{doc_duration}" + " ms blast, delivered median " + fnum(loss1_goodput, 2) + " Mbps"
      }
    }
    var drop01 = "none tested (lowest rate already above 0.1% median loss)"
    if sustainable_loss01 > 0.0 {
      drop01 = fnum(sustainable_loss01, 2) + " Mbps (median loss " + fnum(loss01_loss, 3) + "%)"
      if duration_float > 0.0 and loss01_window > duration_float * 1.05 {
        drop01 = drop01 + " — loss-only: arrivals queue, median sink window " + fnum(loss01_window, 1) + " ms over a " + f"{doc_duration}" + " ms blast, delivered median " + fnum(loss01_goodput, 2) + " Mbps"
      }
    }
    var reduced_line = "- Reduced: false"
    if reduced {
      reduced_line = "- Reduced: true (" + reduced_reason + ")"
    }
    sections = sections + "\n## Path `" + receipt_file + "` (path " + item.path + ")\n\n"
    sections = sections + "- Receipt: `" + receipt_file + "` (schema xnet-goodput-sweep-v1, status=" + status + ", phase=" + doc_phase + ", adapter_mode=" + doc_adapter + ")\n"
    sections = sections + "- Workload: flows=" + f"{doc_flows}" + ", payload_bytes=" + f"{doc_payload}" + ", duration_ms=" + f"{doc_duration}" + ", repeats=" + f"{doc_repeats}" + ", rates_mbps=" + rates_text(rates) + "\n"
    sections = sections + reduced_line + "\n"
    sections = sections + "- Load (host /proc/loadavg seen inside the container): load1 before=" + fnum(load1_before, 2) + " after=" + fnum(load1_after, 2) + ", load_gate=" + fnum(load_gate, 2) + "\n"
    sections = sections + "- sustainable_mbps_loss1 = " + drop1 + "\n"
    sections = sections + "- sustainable_mbps_loss01 = " + drop01 + "\n"
    sections = sections + "- RTT p50/p95 = " + fnum(rtt.p50, 1) + "/" + fnum(rtt.p95, 1) + " us (" + f"{rtt.received}" + "/" + f"{rtt.count}" + " echo replies)\n"
    sections = sections + "- selftest: " + doc_selftest + "\n"
    sections = sections + "- paced selftest: " + doc_paced + "\n\n"
    sections = sections + "| Offered Mbps | per-flow Mbps | Repeats | Delivered median Mbps (range) | Loss % median (range) | Sink window median ms | Offered median Mbps (range) | Paced actual median Mbps (err %) | Gen CPU ms/GiB | Adapter CPU ms/GiB | Relay CPU ms/GiB | Container CPU ms/GiB |\n"
    sections = sections + "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n"
    var knee = ""
    for row in rows {
      let goodput_range = fnum(row.goodput_min, 2) + "-" + fnum(row.goodput_max, 2)
      let loss_range = fnum(row.loss_min, 3) + "-" + fnum(row.loss_max, 3)
      let offered_range = fnum(row.offered_min, 2) + "-" + fnum(row.offered_max, 2)
      sections = sections + "| " + fnum(row.rate, 2) + " | " + fnum(row.per_flow_mbps, 3) + " | " + f"{row.points_n}" + " | " + fnum(row.goodput_med, 2) + " (" + goodput_range + ") | " + fnum(row.loss_med, 3) + " (" + loss_range + ") | " + fnum(row.window_med, 1) + " | " + fnum(row.offered_med, 2) + " (" + offered_range + ") | " + fnum(row.actual_med, 2) + " (" + fnum(row.rate_error_med, 2) + "%) | " + fnum(row.gen_med, 1) + " | " + fnum(row.adapter_med, 1) + " | " + fnum(row.relay_med, 1) + " | " + fnum(row.container_med, 1) + " |\n"
      if !knee.is_empty() { knee = knee + "; " }
      knee = knee + fnum(row.rate, 2) + " Mbps -> loss " + fnum(row.loss_med, 3) + "%, delivered " + fnum(row.goodput_med, 2) + " Mbps"
    }
    sections = sections + "\nKnee shape (median loss vs offered rate): " + knee + ".\n"
  }
  let text = "# N6-E-BENCH-002 sustainable low-loss throughput sweep (summary)\n\n" +
    "Generated by `dev/n6/goodput/sweep-summary.xsh` from " + f"{ordered.len()}" + " sweep receipt(s) in `" + dir_text + "`. `qualification_claim=false`; lab-only single-host in-container veth/bridge measurement (same pinned image and topology as `../goodput-summary.md`).\n\n" +
    "- Generator binary sha256: " + join_text(sha_seen) + "\n" +
    "- Source commit(s): " + join_text(commits_seen) + "\n" +
    "- Container image id(s): " + join_text(images_seen) + "\n" +
    "- Workload: `XNET_FLOWS` parallel 1200-byte UDP flows per point, each paced with `blast --rate-mbps offered_rate/flows` (token bucket) for `duration_ms`; delivered = sum of per-flow sink goodput over each sink's first-to-last packet window; loss = 1 - sink unique / blast sent; paced actual = sum over flows of payload bits over each flow's first-to-last sent window; RTT = one 64-byte echo run (500 samples at 1 ms spacing) per path, not per rate point; CPU per GiB = generator `getrusage` + adapter/relay `schedstat` + container cgroup `cpu.stat` delta normalized to sink-delivered GiB.\n" +
    "- Reduced receipts: " + (if reduced_notes.is_empty() { "none (all receipts reduced=false)" } else { join_text(reduced_notes) }) + "\n\n" +
    "## Sustainable operating points\n\n" +
    "`sustainable_mbps_loss1` = highest offered rate whose median loss over repeats is <= 1%; `sustainable_mbps_loss01` = same at <= 0.1%. See each path section for the next tested point and the full knee shape. Both are packet-loss thresholds only: when socket buffers absorb the excess, loss stays near zero while packets queue and drain after the blast, so the sink arrival window (recorded per rate as `Sink window median ms`) stretches past the blast duration and the delivered median falls below the offered rate; those points are annotated.\n" +
    sections + "\n## What remains\n\n" +
    "- Compiled relay rows (`xnet-relay`, `N6-B-UNIT-004`) are recorded under `dev/n6/goodput/receipts/compiled-relay/`; this summary covers the sweep receipts in its `--dir` only.\n" +
    "- RTT is measured once per path with an idle 64-byte echo run, not per offered-rate point; per-point load and RTT share the host with other lanes (recorded load1 before/after in each receipt).\n" +
    "- `sink window median ms` above the blast `duration_ms` means arrivals queued (delivered median below offered with low loss); a rate is only comfortably below capacity when the window matches the blast duration and delivered tracks offered.\n" +
    "- CPU per GiB at low offered rates is dominated by process startup (same fixed ~8 generator processes per point), so compare rates within a path rather than across points as a cost curve.\n" +
    "- Lab-only in-container veth/bridge, single host; kernel softirq work is not separable from the container cgroup; `qualification_claim=false`.\n"
  fp"{out_text}".write_atomic(text)?
  print f"summary: wrote {out_text} paths={ordered.len()}"
  Ok(())
}

match run_summary() {
  Ok(_) => exit 0
  Err(problem) => {
    eprint f"sweep summary error: {problem.message}"
    exit 1
  }
}
