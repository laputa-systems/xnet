##! Summarizes compiled-relay vs interpreted-relay goodput receipts into the
##! key=value summary parsed by `dev/n6/native-compile/measure.xsh --mode
##! compiled-relay --relay-throughput-receipt PATH` (`N6-B-UNIT-004`).
##!
##! Each receipt directory holds one goodput session:
##!   relay-c.json, relay-xsh.json                       schema xnet-goodput-v1
##!   sweep/sweep-relay-c.json, sweep/sweep-relay-xsh.json schema xnet-goodput-sweep-v1
##!
##! Emitted per adapter c and xsh (medians over the recorded repeats; numbers
##! are read from the receipts, never estimated):
##!   relay_sustainable_mbps_loss1_{compiled,interpreted}_<adapter>
##!     highest offered rate whose median loss over repeats is <= 1%
##!     (0 = none tested: the lowest offered rate already exceeded 1%)
##!   relay_saturation_mbps_{compiled,interpreted}_<adapter>
##!   relay_cpu_ms_per_gib_{compiled,interpreted}_<adapter>
##!   relay_total_cpu_ms_per_gib_{compiled,interpreted}_<adapter>
##! plus session= and provenance metadata lines.
##!
##! Usage: xsh dev/n6/goodput/compiled-relay-summary.xsh \
##!   --interpreted-dir DIR --compiled-dir DIR --session LABEL --out PATH

use json

type SatMetrics = {
  goodput: Float,
  relay_cpu: Float,
  total_cpu: Float,
  repeats: Int,
  source_commit: Str,
  image_id: Str,
  load1_before: Float,
  load1_after: Float,
  goodput_sha256: Str,
}

type SweepMetrics = {
  sustainable_loss1: Float,
  sustainable_loss01: Float,
  repeats: Int,
  duration_ms: Int,
  flows: Int,
  reduced: Bool,
  source_commit: Str,
  image_id: Str,
  load1_before: Float,
  load1_after: Float,
  goodput_sha256: Str,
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

proc as_bool(value: Any) -> Bool {
  value.require(Bool) ?? false
}

proc as_list(value: Any) -> List[Any] {
  value.require(List[Any]) ?? []
}

proc as_map(value: Any) -> Map[Any] {
  value.require(Map[Any]) ?? {}
}

proc median(values: List[Float]) -> Float {
  if values.is_empty() { return 0.0 }
  let sorted = values |> sort()
  let n = sorted.len()
  if n % 2 == 1 { return sorted[n / 2] }
  (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
}

proc fnum(value: Float) -> Str {
  (value.format_number("f", precision: 3)) ?? f"{value}"
}

proc read_doc(path: Path, label: Str) -> Result[Map[Any], Error] {
  if !path.exists()? { fail f"{label} receipt missing: {path}" }
  let raw = json.read(path)?
  as_map(raw)
}

proc saturation_metrics(dir_text: Str, side: Str, adapter: Str) -> Result[SatMetrics, Error] {
  let path = fp"{dir_text}/relay-{adapter}.json"
  let doc = read_doc(path, f"{side} saturation relay-{adapter}")?
  let schema = as_str(json.get(doc, ["schema"], ""))
  if schema != "xnet-goodput-v1" { fail f"{path}: expected schema xnet-goodput-v1, got {schema}" }
  let rows = as_list(json.get(doc, ["saturation"], []))
  if rows.is_empty() { fail f"{path}: no saturation rows" }
  var goodput: List[Float] = []
  var relay_cpu: List[Float] = []
  var total_cpu: List[Float] = []
  for row in rows {
    let map = as_map(row)
    goodput = [@goodput, as_float(json.get(map, ["sink_goodput_mbps"], 0))]
    relay_cpu = [@relay_cpu, as_float(json.get(map, ["relay_cpu_ms_per_gib"], 0))]
    total_cpu = [@total_cpu, as_float(json.get(map, ["total_userspace_cpu_ms_per_gib"], 0))]
  }
  let environment = as_map(json.get(doc, ["environment"], {}))
  let tool = as_map(json.get(doc, ["tool"], {}))
  SatMetrics(
    goodput: median(goodput),
    relay_cpu: median(relay_cpu),
    total_cpu: median(total_cpu),
    repeats: rows.len(),
    source_commit: as_str(json.get(environment, ["source_commit"], "")),
    image_id: as_str(json.get(environment, ["image_id"], "")),
    load1_before: as_float(json.get(environment, ["load1_before"], 0)),
    load1_after: as_float(json.get(environment, ["load1_after"], 0)),
    goodput_sha256: as_str(json.get(tool, ["sha256"], "")),
  )
}

proc sweep_metrics(dir_text: Str, side: Str, adapter: Str) -> Result[SweepMetrics, Error] {
  let path = fp"{dir_text}/sweep/sweep-relay-{adapter}.json"
  let doc = read_doc(path, f"{side} sweep relay-{adapter}")?
  let schema = as_str(json.get(doc, ["schema"], ""))
  if schema != "xnet-goodput-sweep-v1" { fail f"{path}: expected schema xnet-goodput-sweep-v1, got {schema}" }
  let points = as_list(json.get(doc, ["points"], []))
  if points.is_empty() { fail f"{path}: no sweep points" }
  var rates: List[Float] = []
  for point in points {
    let rate = as_float(json.get(as_map(point), ["rate_target_mbps"], 0))
    var seen = false
    for known in rates {
      if (known - rate).abs() < 0.0001 { seen = true }
    }
    if !seen { rates = [@rates, rate] }
  }
  let ordered = rates |> sort()
  var sustainable_loss1 = 0.0
  var sustainable_loss01 = 0.0
  for rate in ordered {
    var losses: List[Float] = []
    for point in points {
      let map = as_map(point)
      let point_rate = as_float(json.get(map, ["rate_target_mbps"], 0))
      if (point_rate - rate).abs() < 0.0001 {
        losses = [@losses, as_float(json.get(map, ["loss_percent"], 0))]
      }
    }
    let loss_med = median(losses)
    if loss_med <= 1.0 and rate > sustainable_loss1 { sustainable_loss1 = rate }
    if loss_med <= 0.1 and rate > sustainable_loss01 { sustainable_loss01 = rate }
  }
  let environment = as_map(json.get(doc, ["environment"], {}))
  let tool = as_map(json.get(doc, ["tool"], {}))
  SweepMetrics(
    sustainable_loss1:,
    sustainable_loss01:,
    repeats: as_int(json.get(doc, ["repeats"], 0)),
    duration_ms: as_int(json.get(doc, ["duration_ms"], 0)),
    flows: as_int(json.get(doc, ["flows"], 0)),
    reduced: as_bool(json.get(doc, ["reduced"], false)),
    source_commit: as_str(json.get(environment, ["source_commit"], "")),
    image_id: as_str(json.get(environment, ["image_id"], "")),
    load1_before: as_float(json.get(environment, ["load1_before"], 0)),
    load1_after: as_float(json.get(environment, ["load1_after"], 0)),
    goodput_sha256: as_str(json.get(tool, ["sha256"], "")),
  )
}

proc run_summary() -> Result[Unit, Error] {
  var interpreted_dir = ""
  var compiled_dir = ""
  var session = ""
  var out_text = ""
  var index = 0
  while index < args.len() {
    let argument = args[index]
    if argument == "--interpreted-dir" and index + 1 < args.len() {
      interpreted_dir = args[index + 1]
      index += 2
    } else if argument == "--compiled-dir" and index + 1 < args.len() {
      compiled_dir = args[index + 1]
      index += 2
    } else if argument == "--session" and index + 1 < args.len() {
      session = args[index + 1]
      index += 2
    } else if argument == "--out" and index + 1 < args.len() {
      out_text = args[index + 1]
      index += 2
    } else if argument == "--help" {
      print "usage: xsh dev/n6/goodput/compiled-relay-summary.xsh --interpreted-dir DIR --compiled-dir DIR --session LABEL --out PATH"
      return Ok(())
    } else {
      fail f"bad option {argument}"
    }
  }
  if interpreted_dir.is_empty() { fail "--interpreted-dir is required" }
  if compiled_dir.is_empty() { fail "--compiled-dir is required" }
  if session.is_empty() { fail "--session is required" }
  if out_text.is_empty() { fail "--out is required" }

  var lines: List[Str] = []
  lines = [@lines, f"session={session}"]
  lines = [@lines, "generator=dev/n6/goodput/compiled-relay-summary.xsh"]
  lines = [@lines, f"interpreted_receipts={interpreted_dir}"]
  lines = [@lines, f"compiled_receipts={compiled_dir}"]
  for adapter in ["c", "xsh"] {
    let interpreted_sat = saturation_metrics(interpreted_dir, "interpreted", adapter)?
    let compiled_sat = saturation_metrics(compiled_dir, "compiled", adapter)?
    let interpreted_sweep = sweep_metrics(interpreted_dir, "interpreted", adapter)?
    let compiled_sweep = sweep_metrics(compiled_dir, "compiled", adapter)?
    lines = [@lines, f"relay_sustainable_mbps_loss1_compiled_{adapter}={fnum(compiled_sweep.sustainable_loss1)}"]
    lines = [@lines, f"relay_sustainable_mbps_loss1_interpreted_{adapter}={fnum(interpreted_sweep.sustainable_loss1)}"]
    lines = [@lines, f"relay_sustainable_mbps_loss01_compiled_{adapter}={fnum(compiled_sweep.sustainable_loss01)}"]
    lines = [@lines, f"relay_sustainable_mbps_loss01_interpreted_{adapter}={fnum(interpreted_sweep.sustainable_loss01)}"]
    lines = [@lines, f"relay_saturation_mbps_compiled_{adapter}={fnum(compiled_sat.goodput)}"]
    lines = [@lines, f"relay_saturation_mbps_interpreted_{adapter}={fnum(interpreted_sat.goodput)}"]
    lines = [@lines, f"relay_cpu_ms_per_gib_compiled_{adapter}={fnum(compiled_sat.relay_cpu)}"]
    lines = [@lines, f"relay_cpu_ms_per_gib_interpreted_{adapter}={fnum(interpreted_sat.relay_cpu)}"]
    lines = [@lines, f"relay_total_cpu_ms_per_gib_compiled_{adapter}={fnum(compiled_sat.total_cpu)}"]
    lines = [@lines, f"relay_total_cpu_ms_per_gib_interpreted_{adapter}={fnum(interpreted_sat.total_cpu)}"]
    lines = [@lines, f"provenance_{adapter}=compiled_sat_repeats={compiled_sat.repeats} interpreted_sat_repeats={interpreted_sat.repeats} compiled_sweep_repeats={compiled_sweep.repeats} interpreted_sweep_repeats={interpreted_sweep.repeats} compiled_sweep_reduced={compiled_sweep.reduced} interpreted_sweep_reduced={interpreted_sweep.reduced} sweep_duration_ms_compiled={compiled_sweep.duration_ms} sweep_duration_ms_interpreted={interpreted_sweep.duration_ms} sweep_flows_compiled={compiled_sweep.flows} sweep_flows_interpreted={interpreted_sweep.flows}"]
    lines = [@lines, f"environment_{adapter}=compiled_sat_source={compiled_sat.source_commit} interpreted_sat_source={interpreted_sat.source_commit} compiled_sweep_source={compiled_sweep.source_commit} interpreted_sweep_source={interpreted_sweep.source_commit} compiled_sat_image={compiled_sat.image_id} interpreted_sat_image={interpreted_sat.image_id} compiled_sweep_image={compiled_sweep.image_id} interpreted_sweep_image={interpreted_sweep.image_id}"]
    lines = [@lines, f"load_{adapter}=compiled_sat_load1={fnum(compiled_sat.load1_before)}->{fnum(compiled_sat.load1_after)} interpreted_sat_load1={fnum(interpreted_sat.load1_before)}->{fnum(interpreted_sat.load1_after)} compiled_sweep_load1={fnum(compiled_sweep.load1_before)}->{fnum(compiled_sweep.load1_after)} interpreted_sweep_load1={fnum(interpreted_sweep.load1_before)}->{fnum(interpreted_sweep.load1_after)}"]
    lines = [@lines, f"generator_{adapter}=compiled_sat_sha={compiled_sat.goodput_sha256} interpreted_sat_sha={interpreted_sat.goodput_sha256} compiled_sweep_sha={compiled_sweep.goodput_sha256} interpreted_sweep_sha={interpreted_sweep.goodput_sha256}"]
  }
  let text = lines.join("\n") + "\n"
  print $text
  fp"{out_text}".write_atomic(text)?
  Ok(())
}

match run_summary() {
  Ok(_) => exit 0
  Err(problem) => {
    eprint f"compiled-relay-summary: {problem.message}"
    exit 1
  }
}
