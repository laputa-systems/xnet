##! N6-E-UNIT-001 long-running daemon reliability soak: receipt renderer and
##! bounded-verdict evaluator.
##!
##! Runs inside the pinned container at the end of the `n3-soak` section
##! (`tests/netns/n3.sh`) or locally with the pinned xsh on raw files copied
##! back from threadripper:
##!
##!   xsh dev/n6/soak/run.xsh render --raw DIR --out FILE [--partial]
##!
##! Inputs under DIR: meta.txt (key=value), events.jsonl (one chaos event per
##! line), samples.jsonl (one health sample per line). Outputs the receipt
##! text to FILE and prints the single machine-readable line
##! `N6_SOAK PASS|FAIL duration_s=... events=... failures=... pss_final_kb=...
##! rss_max_kb=... fd_max=... cpu_ms_per_s_mean=...`. Exits 0 on PASS, 1 on
##! FAIL. `--partial` renders an unfinished/killed run as FAIL with the data
##! available so far.
##!
##! PASS requires: a continuous real-time duration at or above the case gate,
##! at least the gate's chaos event count with every chaos kind exercised,
##! zero failed events, every event's recovery within its bound, the daemons
##! alive for every sample and cleanly stopped, final health (echo, direct
##! path, sync ok, relay ready, adapters running), bounded daemon/adapter PSS
##! and RSS, no first-window to last-window PSS creep beyond +10% or +2 MiB,
##! bounded fd and thread counts, bounded mean CPU, and stable enrollment key
##! material with zero key rotations.

use env
use io
use json

type EventRow = {
  idx: Int,
  kind: Str,
  started_utc: Str,
  fault_ms: Int,
  recovery_ms: Int,
  bound_ms: Int,
  bounds_ok: Int,
  outcome: Str,
  detail: Str,
}

type Sample = {
  t: Int,
  dt_ms: Int,
  echo: Int,
  a_dpid: Int,
  a_apid: Int,
  a_dpss: Int,
  a_drss: Int,
  a_dfd: Int,
  a_dthr: Int,
  a_dcpu: Int,
  a_apss: Int,
  a_arss: Int,
  a_afd: Int,
  a_athr: Int,
  a_acpu: Int,
  a_state: Str,
  a_gen: Int,
  a_ticks: Int,
  a_path: Str,
  a_sync: Str,
  a_sgen: Int,
  a_relay: Str,
  a_arun: Int,
  a_amode: Str,
  a_dir_kb: Int,
  a_key: Int,
  a_alive: Int,
  a_cfgmode: Int,
  a_dirmode: Int,
  b_dpid: Int,
  b_apid: Int,
  b_dpss: Int,
  b_drss: Int,
  b_dfd: Int,
  b_dthr: Int,
  b_dcpu: Int,
  b_apss: Int,
  b_arss: Int,
  b_afd: Int,
  b_athr: Int,
  b_acpu: Int,
  b_state: Str,
  b_gen: Int,
  b_ticks: Int,
  b_path: Str,
  b_sync: Str,
  b_sgen: Int,
  b_relay: Str,
  b_arun: Int,
  b_amode: Str,
  b_dir_kb: Int,
  b_key: Int,
  b_alive: Int,
  b_cfgmode: Int,
  b_dirmode: Int,
  ev_total: Int,
  ev_errors: Int,
  ev_probe: Int,
  ev_aexit: Int,
  ev_arestart: Int,
  ev_rdegraded: Int,
  ev_rrecovered: Int,
  ev_rotate: Int,
  ev_path: Int,
}

proc read_text_opt(path: Str) -> Str {
  match fp"{path}".kind() {
    Ok(kind) => {
      if kind == null { return "" }
      match fp"{path}".read_text() {
        Ok(text) => text
        Err(_) => ""
      }
    }
    Err(_) => ""
  }
}

proc any_int(value: Any, fallback: Int) -> Int {
  match value.require(Int) {
    Ok(parsed) => parsed
    Err(_) => fallback
  }
}

proc any_str(value: Any, fallback: Str) -> Str {
  match value.require(Str) {
    Ok(parsed) => parsed
    Err(_) => fallback
  }
}

proc parse_kv(text: Str) -> Map[Str] {
  var out: Map[Str] = {}
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.is_empty() { continue }
    let marker = line.find("=") ?? -1
    if marker <= 0 { continue }
    let key = line[0..marker].trim()
    let value = line[marker + 1..line.byte_len()].trim()
    if !key.is_empty() { out[key] = value }
  }
  out
}

proc meta_str(meta: Map[Str], key: Str, fallback: Str) -> Str {
  match meta.get(key) {
    Ok(value) => value
    Err(_) => fallback
  }
}

proc meta_int(meta: Map[Str], key: Str, fallback: Int) -> Int {
  match meta.get(key) {
    Ok(value) => value.parse_int() ?? fallback
    Err(_) => fallback
  }
}

proc parse_event(doc: Any) -> EventRow {
  EventRow(
    idx: any_int(json.get(doc, ["idx"], 0), 0),
    kind: any_str(json.get(doc, ["kind"], ""), ""),
    started_utc: any_str(json.get(doc, ["started_utc"], ""), ""),
    fault_ms: any_int(json.get(doc, ["fault_ms"], 0), 0),
    recovery_ms: any_int(json.get(doc, ["recovery_ms"], 0), 0),
    bound_ms: any_int(json.get(doc, ["bound_ms"], 0), 0),
    bounds_ok: any_int(json.get(doc, ["bounds_ok"], 0), 0),
    outcome: any_str(json.get(doc, ["outcome"], ""), ""),
    detail: any_str(json.get(doc, ["detail"], ""), ""),
  )
}

proc parse_sample(doc: Any) -> Sample {
  Sample(
    t: any_int(json.get(doc, ["t"], 0), 0),
    dt_ms: any_int(json.get(doc, ["dt_ms"], 0), 0),
    echo: any_int(json.get(doc, ["echo"], 0), 0),
    a_dpid: any_int(json.get(doc, ["a_dpid"], 0), 0),
    a_apid: any_int(json.get(doc, ["a_apid"], 0), 0),
    a_dpss: any_int(json.get(doc, ["a_dpss"], 0), 0),
    a_drss: any_int(json.get(doc, ["a_drss"], 0), 0),
    a_dfd: any_int(json.get(doc, ["a_dfd"], 0), 0),
    a_dthr: any_int(json.get(doc, ["a_dthr"], 0), 0),
    a_dcpu: any_int(json.get(doc, ["a_dcpu"], 0), 0),
    a_apss: any_int(json.get(doc, ["a_apss"], 0), 0),
    a_arss: any_int(json.get(doc, ["a_arss"], 0), 0),
    a_afd: any_int(json.get(doc, ["a_afd"], 0), 0),
    a_athr: any_int(json.get(doc, ["a_athr"], 0), 0),
    a_acpu: any_int(json.get(doc, ["a_acpu"], 0), 0),
    a_state: any_str(json.get(doc, ["a_state"], ""), ""),
    a_gen: any_int(json.get(doc, ["a_gen"], 0), 0),
    a_ticks: any_int(json.get(doc, ["a_ticks"], 0), 0),
    a_path: any_str(json.get(doc, ["a_path"], ""), ""),
    a_sync: any_str(json.get(doc, ["a_sync"], ""), ""),
    a_sgen: any_int(json.get(doc, ["a_sgen"], 0), 0),
    a_relay: any_str(json.get(doc, ["a_relay"], ""), ""),
    a_arun: any_int(json.get(doc, ["a_arun"], 0), 0),
    a_amode: any_str(json.get(doc, ["a_amode"], ""), ""),
    a_dir_kb: any_int(json.get(doc, ["a_dir_kb"], 0), 0),
    a_key: any_int(json.get(doc, ["a_key"], 0), 0),
    a_alive: any_int(json.get(doc, ["a_alive"], 0), 0),
    a_cfgmode: any_int(json.get(doc, ["a_cfgmode"], 0), 0),
    a_dirmode: any_int(json.get(doc, ["a_dirmode"], 0), 0),
    b_dpid: any_int(json.get(doc, ["b_dpid"], 0), 0),
    b_apid: any_int(json.get(doc, ["b_apid"], 0), 0),
    b_dpss: any_int(json.get(doc, ["b_dpss"], 0), 0),
    b_drss: any_int(json.get(doc, ["b_drss"], 0), 0),
    b_dfd: any_int(json.get(doc, ["b_dfd"], 0), 0),
    b_dthr: any_int(json.get(doc, ["b_dthr"], 0), 0),
    b_dcpu: any_int(json.get(doc, ["b_dcpu"], 0), 0),
    b_apss: any_int(json.get(doc, ["b_apss"], 0), 0),
    b_arss: any_int(json.get(doc, ["b_arss"], 0), 0),
    b_afd: any_int(json.get(doc, ["b_afd"], 0), 0),
    b_athr: any_int(json.get(doc, ["b_athr"], 0), 0),
    b_acpu: any_int(json.get(doc, ["b_acpu"], 0), 0),
    b_state: any_str(json.get(doc, ["b_state"], ""), ""),
    b_gen: any_int(json.get(doc, ["b_gen"], 0), 0),
    b_ticks: any_int(json.get(doc, ["b_ticks"], 0), 0),
    b_path: any_str(json.get(doc, ["b_path"], ""), ""),
    b_sync: any_str(json.get(doc, ["b_sync"], ""), ""),
    b_sgen: any_int(json.get(doc, ["b_sgen"], 0), 0),
    b_relay: any_str(json.get(doc, ["b_relay"], ""), ""),
    b_arun: any_int(json.get(doc, ["b_arun"], 0), 0),
    b_amode: any_str(json.get(doc, ["b_amode"], ""), ""),
    b_dir_kb: any_int(json.get(doc, ["b_dir_kb"], 0), 0),
    b_key: any_int(json.get(doc, ["b_key"], 0), 0),
    b_alive: any_int(json.get(doc, ["b_alive"], 0), 0),
    b_cfgmode: any_int(json.get(doc, ["b_cfgmode"], 0), 0),
    b_dirmode: any_int(json.get(doc, ["b_dirmode"], 0), 0),
    ev_total: any_int(json.get(doc, ["ev_total"], 0), 0),
    ev_errors: any_int(json.get(doc, ["ev_errors"], 0), 0),
    ev_probe: any_int(json.get(doc, ["ev_probe"], 0), 0),
    ev_aexit: any_int(json.get(doc, ["ev_aexit"], 0), 0),
    ev_arestart: any_int(json.get(doc, ["ev_arestart"], 0), 0),
    ev_rdegraded: any_int(json.get(doc, ["ev_rdegraded"], 0), 0),
    ev_rrecovered: any_int(json.get(doc, ["ev_rrecovered"], 0), 0),
    ev_rotate: any_int(json.get(doc, ["ev_rotate"], 0), 0),
    ev_path: any_int(json.get(doc, ["ev_path"], 0), 0),
  )
}

proc parse_jsonl(text: Str) -> List[Any] {
  var out: List[Any] = []
  for raw in text.split("\n") {
    let line = raw.trim()
    if line.is_empty() { continue }
    match json.decode(line) {
      Ok(doc) => { out = [@out, doc] }
      Err(_) => ()
    }
  }
  out
}

proc percentile(sorted: List[Int], pct: Int) -> Int {
  if sorted.len() == 0 { return 0 }
  var index = (sorted.len() * pct + 99) / 100 - 1
  if index < 0 { index = 0 }
  if index >= sorted.len() { index = sorted.len() - 1 }
  sorted[index]
}

proc mean_int(sum: Int, count: Int) -> Int {
  if count <= 0 { return 0 }
  sum / count
}

proc max_int(left: Int, right: Int) -> Int {
  if left > right { left } else { right }
}

proc map_int(map: Map[Int], key: Str, fallback: Int) -> Int {
  match map.get(key) {
    Ok(value) => value
    Err(_) => fallback
  }
}

proc verdict_line(name: Str, ok: Bool, detail: Str) -> Str {
  if ok { f"verdict: {name}=PASS {detail}" } else { f"verdict: {name}=FAIL {detail}" }
}

proc render(raw_dir: Str, out_path: Str, partial: Bool) -> Int {
  let meta_text = read_text_opt(f"{raw_dir}/meta.txt")
  let meta = parse_kv(meta_text)
  let event_docs = parse_jsonl(read_text_opt(f"{raw_dir}/events.jsonl"))
  var events: List[EventRow] = []
  for doc in event_docs { events = [@events, parse_event(doc)] }
  var samples: List[Sample] = []
  for doc in parse_jsonl(read_text_opt(f"{raw_dir}/samples.jsonl")) {
    samples = [@samples, parse_sample(doc)]
  }

  let gate_profile = meta_str(meta, "gate_profile", "unknown")
  let gate_duration_s = meta_int(meta, "gate_duration_s", 0)
  let gate_min_events = meta_int(meta, "gate_min_events", 1)
  let gate_min_per_kind = meta_int(meta, "gate_min_per_kind", 1)
  let duration_s = meta_int(meta, "duration_s", 0)
  let finished = meta_int(meta, "finished", 0)
  let aborted = meta_int(meta, "aborted", 0)
  let baseline_failures = meta_int(meta, "baseline_failures", 0)
  let clean_stop_ok = meta_int(meta, "clean_stop_ok", 0)
  let state_perms_meta = meta_int(meta, "state_perms_ok", 0)
  let requested_duration_s = meta_int(meta, "requested_duration_s", duration_s)

  let max_daemon_pss_kb = meta_int(meta, "max_daemon_pss_kb", 65536)
  let max_adapter_pss_kb = meta_int(meta, "max_adapter_pss_kb", 32768)
  let max_rss_kb = meta_int(meta, "max_rss_kb", 131072)
  let fd_max_bound = meta_int(meta, "fd_max_bound", 128)
  let threads_max_bound = meta_int(meta, "threads_max_bound", 128)
  let cpu_mean_bound = meta_int(meta, "cpu_mean_bound_ms_per_s", 100)
  let creep_pct = meta_int(meta, "soak_creep_pct", 10)
  let creep_floor_kb = meta_int(meta, "soak_creep_floor_kb", 2048)

  var kind_counts: Map[Int] = {}
  var kind_failures: Map[Int] = {}
  var kind_recovery: Map[List[Int]] = {}
  var seen_kinds: List[Str] = []
  var seen_kind_set: Map[Bool] = {}
  var failures = 0
  var event_failures: List[Str] = []
  var events_bounds_ok = 1
  for row in events {
    if !(row.kind in seen_kind_set) {
      seen_kind_set[row.kind] = true
      seen_kinds = [@seen_kinds, row.kind]
    }
    match kind_counts.get(row.kind) {
      Ok(value) => kind_counts[row.kind] = value + 1
      Err(_) => kind_counts[row.kind] = 1
    }
    if row.outcome != "ok" or row.bounds_ok != 1 or row.recovery_ms > row.bound_ms {
      failures += 1
      events_bounds_ok = 0
      match kind_failures.get(row.kind) {
        Ok(value) => kind_failures[row.kind] = value + 1
        Err(_) => kind_failures[row.kind] = 1
      }
      event_failures = [
        @event_failures,
        f"idx={row.idx} kind={row.kind} outcome={row.outcome} recovery_ms={row.recovery_ms} bound_ms={row.bound_ms} bounds_ok={row.bounds_ok} detail={row.detail}",
      ]
    }
    match kind_recovery.get(row.kind) {
      Ok(found) => { kind_recovery[row.kind] = [@found, row.recovery_ms] }
      Err(_) => { kind_recovery[row.kind] = [row.recovery_ms] }
    }
  }
  let all_kinds = ["controller_outage", "nat_rebind", "relay_failure", "suspend_resume"]

  var sample_count = samples.len()
  var last_t = 0
  var a_dpss_final = 0
  var b_dpss_final = 0
  var pss_peak = 0
  var adapter_pss_peak = 0
  var rss_max = 0
  var fd_max = 0
  var threads_max = 0
  var cpu_sum = 0
  var cpu_peak = 0
  var alive_all = 1
  var key_changed = 0
  var modes_ok = 1
  var echo_failures = 0
  var last = Sample(
    t: 0, dt_ms: 0, echo: 0,
    a_dpid: 0, a_apid: 0, a_dpss: 0, a_drss: 0, a_dfd: 0, a_dthr: 0, a_dcpu: 0,
    a_apss: 0, a_arss: 0, a_afd: 0, a_athr: 0, a_acpu: 0,
    a_state: "", a_gen: 0, a_ticks: 0, a_path: "", a_sync: "", a_sgen: 0, a_relay: "",
    a_arun: 0, a_amode: "", a_dir_kb: 0, a_key: 0, a_alive: 0, a_cfgmode: 0, a_dirmode: 0,
    b_dpid: 0, b_apid: 0, b_dpss: 0, b_drss: 0, b_dfd: 0, b_dthr: 0, b_dcpu: 0,
    b_apss: 0, b_arss: 0, b_afd: 0, b_athr: 0, b_acpu: 0,
    b_state: "", b_gen: 0, b_ticks: 0, b_path: "", b_sync: "", b_sgen: 0, b_relay: "",
    b_arun: 0, b_amode: "", b_dir_kb: 0, b_key: 0, b_alive: 0, b_cfgmode: 0, b_dirmode: 0,
    ev_total: 0, ev_errors: 0, ev_probe: 0, ev_aexit: 0, ev_arestart: 0,
    ev_rdegraded: 0, ev_rrecovered: 0, ev_rotate: 0, ev_path: 0,
  )

  let window_s = if duration_s >= 7200 { 3600 } else if duration_s >= 6 { duration_s / 3 } else { 1 }
  let warmup_s = if duration_s >= 1200 { 120 } else { duration_s / 10 }
  let last_window_start = if duration_s > window_s { duration_s - window_s } else { 0 }
  var a_first_sum = 0
  var a_first_n = 0
  var a_last_sum = 0
  var a_last_n = 0
  var b_first_sum = 0
  var b_first_n = 0
  var b_last_sum = 0
  var b_last_n = 0

  for sample in samples {
    last = sample
    if sample.t > last_t { last_t = sample.t }
    if sample.a_dpss > pss_peak { pss_peak = sample.a_dpss }
    if sample.b_dpss > pss_peak { pss_peak = sample.b_dpss }
    if sample.a_apss > adapter_pss_peak { adapter_pss_peak = sample.a_apss }
    if sample.b_apss > adapter_pss_peak { adapter_pss_peak = sample.b_apss }
    if sample.a_drss > rss_max { rss_max = sample.a_drss }
    if sample.a_arss > rss_max { rss_max = sample.a_arss }
    if sample.b_drss > rss_max { rss_max = sample.b_drss }
    if sample.b_arss > rss_max { rss_max = sample.b_arss }
    if sample.a_dfd > fd_max { fd_max = sample.a_dfd }
    if sample.a_afd > fd_max { fd_max = sample.a_afd }
    if sample.b_dfd > fd_max { fd_max = sample.b_dfd }
    if sample.b_afd > fd_max { fd_max = sample.b_afd }
    if sample.a_dthr > threads_max { threads_max = sample.a_dthr }
    if sample.a_athr > threads_max { threads_max = sample.a_athr }
    if sample.b_dthr > threads_max { threads_max = sample.b_dthr }
    if sample.b_athr > threads_max { threads_max = sample.b_athr }
    let cpu_now = sample.a_dcpu + sample.a_acpu + sample.b_dcpu + sample.b_acpu
    cpu_sum += cpu_now
    if cpu_now > cpu_peak { cpu_peak = cpu_now }
    if sample.a_alive != 1 or sample.b_alive != 1 { alive_all = 0 }
    if sample.a_key != 0 or sample.b_key != 0 { key_changed = 1 }
    if sample.a_cfgmode != 600 or sample.a_dirmode != 700
      or sample.b_cfgmode != 600 or sample.b_dirmode != 700 { modes_ok = 0 }
    if sample.echo != 1 { echo_failures += 1 }
    if sample.t >= warmup_s and sample.t <= warmup_s + window_s {
      a_first_sum += sample.a_dpss
      a_first_n += 1
      b_first_sum += sample.b_dpss
      b_first_n += 1
    }
    if sample.t >= last_window_start {
      a_last_sum += sample.a_dpss
      a_last_n += 1
      b_last_sum += sample.b_dpss
      b_last_n += 1
    }
  }
  a_dpss_final = last.a_dpss
  b_dpss_final = last.b_dpss
  let pss_final_kb = max_int(a_dpss_final, b_dpss_final)
  let cpu_mean = mean_int(cpu_sum, sample_count)
  let a_first_mean = mean_int(a_first_sum, a_first_n)
  let a_last_mean = mean_int(a_last_sum, a_last_n)
  let b_first_mean = mean_int(b_first_sum, b_first_n)
  let b_last_mean = mean_int(b_last_sum, b_last_n)
  var a_delta = a_last_mean - a_first_mean
  var b_delta = b_last_mean - b_first_mean
  var a_allowed = a_first_mean * creep_pct / 100
  if a_allowed < creep_floor_kb { a_allowed = creep_floor_kb }
  var b_allowed = b_first_mean * creep_pct / 100
  if b_allowed < creep_floor_kb { b_allowed = creep_floor_kb }
  let a_creep_ok = a_first_n > 0 and a_last_n > 0 and a_delta <= a_allowed
  let b_creep_ok = b_first_n > 0 and b_last_n > 0 and b_delta <= b_allowed

  let key_a_start = meta_str(meta, "key_sha_alpha_start", "")
  let key_a_end = meta_str(meta, "key_sha_alpha_end", "")
  let key_b_start = meta_str(meta, "key_sha_beta_start", "")
  let key_b_end = meta_str(meta, "key_sha_beta_end", "")
  let key_meta_ok = !key_a_start.is_empty() and key_a_start == key_a_end
    and !key_b_start.is_empty() and key_b_start == key_b_end
  let events_count = events.len()
  let echo_final = last.echo == 1

  let duration_ok = duration_s >= gate_duration_s and gate_duration_s > 0
  let events_ok = events_count >= gate_min_events and gate_min_events > 0
  var kinds_ok = true
  for kind in all_kinds {
    if map_int(kind_counts, kind, 0) < gate_min_per_kind { kinds_ok = false }
  }
  let recovery_ok = failures == 0 and events_bounds_ok == 1 and events_count > 0
  let baseline_ok = aborted == 0 and baseline_failures == 0
  let alive_ok = alive_all == 1 and sample_count > 0 and clean_stop_ok == 1
  let final_health_ok = sample_count > 0 and echo_final
    and last.a_state == "running" and last.b_state == "running"
    and last.a_path == "direct" and last.b_path == "direct"
    and last.a_sync == "ok" and last.b_sync == "ok"
    and last.a_relay == "ready" and last.b_relay == "ready"
    and last.a_arun == 1 and last.b_arun == 1
  let memory_pss_ok = sample_count > 0 and pss_peak <= max_daemon_pss_kb
    and adapter_pss_peak <= max_adapter_pss_kb and rss_max <= max_rss_kb
  let memory_creep_ok = sample_count > 0 and a_creep_ok and b_creep_ok
  let fd_ok = sample_count > 0 and fd_max <= fd_max_bound
  let threads_ok = sample_count > 0 and threads_max <= threads_max_bound
  let cpu_ok = sample_count > 0 and cpu_mean <= cpu_mean_bound
  let enrollment_ok = sample_count > 0 and key_changed == 0 and key_meta_ok
    and modes_ok == 1 and state_perms_meta == 1 and last.ev_rotate == 0
  let complete_ok = finished == 1

  var pass = 1
  if !(duration_ok and events_ok and kinds_ok and recovery_ok and baseline_ok
    and alive_ok and final_health_ok and memory_pss_ok and memory_creep_ok
    and fd_ok and threads_ok and cpu_ok and enrollment_ok and complete_ok) {
    pass = 0
  }
  let word = if pass == 1 { "PASS" } else { "FAIL" }

  let finished_utc = meta_str(meta, "finished_utc", "unknown")
  let started_utc = meta_str(meta, "started_utc", "unknown")
  let host_text = meta_str(meta, "host", "unknown")
  let kernel_text = meta_str(meta, "kernel", "unknown")
  let load_start_text = meta_str(meta, "loadavg_start", "not-recorded")
  let load_end_text = meta_str(meta, "loadavg_end", "not-recorded")
  let image_text = meta_str(meta, "image_id", "unknown")
  let commit_text = meta_str(meta, "xnet_commit", "unknown")
  let source_commit_text = meta_str(meta, "source_commit", "unknown")
  let xsh_version_text = meta_str(meta, "xsh_version", "unknown")
  let xsh_sha_text = meta_str(meta, "xsh_sha256", "unknown")
  let seed_text = meta_str(meta, "seed", "unknown")
  let events_planned = meta_int(meta, "events_planned", 0)
  let tick_text = meta_str(meta, "tick_ms", "500")
  let adapter_mode_text = meta_str(meta, "adapter_mode", "c")
  let probe_text = meta_str(meta, "probe_interval_ms", "1000")
  let sync_text = meta_str(meta, "sync_interval_ms", "5000")
  let lease_text = meta_str(meta, "lease_ms", "600000")
  let topology_text = meta_str(meta, "topology", "router-fixed-nat")
  let nat_identities_text = meta_str(meta, "nat_identities", "A/B")
  let sample_interval_text = meta_str(meta, "sample_interval_s", "15")
  let nat_count = map_int(kind_counts, "nat_rebind", 0)
  let ctrl_count = map_int(kind_counts, "controller_outage", 0)
  let relay_count = map_int(kind_counts, "relay_failure", 0)
  let suspend_count = map_int(kind_counts, "suspend_resume", 0)
  var lines: List[Str] = []
  lines = [@lines, "# N6-E-UNIT-001 long-running daemon reliability soak receipt"]
  lines = [@lines, ""]
  lines = [@lines, "case: N6-E-UNIT-001"]
  lines = [@lines, f"gate-profile: {gate_profile}"]
  lines = [@lines, f"finished-utc: {finished_utc}"]
  lines = [@lines, f"started-utc: {started_utc}"]
  lines = [@lines, f"host: {host_text}"]
  lines = [@lines, f"kernel: {kernel_text}"]
  lines = [@lines, f"host-loadavg: start={load_start_text} end={load_end_text}"]
  lines = [@lines, f"image-id: {image_text}"]
  lines = [@lines, f"xnet-commit: {commit_text}"]
  lines = [@lines, f"source-commit: {source_commit_text}"]
  lines = [@lines, f"xsh: {xsh_version_text} sha256={xsh_sha_text}"]
  lines = [@lines, f"seed: {seed_text}"]
  lines = [@lines, f"duration-s: {duration_s} (requested {requested_duration_s}, minimum gate {gate_duration_s})"]
  lines = [@lines, "duration-note: PASS is tied to this recorded continuous real-time duration; longer multi-day runs reuse this harness and update the receipt"]
  lines = [@lines, f"chaos-events: planned={events_planned} executed={events_count} failures={failures} gate-min-events={gate_min_events} gate-min-per-kind={gate_min_per_kind}"]
  lines = [@lines, f"runtime-config: tick_ms={tick_text} adapter_mode={adapter_mode_text} probe_interval_ms={probe_text} sync_interval_ms={sync_text} lease_ms={lease_text} topology={topology_text} nat-identities={nat_identities_text} sample_interval_s={sample_interval_text}"]
  lines = [@lines, ""]
  lines = [@lines, "## Chaos events by kind"]
  for kind in seen_kinds {
    lines = [@lines, f"kind={kind} count={map_int(kind_counts, kind, 0)} failures={map_int(kind_failures, kind, 0)}"]
  }
  lines = [@lines, ""]
  lines = [@lines, "## Recovery by kind (ms)"]
  for kind in all_kinds {
    let list = match kind_recovery.get(kind) {
      Ok(found) => found,
      Err(_) => [],
    }
    let sorted = list |> sort()
    let bound = meta_int(meta, f"bound_{kind}_ms", 0)
    let kcount = map_int(kind_counts, kind, 0)
    let kfail = map_int(kind_failures, kind, 0)
    let p50 = percentile(sorted, 50)
    let p95 = percentile(sorted, 95)
    let pmax = percentile(sorted, 100)
    lines = [@lines, f"kind={kind} count={kcount} failures={kfail} p50_ms={p50} p95_ms={p95} max_ms={pmax} bound_ms={bound}"]
  }
  if !events.is_empty() {
    lines = [@lines, "event-detail:"]
    for row in events {
      lines = [@lines, f"  idx={row.idx} kind={row.kind} at={row.started_utc} fault_ms={row.fault_ms} recovery_ms={row.recovery_ms} bound_ms={row.bound_ms} outcome={row.outcome} detail={row.detail}"]
    }
  }
  lines = [@lines, ""]
  lines = [@lines, "## Recovery failures"]
  if event_failures.is_empty() {
    lines = [@lines, "none"]
  } else {
    for line in event_failures { lines = [@lines, line] }
  }
  lines = [@lines, ""]
  lines = [@lines, "## Health samples and bounded resources"]
  lines = [@lines, f"samples: count={sample_count} last_t_s={last_t} echo_failures={echo_failures} daemons-alive-all={alive_all}"]
  lines = [@lines, f"memory: pss_final_kb={pss_final_kb} (alpha={a_dpss_final} beta={b_dpss_final}) pss_peak_kb={pss_peak} bound_kb={max_daemon_pss_kb} adapter_pss_peak_kb={adapter_pss_peak} bound_kb={max_adapter_pss_kb} rss_max_kb={rss_max} bound_kb={max_rss_kb}"]
  lines = [@lines, f"memory-creep: warmup_s={warmup_s} window_s={window_s} alpha_first_mean_kb={a_first_mean} alpha_last_mean_kb={a_last_mean} alpha_delta_kb={a_delta} alpha_allowed_kb={a_allowed} beta_first_mean_kb={b_first_mean} beta_last_mean_kb={b_last_mean} beta_delta_kb={b_delta} beta_allowed_kb={b_allowed} rule=+{creep_pct}%-or-{creep_floor_kb}kB"]
  lines = [@lines, f"cpu: mean_ms_per_s={cpu_mean} peak_ms_per_s={cpu_peak} bound_mean_ms_per_s={cpu_mean_bound}"]
  lines = [@lines, f"fd: max={fd_max} bound={fd_max_bound}"]
  lines = [@lines, f"threads: max={threads_max} bound={threads_max_bound}"]
  lines = [@lines, f"event-log: total={last.ev_total} errors={last.ev_errors} probe_answered={last.ev_probe} adapter_exit={last.ev_aexit} adapter_restart={last.ev_arestart} relay_degraded={last.ev_rdegraded} relay_recovered={last.ev_rrecovered} rotate={last.ev_rotate} path_events={last.ev_path}"]
  lines = [@lines, f"enrollment-state: key_sha_alpha_start={key_a_start} key_sha_alpha_end={key_a_end} key_sha_beta_start={key_b_start} key_sha_beta_end={key_b_end} key_changed_sample={key_changed} modes_ok={modes_ok} state_perms_ok={state_perms_meta} rotate_events={last.ev_rotate}"]
  lines = [@lines, f"final-health: echo={last.echo} alpha_state={last.a_state} alpha_path={last.a_path} alpha_sync={last.a_sync} alpha_relay={last.a_relay} alpha_gen={last.a_gen} alpha_ticks={last.a_ticks} alpha_adapter_running={last.a_arun} beta_state={last.b_state} beta_path={last.b_path} beta_sync={last.b_sync} beta_relay={last.b_relay} beta_gen={last.b_gen} beta_ticks={last.b_ticks} beta_adapter_running={last.b_arun} clean_stop_ok={clean_stop_ok}"]
  lines = [@lines, ""]
  lines = [@lines, "## Verdicts"]
  lines = [@lines, verdict_line("duration", duration_ok, f"duration_s={duration_s} gate_duration_s={gate_duration_s}")]
  lines = [@lines, verdict_line("events", events_ok, f"events={events_count} gate_min_events={gate_min_events}")]
  lines = [@lines, verdict_line("kinds", kinds_ok, f"gate_min_per_kind={gate_min_per_kind} counts={nat_count},{ctrl_count},{relay_count},{suspend_count}")]
  lines = [@lines, verdict_line("recovery", recovery_ok, f"failures={failures}")]
  lines = [@lines, verdict_line("baseline", baseline_ok, f"aborted={aborted} baseline_failures={baseline_failures}")]
  lines = [@lines, verdict_line("daemon-alive", alive_ok, f"alive_all={alive_all} clean_stop_ok={clean_stop_ok}")]
  lines = [@lines, verdict_line("final-health", final_health_ok, f"echo={last.echo} paths={last.a_path}/{last.b_path} sync={last.a_sync}/{last.b_sync} relay={last.a_relay}/{last.b_relay}")]
  lines = [@lines, verdict_line("memory-pss", memory_pss_ok, f"pss_peak_kb={pss_peak} adapter_pss_peak_kb={adapter_pss_peak} rss_max_kb={rss_max}")]
  lines = [@lines, verdict_line("memory-creep", memory_creep_ok, f"alpha_delta_kb={a_delta} beta_delta_kb={b_delta}")]
  lines = [@lines, verdict_line("fd", fd_ok, f"fd_max={fd_max} bound={fd_max_bound}")]
  lines = [@lines, verdict_line("threads", threads_ok, f"threads_max={threads_max} bound={threads_max_bound}")]
  lines = [@lines, verdict_line("cpu", cpu_ok, f"mean_ms_per_s={cpu_mean} bound={cpu_mean_bound}")]
  lines = [@lines, verdict_line("enrollment", enrollment_ok, f"key_changed={key_changed} key_meta_ok={key_meta_ok} modes_ok={modes_ok} state_perms_ok={state_perms_meta} rotate={last.ev_rotate}")]
  lines = [@lines, verdict_line("complete", complete_ok, f"finished={finished} partial={partial}")]
  lines = [@lines, ""]
  lines = [@lines, f"verdict: {word}"]
  let final_line = f"N6_SOAK {word} duration_s={duration_s} events={events_count} failures={failures} pss_final_kb={pss_final_kb} rss_max_kb={rss_max} fd_max={fd_max} cpu_ms_per_s_mean={cpu_mean}"
  lines = [@lines, final_line]

  var text = ""
  for line in lines { text = text + line + "\n" }
  let _ = fp"{out_path}".write(text, mode: 0o644)
  print $final_line
  if pass == 1 { return 0 } else { return 1 }
}

let mode = args.get(0) ?? ""
if mode != "render" {
  eprint "usage: xsh dev/n6/soak/run.xsh render --raw DIR --out FILE [--partial]"
  exit 2
}
var raw_dir = ""
var out_path = ""
var partial = false
var index = 1
while index < args.len() {
  let argument = args[index]
  if argument == "--raw" and index + 1 < args.len() {
    raw_dir = args[index + 1]
    index += 2
  } else if argument == "--out" and index + 1 < args.len() {
    out_path = args[index + 1]
    index += 2
  } else if argument == "--partial" {
    partial = true
    index += 1
  } else {
    eprint "usage: xsh dev/n6/soak/run.xsh render --raw DIR --out FILE [--partial]"
    exit 2
  }
}
if raw_dir.is_empty() or out_path.is_empty() {
  eprint "usage: xsh dev/n6/soak/run.xsh render --raw DIR --out FILE [--partial]"
  exit 2
}
let status = render(raw_dir, out_path, partial)
exit status
