##! Validates the frozen qualification matrix schema, evidence and IDs.

use fs
use json
use set

type Case = {
  id: Str,
  milestone: Str,
  lane: Str,
  title: Str,
  requirement: Str,
  method: Str,
  evidence: List[Str],
  status: Str,
  notes: Str,
}

type ContractTests = {command: Str, result: Str, files: Map[Int]}

type Baseline = {contract_tests_at_7474124: ContractTests, check_scope: Str, pending_lane_b: List[Str], note: Str}

type Matrix = {
  schema: Str,
  base_commit: Str,
  statuses: List[Str],
  methods: List[Str],
  lanes: Map[Str],
  baseline: Baseline,
  cases: List[Case],
}

pure evidence_path(entry: Str) -> Str {
  var text = entry.trim()
  let marker = text.find("::") ?? -1
  if marker >= 0 { text = text[0..marker] }
  text
}

test matrix_is_frozen_and_consistent {
  let raw = json.read(p"conformance/cases.json")?
  let matrix = raw.require(Matrix)?
  assert matrix.schema == "xnet-conformance-cases-v1"
  assert matrix.base_commit == "7474124"
  let cases = matrix.cases
  assert !cases.is_empty()
  let milestones = ["N0", "N1", "N2", "N3", "N4", "N5", "N6", "N7"]
  var seen: Set[Str] = set.empty()
  var counts: Map[Int] = {}
  var per_milestone: Map[Int] = {}
  let id_pattern = rx"^N[0-7]-[A-F]-(UNIT|MODEL|NETNS|RELAY|FUZZ|NEG|BENCH|REVIEW)-[0-9]{3}$"
  for item in cases {
    assert id_pattern.matches(item.id), f"invalid id {item.id}"
    assert !(item.id in seen), f"duplicate id {item.id}"
    seen = seen.add(item.id)
    assert item.milestone in milestones
    let id_milestone = item.id.split("-")[0]
    assert id_milestone == item.milestone, f"milestone mismatch for {item.id}"
    assert item.lane in matrix.lanes, f"unknown lane {item.lane} in {item.id}"
    assert item.method in matrix.methods, f"unknown method {item.method} in {item.id}"
    assert item.status in matrix.statuses, f"unknown status {item.status} in {item.id}"
    assert !item.title.is_empty() and !item.requirement.is_empty() and !item.notes.is_empty()
    assert !item.evidence.is_empty(), f"missing evidence in {item.id}"
    counts[item.status] = (counts.get(item.status) ?? 0) + 1
    per_milestone[item.milestone] = (per_milestone.get(item.milestone) ?? 0) + 1
    if item.milestone == "N7" {
      assert item.status == "planned", f"owner-gated case {item.id} must stay planned"
    }
    if item.milestone in ["N4", "N5", "N6"] and item.status != "planned" {
      assert item.status in ["implemented", "passing", "failing"], f"invalid {item.milestone} status in {item.id}"
    }
    if item.status == "passing" {
      for entry in item.evidence {
        let missing_marker = entry.find("placeholder") == null and entry.find("pending") == null
        assert missing_marker, f"placeholder evidence in passing case {item.id}: {entry}"
        let path = evidence_path(entry)
        assert !path.is_empty(), f"empty evidence path in {item.id}"
        assert fp"{path}".exists()?, f"missing evidence path {path} in {item.id}"
      }
    }
  }

  let frozen = collect {
    for line in p"conformance/frozen-ids.txt".lines()? {
      let trimmed = line.trim()
      yield trimmed when !trimmed.is_empty()
    }
  }
  assert !frozen.is_empty()
  var frozen_seen: Set[Str] = set.empty()
  for id in frozen {
    assert !(id in frozen_seen), f"duplicate frozen id {id}"
    frozen_seen = frozen_seen.add(id)
    assert id in seen, f"frozen id missing from cases.json: {id}"
  }

  let contract_tests = matrix.baseline.contract_tests_at_7474124
  assert contract_tests.result == "64 passed; 0 failed; 0 skipped"
  var contract_total = 0
  var lock_total = 0
  for {key, value} in contract_tests.files {
    if key == "tests/bootstrap/lock.xsh" {
      lock_total += value
    } else {
      assert key.starts_with("tests/contracts/")
      contract_total += value
    }
  }
  assert contract_total == 63
  assert lock_total == 1
  assert contract_total + lock_total == 64
  assert !matrix.baseline.check_scope.is_empty()
  assert !matrix.baseline.pending_lane_b.is_empty()

  let passing = counts.get("passing") ?? 0
  let implemented = counts.get("implemented") ?? 0
  let failing = counts.get("failing") ?? 0
  let planned = counts.get("planned") ?? 0
  let n0 = per_milestone.get("N0") ?? 0
  let n1 = per_milestone.get("N1") ?? 0
  let n2 = per_milestone.get("N2") ?? 0
  let n3 = per_milestone.get("N3") ?? 0
  let n4 = per_milestone.get("N4") ?? 0
  let n5 = per_milestone.get("N5") ?? 0
  let skeleton = (per_milestone.get("N6") ?? 0) + (per_milestone.get("N7") ?? 0)
  print f"matrix cases={cases.len()} passing={passing} implemented={implemented} failing={failing} planned={planned} N0={n0} N1={n1} N2={n2} N3={n3} N4={n4} N5={n5} N6-N7={skeleton}"
}
