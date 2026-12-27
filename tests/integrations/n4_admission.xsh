##! Synthetic admission gate tests: budgets, leases, refusals 69/75/78.

use bytes
use contracts.error as xerr
use integrations.n4.admission as adm

proc session_id() -> Str { "sess-0123456789abcdef" }

proc request(name: Str, memory_bytes: Int, pids: Int) -> adm.AdmissionRequest {
  adm.AdmissionRequest(
    session_id: session_id(), class: .Agent, name:, memory_bytes:, pids:, command: "script",
  )
}

proc admit_code(
  budget: adm.HostBudget,
  committed: adm.Committed,
  req: adm.AdmissionRequest,
) -> Int {
  match adm.admit(budget, committed, req) {
    Ok(_) => 0
    Err(failure) => adm.refusal_code(failure)
  }
}

test admit_commit_release_and_renew {
  let budget = adm.default_budget(.Agent)
  assert budget.memory_max_bytes == adm.DEFAULT_MEMORY_MAX_BYTES
  assert budget.pids_max == adm.DEFAULT_PIDS_MAX
  assert adm.execution_account(session_id()) == "exec-sess-0123456789abcdef"
  var committed = adm.empty_committed("alpha", 4000, 1000)
  assert committed.memory_bytes == 0 and committed.pids == 0 and committed.leases.len() == 0
  let first_request = request("worker-1", 104857600, 10)
  let lease = adm.admit(budget, committed, first_request)?
  assert lease.lease_id == "lease-sess-0123456789abcdef-worker-1"
  assert lease.session_id == session_id()
  assert lease.class == .Agent
  assert lease.name == "worker-1"
  assert lease.memory_bytes == 104857600 and lease.pids == 10
  assert lease.admitted_ms == 1000 and lease.expires_ms == 4000
  let committed_two = adm.commit_lease(budget, committed, lease)?
  assert committed_two.memory_bytes == 104857600 and committed_two.pids == 10
  assert committed_two.leases.len() == 1
  let second = adm.admit(budget, committed_two, request("worker-2", 52428800, 5))?
  assert second.lease_id == "lease-sess-0123456789abcdef-worker-2"
  let committed_three = adm.commit_lease(budget, committed_two, second)?
  assert committed_three.memory_bytes == 157286400 and committed_three.pids == 15
  assert committed_three.leases.len() == 2
  let released = adm.release(committed_three, lease.lease_id)?
  assert released.memory_bytes == 52428800 and released.pids == 5
  assert released.leases.len() == 1
  assert adm.release(released, lease.lease_id) is Err(_)
  var inconsistent = committed_two
  inconsistent.memory_bytes = 1
  assert adm.release(inconsistent, lease.lease_id) is Err(_)
  let renewed = adm.renew(released, second.lease_id, 2000, 3000)?
  assert renewed.now_ms == 2000
  assert renewed.leases.get(second.lease_id)?.expires_ms == 3000
  assert renewed.memory_bytes == 52428800 and renewed.pids == 5
  assert adm.renew(renewed, second.lease_id, 1500, 3500) is Err(_)
  assert adm.renew(released, second.lease_id, 4000, 4000) is Err(_)
  assert adm.renew(released, second.lease_id, 3999, 4000) is Ok(_)
  assert adm.renew(released, second.lease_id, 4000, 4001) is Err(_)
  assert adm.renew(renewed, second.lease_id, 2000, 4001) is Err(_)
  assert adm.renew(renewed, second.lease_id, 2000, 2000) is Err(_)
  assert adm.renew(renewed, "lease-missing", 2000, 3000) is Err(_)
  assert adm.renew(renewed, second.lease_id, 3000, 4000) is Err(_)
  let renewable = adm.renew(renewed, second.lease_id, 2999, 4000)?
  assert renewable.leases.get(second.lease_id)?.expires_ms == 4000
  let _ = committed
}

test admission_refusals_map_to_69_75_78 {
  let budget = adm.default_budget(.Agent)
  let committed = adm.empty_committed("alpha", 4000, 1000)
  let huge = request("huge", adm.DEFAULT_MEMORY_MAX_BYTES + 1, 1)
  assert admit_code(budget, committed, huge) == 69
  let many_pids = request("pids", 1024, adm.DEFAULT_PIDS_MAX + 1)
  assert admit_code(budget, committed, many_pids) == 69

  let first = adm.admit(budget, committed, request("first", 536870912, 100))?
  let committed_one = adm.commit_lease(budget, committed, first)?
  let over_memory = request("second", 629145600, 1)
  assert admit_code(budget, committed_one, over_memory) == 75
  let over_pids = request("second-pids", 1024, 4000)
  assert admit_code(budget, committed_one, over_pids) == 75

  let zero_memory = adm.HostBudget(memory_max_bytes: 0, pids_max: 4096, class: .Agent)
  assert admit_code(zero_memory, committed, request("x", 1, 1)) == 78
  let zero_pids = adm.HostBudget(memory_max_bytes: 1024, pids_max: 0, class: .Agent)
  assert admit_code(zero_pids, committed, request("x", 1, 1)) == 78
  let huge_host = adm.HostBudget(
    memory_max_bytes: adm.MAX_HOST_MEMORY_BYTES + 1, pids_max: 4096, class: .Agent,
  )
  assert admit_code(huge_host, committed, request("x", 1, 1)) == 78
  let huge_pid_host = adm.HostBudget(
    memory_max_bytes: 1024, pids_max: adm.MAX_HOST_PIDS + 1, class: .Agent,
  )
  assert admit_code(huge_pid_host, committed, request("x", 1, 1)) == 78

  var negative_committed = adm.empty_committed("alpha", 4000, 1000)
  negative_committed.memory_bytes = -1
  assert admit_code(budget, negative_committed, request("x", 1, 1)) == 78
  var expired_committed = adm.empty_committed("alpha", 1000, 1000)
  assert admit_code(budget, expired_committed, request("x", 1, 1)) == 78
  let invalid_device = adm.empty_committed("BAD", 4000, 1000)
  assert admit_code(budget, invalid_device, request("x", 1, 1)) == 78

  let bad_session = adm.AdmissionRequest(
    session_id: "BAD", class: .Agent, name: "x", memory_bytes: 1, pids: 1, command: "script",
  )
  assert admit_code(budget, committed, bad_session) == 78
  assert admit_code(budget, committed, request("Bad", 1, 1)) == 78
  assert admit_code(budget, committed, request("x", 0, 1)) == 78
  assert admit_code(budget, committed, request("x", 1, 0)) == 78
  assert admit_code(budget, committed, request("x", 1, adm.MAX_HOST_PIDS + 1)) == 78
  let empty_command = adm.AdmissionRequest(
    session_id: session_id(), class: .Agent, name: "x",
    memory_bytes: 1, pids: 1, command: "",
  )
  assert admit_code(budget, committed, empty_command) == 78

  let conflict_committed = adm.empty_committed(adm.execution_account(session_id()), 4000, 1000)
  assert admit_code(budget, conflict_committed, request("x", 1, 1)) == 78
  let same_session_committed = adm.empty_committed(session_id(), 4000, 1000)
  assert admit_code(budget, same_session_committed, request("x", 1, 1)) == 78

  let class_request = adm.AdmissionRequest(
    session_id: session_id(), class: .Qualification, name: "qual",
    memory_bytes: 1024, pids: 1, command: "script",
  )
  let qual_lease = adm.admit(adm.default_budget(.Qualification), committed, class_request)?
  assert qual_lease.class == .Qualification
  let _ = expired_committed
}

test commit_and_limits {
  let budget = adm.default_budget(.Agent)
  let committed = adm.empty_committed("alpha", 4000, 1000)
  let lease = adm.admit(budget, committed, request("one", 1024, 1))?
  let next = adm.commit_lease(budget, committed, lease)?
  assert admit_code(budget, next, request("one", 1024, 1)) == 78
  let duplicate = match adm.commit_lease(budget, next, lease) {
    Ok(_) => 0
    Err(failure) => adm.refusal_code(failure)
  }
  assert duplicate == 78
  let outside = adm.ExecLease(
    lease_id: "lease-outside", session_id: session_id(), class: .Agent, name: "outside",
    memory_bytes: 1, pids: 1, admitted_ms: 1000, expires_ms: 4001,
  )
  match adm.commit_lease(budget, committed, outside) {
    Ok(_) => assert false
    Err(failure) => assert adm.refusal_code(failure) == 78
  }
  let invalid = adm.ExecLease(
    lease_id: "lease-invalid", session_id: "BAD", class: .Agent, name: "invalid",
    memory_bytes: 1, pids: 1, admitted_ms: 1000, expires_ms: 4000,
  )
  match adm.commit_lease(budget, committed, invalid) {
    Ok(_) => assert false
    Err(failure) => assert adm.refusal_code(failure) == 78
  }
  var full = adm.empty_committed("alpha", 4000, 1000)
  var index = 0
  while index < adm.MAX_LEASES {
    let lease_i = adm.admit(budget, full, request(f"worker-{index}", 1, 1))?
    full = adm.commit_lease(budget, full, lease_i)?
    index += 1
  }
  assert full.leases.len() == adm.MAX_LEASES
  let extra = adm.admit(budget, full, request("extra", 1, 1))?
  match adm.commit_lease(budget, full, extra) {
    Ok(_) => assert false
    Err(failure) => assert adm.refusal_code(failure) == 78
  }
}

test refusal_helpers_and_determinism {
  let budget = adm.default_budget(.Agent)
  let committed = adm.empty_committed("alpha", 4000, 1000)
  let req = request("det", 1024, 2)
  let first = adm.admit(budget, committed, req)?
  let second = adm.admit(budget, committed, req)?
  assert first == second
  match adm.admit(budget, committed, request("huge", adm.DEFAULT_MEMORY_MAX_BYTES + 1, 1)) {
    Ok(_) => assert false
    Err(failure) => {
      assert adm.refusal_code(failure) == 69
      assert "over-host" in adm.refusal_text(failure)
    }
  }
  match adm.admit(budget, adm.empty_committed("BAD", 4000, 1000), req) {
    Ok(_) => assert false
    Err(failure) => {
      assert adm.refusal_code(failure) == 78
      assert "invalid" in adm.refusal_text(failure)
    }
  }
  let other: Error = xerr.XnetError.Invalid(message: "other")
  assert adm.refusal_code(other) == 78
  assert adm.refusal_text(other) == "other"
}

test class_mismatch_and_commit_budget_checks {
  let budget = adm.default_budget(.Agent)
  let committed = adm.empty_committed("alpha", 4000, 1000)
  let wrong_class = adm.AdmissionRequest(
    session_id: session_id(), class: .Bench, name: "bench",
    memory_bytes: 1024, pids: 1, command: "script",
  )
  assert admit_code(budget, committed, wrong_class) == 78

  let lease = adm.admit(budget, committed, request("one", 1024, 1))?
  let small_budget = adm.HostBudget(memory_max_bytes: 512, pids_max: 4096, class: .Agent)
  match adm.commit_lease(small_budget, committed, lease) {
    Ok(_) => assert false
    Err(failure) => assert adm.refusal_code(failure) == 69
  }
  var full_committed = adm.empty_committed("alpha", 4000, 1000)
  full_committed.memory_bytes = budget.memory_max_bytes
  match adm.commit_lease(budget, full_committed, lease) {
    Ok(_) => assert false
    Err(failure) => assert adm.refusal_code(failure) == 75
  }
  let wrong_class_lease = adm.ExecLease(
    lease_id: "lease-class", session_id: session_id(), class: .Qualification, name: "qual",
    memory_bytes: 1, pids: 1, admitted_ms: 1000, expires_ms: 4000,
  )
  match adm.commit_lease(budget, committed, wrong_class_lease) {
    Ok(_) => assert false
    Err(failure) => assert adm.refusal_code(failure) == 78
  }
  let _ = lease
}

test lease_live_and_parse_size {
  let budget = adm.default_budget(.Agent)
  let committed = adm.empty_committed("alpha", 4000, 1000)
  let lease = adm.admit(budget, committed, request("live", 1024, 1))?
  assert adm.lease_live(lease, 1000)
  assert adm.lease_live(lease, 3999)
  assert !adm.lease_live(lease, 4000)
  assert !adm.lease_live(lease, 999)
  let live_committed = adm.commit_lease(budget, committed, lease)?
  assert adm.renew(live_committed, lease.lease_id, 4000, 4000) is Err(_)
  assert adm.renew(live_committed, lease.lease_id, 5000, 6000) is Err(_)

  assert adm.parse_size("60000")? == 60000
  assert adm.parse_size("16MiB")? == 16777216
  assert adm.parse_size("16Mi")? == 16777216
  assert adm.parse_size("1G")? == 1073741824
  assert adm.parse_size("1GiB")? == 1073741824
  assert adm.parse_size("1GB")? == 1000000000
  assert adm.parse_size("2M")? == 2097152
  assert adm.parse_size("4K")? == 4096
  assert adm.parse_size("") is Err(_)
  assert adm.parse_size("0") is Err(_)
  assert adm.parse_size("-1") is Err(_)
  assert adm.parse_size("abc") is Err(_)
  assert adm.parse_size("12XB") is Err(_)
  assert adm.parse_size("99999999999999999G") is Err(_)
}
