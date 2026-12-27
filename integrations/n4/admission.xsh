##! Synthetic admission gate modelling the pinned usr `agent-admit` contract.
##!
##! No cgroup, launcher or host privilege is invoked in N4-A. The gate keeps a
##! host memory and pid budget, refuses requests that exceed what the host can
##! ever hold with code 69, refuses requests that do not fit the committed
##! budget with code 75, and refuses missing or invalid limits with code 78.
##! Every admitted execution lease belongs to a distinct execution account
##! `exec-<session_id>`, expires no later than the session, and is released by
##! `release` or renewed only inside the session expiry.

use contracts.error as xerr
use contracts.identity as id

## Lab default host memory ceiling: 1 GiB.
export const DEFAULT_MEMORY_MAX_BYTES = 1073741824

## Lab default host pid ceiling, matching usr `--pids-max`.
export const DEFAULT_PIDS_MAX = 4096

## Largest host memory ceiling accepted from a lab budget declaration.
export const MAX_HOST_MEMORY_BYTES = 17179869184

## Largest host pid ceiling accepted from a lab budget declaration.
export const MAX_HOST_PIDS = 1048576

## Most live execution leases tracked by a synthetic host.
export const MAX_LEASES = 64

## Largest execution leaf name in bytes.
export const MAX_NAME_BYTES = 63

## Largest scripted command in bytes.
export const MAX_COMMAND_BYTES = 256

## Execution class from the pinned usr CLI.
export enum WorkClass: Str {
  Agent = "agent",
  Bench = "bench",
  Qualification = "qualification",
}

## Host budget declaration: limits the host can enforce and its class.
export type HostBudget = {
  memory_max_bytes: Int,
  pids_max: Int,
  class: WorkClass,
}

## Committed budget plus the session/device context used for one admission.
export type Committed = {
  memory_bytes: Int,
  pids: Int,
  leases: Map[ExecLease],
  now_ms: Int,
  session_device: Str,
  session_expires_ms: Int,
}

## One bounded execution request.
export type AdmissionRequest = {
  session_id: Str,
  class: WorkClass,
  name: Str,
  memory_bytes: Int,
  pids: Int,
  command: Str,
}

## One admitted execution lease with a distinct execution account.
export type ExecLease = {
  lease_id: Str,
  session_id: Str,
  class: WorkClass,
  name: Str,
  memory_bytes: Int,
  pids: Int,
  admitted_ms: Int,
  expires_ms: Int,
}

## Typed admission refusals mapped to the pinned usr codes 69, 75 and 78.
export error AdmissionRefusal = OverHost(memory_bytes: Int, memory_max_bytes: Int, pids: Int, pids_max: Int) |
  BudgetFull(committed_memory_bytes: Int, requested_memory_bytes: Int, committed_pids: Int, requested_pids: Int) |
  InvalidLimits(reason: Str)

## Wire refusal code for an admission refusal.
export pure refusal_code(failure: Error) -> Int {
  match failure {
    AdmissionRefusal.OverHost {..} => 69
    AdmissionRefusal.BudgetFull {..} => 75
    AdmissionRefusal.InvalidLimits {..} => 78
    else => 78
  }
}

## Short refusal text for an admission refusal.
export pure refusal_text(failure: Error) -> Str {
  match failure {
    AdmissionRefusal.OverHost { memory_bytes, memory_max_bytes, pids, pids_max } => {
      f"over-host memory={memory_bytes} memory_max={memory_max_bytes} pids={pids} pids_max={pids_max}"
    }
    AdmissionRefusal.BudgetFull { committed_memory_bytes, requested_memory_bytes, committed_pids, requested_pids } => {
      f"budget-full committed_memory={committed_memory_bytes} requested_memory={requested_memory_bytes} committed_pids={committed_pids} requested_pids={requested_pids}"
    }
    AdmissionRefusal.InvalidLimits { reason } => reason
    else => failure.message
  }
}

## The distinct execution account for one session.
export pure execution_account(session_id: Str) -> Str {
  "exec-" + session_id
}

## Default lab host budget for one class.
export pure default_budget(work_class: WorkClass = .Agent) -> HostBudget {
  HostBudget(memory_max_bytes: DEFAULT_MEMORY_MAX_BYTES, pids_max: DEFAULT_PIDS_MAX, class: work_class)
}

## Empty committed budget bound to one session and its device.
export pure empty_committed(session_device: Str, session_expires_ms: Int, now_ms: Int) -> Committed {
  Committed(
    memory_bytes: 0, pids: 0, leases: {},
    now_ms:, session_device:, session_expires_ms:,
  )
}

pure budget_ok(budget: HostBudget) -> Result[Unit, AdmissionRefusal] {
  if budget.memory_max_bytes <= 0 or budget.memory_max_bytes > MAX_HOST_MEMORY_BYTES {
    return Err(AdmissionRefusal.InvalidLimits(
      reason: f"invalid host memory limit {budget.memory_max_bytes}",
    ))
  }
  if budget.pids_max <= 0 or budget.pids_max > MAX_HOST_PIDS {
    return Err(AdmissionRefusal.InvalidLimits(
      reason: f"invalid host pid limit {budget.pids_max}",
    ))
  }
  Ok(())
}

pure committed_ok(committed: Committed) -> Result[Unit, AdmissionRefusal] {
  if committed.memory_bytes < 0 or committed.pids < 0 {
    return Err(AdmissionRefusal.InvalidLimits(reason: "committed budget is negative"))
  }
  if committed.now_ms < 0 or committed.session_expires_ms < 0 {
    return Err(AdmissionRefusal.InvalidLimits(reason: "admission time is negative"))
  }
  if committed.now_ms >= committed.session_expires_ms {
    return Err(AdmissionRefusal.InvalidLimits(reason: "session has expired"))
  }
  guard id.name_ok(committed.session_device) else {
    return Err(AdmissionRefusal.InvalidLimits(
      reason: f"invalid session device {committed.session_device}",
    ))
  }
  if committed.leases.len() > MAX_LEASES {
    return Err(AdmissionRefusal.InvalidLimits(reason: "lease table is full"))
  }
  Ok(())
}

pure request_name_ok(name: Str) -> Bool {
  name.byte_len() <= MAX_NAME_BYTES and rx"^[a-z0-9][a-z0-9._-]*$".matches(name)
}

pure request_ok(request: AdmissionRequest) -> Result[Unit, AdmissionRefusal] {
  guard id.name_ok(request.session_id) else {
    return Err(AdmissionRefusal.InvalidLimits(
      reason: f"invalid session id {request.session_id}",
    ))
  }
  guard request_name_ok(request.name) else {
    return Err(AdmissionRefusal.InvalidLimits(reason: f"invalid execution name {request.name}"))
  }
  if request.memory_bytes <= 0 {
    return Err(AdmissionRefusal.InvalidLimits(reason: "requested memory must be positive"))
  }
  if request.pids <= 0 or request.pids > MAX_HOST_PIDS {
    return Err(AdmissionRefusal.InvalidLimits(reason: f"invalid requested pids {request.pids}"))
  }
  let command_bytes = bytes.from_text(request.command)
  if command_bytes.len() == 0 or command_bytes.len() > MAX_COMMAND_BYTES {
    return Err(AdmissionRefusal.InvalidLimits(reason: "invalid scripted command"))
  }
  Ok(())
}

## Admits one execution request against the host budget and committed state.
export pure admit(
  budget: HostBudget,
  committed: Committed,
  request: AdmissionRequest,
) -> Result[ExecLease, AdmissionRefusal] {
  let _ = budget_ok(budget)?
  let _ = committed_ok(committed)?
  let _ = request_ok(request)?
  if execution_account(request.session_id) == committed.session_device {
    return Err(AdmissionRefusal.InvalidLimits(
      reason: "execution account equals the session device identity",
    ))
  }
  if request.session_id == committed.session_device {
    return Err(AdmissionRefusal.InvalidLimits(
      reason: "execution session equals the session device identity",
    ))
  }
  if request.memory_bytes > budget.memory_max_bytes or request.pids > budget.pids_max {
    return Err(AdmissionRefusal.OverHost(
      memory_bytes: request.memory_bytes, memory_max_bytes: budget.memory_max_bytes,
      pids: request.pids, pids_max: budget.pids_max,
    ))
  }
  let total_memory = committed.memory_bytes + request.memory_bytes
  let total_pids = committed.pids + request.pids
  if total_memory > budget.memory_max_bytes or total_pids > budget.pids_max {
    return Err(AdmissionRefusal.BudgetFull(
      committed_memory_bytes: committed.memory_bytes,
      requested_memory_bytes: request.memory_bytes,
      committed_pids: committed.pids,
      requested_pids: request.pids,
    ))
  }
  let lease_id = f"lease-{request.session_id}-{request.name}"
  if lease_id in committed.leases {
    return Err(AdmissionRefusal.InvalidLimits(reason: f"lease {lease_id} is already committed"))
  }
  Ok(ExecLease(
    lease_id:,
    session_id: request.session_id,
    class: request.class,
    name: request.name,
    memory_bytes: request.memory_bytes,
    pids: request.pids,
    admitted_ms: committed.now_ms,
    expires_ms: committed.session_expires_ms,
  ))
}

## Commits an admitted lease into the committed budget.
export pure commit_lease(committed: Committed, lease: ExecLease) -> Result[Committed, AdmissionRefusal] {
  let _ = committed_ok(committed)?
  if lease.memory_bytes <= 0 or lease.pids <= 0 {
    return Err(AdmissionRefusal.InvalidLimits(reason: "lease limits must be positive"))
  }
  guard id.name_ok(lease.session_id) else {
    return Err(AdmissionRefusal.InvalidLimits(reason: "invalid lease session id"))
  }
  if lease.expires_ms <= committed.now_ms or lease.expires_ms > committed.session_expires_ms {
    return Err(AdmissionRefusal.InvalidLimits(reason: "lease expiry is outside the session"))
  }
  if lease.lease_id in committed.leases {
    return Err(AdmissionRefusal.InvalidLimits(reason: f"lease {lease.lease_id} is already committed"))
  }
  if committed.leases.len() >= MAX_LEASES {
    return Err(AdmissionRefusal.InvalidLimits(reason: "lease table is full"))
  }
  var next = committed
  next.memory_bytes = committed.memory_bytes + lease.memory_bytes
  next.pids = committed.pids + lease.pids
  next.leases = committed.leases.set(lease.lease_id, lease)
  Ok(next)
}

## Releases a lease and returns its budget to the committed state.
export pure release(committed: Committed, lease_id: Str) -> Result[Committed, Error] {
  guard let lease = committed.leases.get(lease_id) else {
    return Err(xerr.XnetError.Invalid(f"unknown lease {lease_id}"))
  }
  var next = committed
  let memory_after = committed.memory_bytes - lease.memory_bytes
  let pids_after = committed.pids - lease.pids
  next.memory_bytes = if memory_after < 0 { 0 } else { memory_after }
  next.pids = if pids_after < 0 { 0 } else { pids_after }
  next.leases = committed.leases.remove(lease_id)
  Ok(next)
}

## Renews a lease only inside the session expiry.
export pure renew(
  committed: Committed,
  lease_id: Str,
  now_ms: Int,
  expires_ms: Int,
) -> Result[Committed, Error] {
  guard let lease = committed.leases.get(lease_id) else {
    return Err(xerr.XnetError.Invalid(f"unknown lease {lease_id}"))
  }
  if now_ms < committed.now_ms {
    return Err(xerr.XnetError.Invalid("renewal time precedes admission"))
  }
  if expires_ms <= now_ms {
    return Err(xerr.XnetError.Invalid("renewed lease must expire in the future"))
  }
  if expires_ms > committed.session_expires_ms {
    return Err(xerr.XnetError.Bounds(limit: committed.session_expires_ms, received: expires_ms))
  }
  let updated = ExecLease(
    lease_id: lease.lease_id, session_id: lease.session_id, class: lease.class,
    name: lease.name, memory_bytes: lease.memory_bytes, pids: lease.pids,
    admitted_ms: lease.admitted_ms, expires_ms:,
  )
  var next = committed
  next.now_ms = now_ms
  next.leases = committed.leases.set(lease_id, updated)
  Ok(next)
}
