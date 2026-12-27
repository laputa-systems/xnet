##! Shared failure family for xnet boundary contracts.
##!
##! Data-plane and control-plane parsers refuse malformed or out-of-bounds input
##! with one of these variants so callers can distinguish bad input from stale
##! state, expiry, and policy denial.

## Failure variants shared by all xnet boundary contracts.
export error XnetError = Invalid(message: Str) | Unsupported(message: Str) | Denied(reason: Str) | Stale(generation: Int, current: Int) | Expired(deadline_ms: Int, now_ms: Int) | Bounds(limit: Int, received: Int)
