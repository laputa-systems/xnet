# xnet acceptance and qualification denominator

[conformance/cases.json](../conformance/cases.json) is the frozen qualification matrix: every case has an ID, a milestone (N0–N7), a lane (A–F), the requirement it evidences from [docs/roadmap.md](roadmap.md), its method, the evidence path, and a baseline status. Case IDs are frozen at the N0 checkpoint; additions are allowed, removals or renames need coordinator approval.

## Report classes

Every report separates four classes and never treats one as another:

- **Proven**: a mechanical check or formal model establishes the property under the stated assumptions, with the command and output committed as evidence.
- **Tested**: an executable test or real-environment run demonstrates the behavior; the receipt names the environment, version pins and seed or fixture.
- **Unverified**: implemented or planned but not run, or run only outside the stated environment; carries the exact blocker.
- **Unsupported**: outside the promised scope or impossible on the stated target; recorded with the reason and the roadmap scope boundary it falls under.

A skipped required gate is never reported as passing. A baseline entry that only names a planned case is not evidence.

## Denominators

- The denominator for a milestone is the set of cases tagged with that milestone in `conformance/cases.json`, grouped by method (contract/unit, model/property, namespace/real-kernel, relay/TLS, fuzz/parser, negative/security, benchmark, review).
- A milestone gate passes only when every case for it is `passing` or explicitly `unsupported` with an owner-approved scope note; `planned`, `implemented` without a receipt, and `failing` count as not passed.
- Tests not listed in the matrix are supporting evidence, not denominator entries. The denominator is never reduced after a milestone is declared; new cases are added as `planned` and gated by the same rules.
- Default-deny claims require a negative test for each admission path (control enrollment, peer map application, relay bind/route, policy evaluation, DNS scoping, subnet routes); absence of a positive test is not evidence of denial.

## Evidence rules

- Every receipt records the exact commit, the binaries or container images used (with digests), host and kernel or OS version, seed where randomness is involved, and the observed output. Numbers in the matrix or docs are copied from committed receipts, never estimated silently; estimates are labeled.
- Development-only tools and reference sources are pinned in `sources.lock.json` (inputs, references, devtools) and never enter the shipped Linux closure.
- Performance numbers follow the roadmap's comparison rules: identical hardware, MTU, payload, concurrency, path and impairment; uncontended hosts; baseline retained; misses explained.
- Security-sensitive changes (controller trust, ACL/revocation, key lifecycle, relay authentication, memory safety, platform privileges) carry an independent review record under `docs/reviews/` before merge or before the relevant gate.

## N0 baseline at freeze

The N0 freeze checkpoint is the commit that moved `N0-B-UNIT-001` to `passing` after the reproducible-build receipt (`a77d816`), merged with the lane B/C/D/E spikes. At that commit:

- All 32 N0 cases in `conformance/cases.json` are `passing`; 75 cases total, 35 `passing`, 40 `planned` (N1–N7, with N4–N7 skeletons).
- `xsht check .` is clean and `xsht test` passes 148 tests with no failures.
- Contract boundary tests at `7474124`: 64 tests; the fuzz corpus adds 2 under `tests/model`.
- Backend decision and measurements: `docs/backend-decision.md` with receipts under `dev/spike/receipts/`, reproducible build at `dev/spike/receipts/reproducible-build.txt`.
- Independent contract review: `docs/reviews/n0-contract-review.md`, must-fix findings resolved in `cb5b626`.
- Simulator, namespace harness and bench skeleton: `tests/model/`, `tests/netns/receipts/threadripper-N0.txt`, `dev/bench/`.
- Items that require N1–N7 implementation remain `planned` with their frozen IDs.

## N1 baseline

N1 complete (code at `1db26eb`, records finalized in the following docs commit): all six N1 cases passing after the independent review follow-ups; 41 of 75 matrix cases passing (32 N0 + 6 N1 + 3 earlier). Receipts refreshed after review fixes; `xsht check .` clean and 174 tests pass. Residual unverified items remain as recorded in `docs/backend-decision.md` and `docs/reviews/n1-review.md` (macOS userspace WireGuard, NAT traversal and TLS relay are N3, hostile relay, uncontended performance, privilege-separated helper in N2/N5).

## Revision discipline

The matrix is data, not prose: edits change entries and their evidence pointers. The freeze commit and its SHA are recorded in the message that announces the checkpoint; later additions are new entries with their own evidence, and existing IDs keep their meaning.
