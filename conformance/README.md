# xnet qualification matrix

This directory freezes the qualification case IDs and the N0 baseline before N1.

| File | Purpose |
| --- | --- |
| `cases.json` | Machine-readable cases: one record per qualification case |
| `frozen-ids.txt` | Every case ID frozen at the N0 checkpoint, one per line |
| `tests/model/conformance_test.xsh` | Matrix schema and freeze validator run by `xsht test` |

The base for the freeze is commit `0f53288` on `main`. The freeze commit is
the lane-e commit that adds these files; its SHA is recorded in the lane-e
handoff. After that commit, case IDs are fixed: additions are allowed, while
removals and renames need coordinator approval. The validator fails if any ID
in `frozen-ids.txt` is missing from `cases.json`.

## Case fields

Each object in `cases.json.cases` has these fields:

| Field | Meaning |
| --- | --- |
| `id` | Frozen case ID, `N<0-7>-<lane>-<method-code>-<seq3>` |
| `milestone` | Roadmap milestone `N0` through `N7` |
| `lane` | Owning lane letter: `A` coordinator, `B` packet/OS, `C` controller, `D` connectivity, `E` independent qualification, `F` SDK/consumers |
| `title` | Short case title |
| `requirement` | The roadmap or threat-model requirement this case qualifies, quoted or closely paraphrased from `docs/roadmap.md` exit evidence or `docs/threat-model.md` |
| `method` | One of the method labels below |
| `evidence` | Repo-relative paths, `path::test_name` selectors, placeholder receipt paths, or documents |
| `status` | Baseline status: `planned`, `implemented`, `failing` or `passing` |
| `notes` | Baseline facts, counts, seeds, gaps, or pending receipt names |

Method labels:

- `xsht contract/unit`
- `model/property`
- `netns real-kernel`
- `relay/TLS`
- `fuzz/parser`
- `negative/security`
- `benchmark`
- `manual review`

## Status semantics

- `passing`: the case has committed evidence in this repository (test
  selector, harness receipt or document) from a recorded reproducible run.
  Only `passing` counts as qualified.
- `implemented`: code or harness exists, but the acceptance evidence or
  independent verification is not complete. This is not a pass.
- `failing`: committed evidence shows the checked behavior fails. This blocks
  its gate.
- `planned`: no qualifying implementation or evidence exists yet. This blocks
  its gate.

A skipped, missing, placeholder or unreviewed case is never `passing`.
Evidence entries containing `placeholder` or `pending` are pointers to
receipts that do not exist yet and cannot back a `passing` case; the validator
enforces this.

## Denominator rules

1. The full matrix denominator is every case in `cases.json`.
2. Each milestone gate denominator is every case with that milestone. The N0
   gate is not met until every N0 case is `passing`; the same holds for N1,
   N2 and N3.
3. The N0-N3 required denominator is every case with milestone `N0`, `N1`,
   `N2` or `N3`. N4-N7 entries are skeletons: they stay in the full matrix
   denominator but are excluded from N0-N3 progress arithmetic.
4. Each case counts once. Several cases may cite one receipt, but no case is
   waived because another passes. There is no partial credit and no weighted
   score that can hide a missing case.
5. A milestone gate report names the denominator and every non-passing case:
   `milestone <N>: passing <P> / <D> (planned <a>, implemented <b>, failing <c>)`.
   A gate passes only when `P == D` and no failing case exists.
6. N4-N6 execution requires their roadmap gates and consumer-owner
   coordination; N7 requires explicit owner approval. Skeleton entries never
   authorize that work.
7. Removing or renaming a frozen case needs coordinator approval. A case
   judged unsupported is recorded in `notes` and remains in the denominator
   until the coordinator approves a removal; it is reported separately and
   never counted as passing.

Report categories stay separate: proven cases are `passing` with committed
evidence; untested-in-progress cases are `implemented`; broken cases are
`failing`; unimplemented or unverified cases are `planned`; unsupported cases
are named in notes with their owner decision.

## Baseline facts at the freeze

- Commit `0f53288`: `xsht test` reports `44 passed; 0 failed; 0 skipped` across
  the contract tests: `control.xsh` 8, `dns.xsh` 4, `identity.xsh` 5,
  `packet.xsh` 4, `path.xsh` 5, `policy.xsh` 5, `relay.xsh` 4, `routes.xsh` 4,
  `wire.xsh` 5.
- N0 backend measurements (kernel vs adapter vs userspace WireGuard,
  comparison against references) are pending lane B. Their case evidence
  entries name placeholder receipts under `dev/bench/receipts/pending-lane-b/`
  and carry status `planned`. No performance number is recorded here until a
  receipt exists.
- Lane E N0 harness artifacts at the freeze: the deterministic virtual-clock
  simulator under `tests/model`, the namespace/NAT harness and threadripper
  receipt under `tests/netns`, and the benchmark driver self-test receipt under
  `dev/bench`. The benchmark self-test is a driver sanity check only, not a
  product performance claim.
- The lane E model covers the frozen `src/contracts` behavior. It does not
  establish any real-kernel or TLS integration result beyond the committed
  namespace harness receipt.

## Validation

```sh
path=$(sh dev/acquire)
export PATH="$path:$PATH"
xsht test
```

The validator is `tests/model/conformance_test.xsh`. It checks schema, unique
IDs, allowed lanes/methods/statuses, the frozen ID set, that `passing` cases
have existing evidence paths and no placeholder evidence, and N4-N7 skeleton
statuses.

At the freeze, `xsht check conformance tests/model tests/netns dev/bench` and
`xsht test` are clean, while repository-wide commands report pre-existing
out-of-scope debt: `xsht check .` fails on `dev/probe/tun_real.xsh:22`
(`pipeline-stage`), and `xsht lint .` reports warnings in `src/contracts/*.xsh`.
Both are outside lane E's write boundary and are reported to the coordinator.
