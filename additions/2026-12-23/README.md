# Additions of 23 December 2026

Records added to the repository after the 25 October 2026 bundle. Every file
below is copied unchanged from the project's run folders. `SHA256SUMS` lists
the hash of each file. Check them from this folder with:

```sh
shasum -a 256 -c SHA256SUMS
```

`REPRODUCE.py --check` at the repository root covers the original bundle only.

## `verification-runs/2026-12-17-overlap-smaller-bound/`

Tamarin searches of the overlap model at smaller bounds, recorded on
17 December 2026. Section IV-A of the paper reports them. They used Tamarin's
`I` heuristic, 600 seconds per query and `+RTS -N2 -M6G -RTS`. The run did not
record tool versions; the installed binaries reported Tamarin 1.12.0 and Maude
3.5.1 when checked on 18 December 2026.

Each folder under `runs/` and `runs-noresume3/` holds the exact command
(`command.txt`), the theory as run, stdout, stderr and `result.json`.

| Theory | Bound | Records |
|---|---|---|
| `overlap_small.spthy` | two full attempts, no resumption | `results.json`, `runs/` |
| `overlap_noresume3.spthy` | three full attempts, no resumption | `results-noresume3.json`, `runs-noresume3/` |

Both theories derive from `current/model/overlap_policy/overlap_policy.spthy`.
The resumption rules and lemmas are removed, so the theories stay wellformed.

Two full attempts, no resumption:

| Profile | Query | Verdict | Steps | Seconds |
|---|---|---|---|---|
| atomic | `acceptance_time_policy` | verified | 1,968 | 59.7 |
| atomic | `start_time_policy` | verified | 596 | 17.4 |
| atomic | `full_acceptance_reachable` | verified | 16 | 42.8 |
| restore | `acceptance_time_policy` | verified | 1,968 | 60.7 |
| restore | `abort_erases_other_connection` | verified | 18 | 91.3 |
| split | `checked_then_commit_then_classical` | verified | 25 | 46.7 |

Three full attempts, no resumption: `acceptance_time_policy` timed out at
600 seconds in the atomic, restore and split profiles. A timeout supports no
verdict. Two attempts with a resumption slot was not run, so these records do
not isolate the effect of resumption at two attempts.

`overlap_small-v1.spthy`, `results-v1-wellformedness-failed.json`, `run-v1.log`
and `runs-v1-wellformedness-failed/` are a discarded first attempt. It removed
only the resumption slot from the `Setup` rule, and Tamarin's wellformedness
check failed on it. Nothing from it is used.

The run's working notes, a host-load snapshot and the two driver scripts are not
included. The per-query `command.txt` files give everything needed to repeat a
query.

## `development-runs/`

Earlier runs that the 25 October bundle left out. Their paths below
`development-runs/` match the project layout.

- `model/overlap_policy/runs/2026-09-26-*`: the incomplete Tamarin searches of
  the overlap model at three full attempts and one resumption slot, with the
  parse and wellformedness checks, the breadth-first and counted-witness
  attempts, and an earlier lifecycle checker revision. These are the incomplete
  records that `current/model/overlap_policy/README.md` refers to. Timeouts in
  them are not negative verdicts.
- `model/cache_transaction/runs/2026-09-10-attempt1` to `-attempt3` and
  `2026-09-10-safe-heuristic-S`: earlier attempts at the symbolic cache queries.
- `experiments/finished_state/runs/2026-09-10`: a four-case run from the same
  day as the five-connection sequence, without the omitted-extension case.
- `experiments/overlap_state/runs/2026-09-26-*`: other overlap harness runs from
  26 September. The run the paper reports is in the original bundle, at
  `original/experiments/overlap_state/runs/2026-09-26-lifecycle-san`.

None of these runs is a reported result. The compiled harness binaries are
left out, as in the original bundle. Each harness run keeps the C source it
compiled, and its manifest records that source's SHA-256.
The `fixtures/server.key` files are the same throwaway localhost key as
`current/experiments/testbed/server.key`.

Absolute paths inside recorded commands and logs are from the original
executions and are kept unchanged.
