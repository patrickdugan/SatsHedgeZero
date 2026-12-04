# PQB baseline and bounded offline suite

`run_pqb.py` constructs a real PQB script with a deterministic research seed and runs selected upstream regressions. The source is fixed at [`fireblocks-labs/pqb` commit `e99da3d2ed5d7e248bfdadb6f935ca837214572d`](https://github.com/fireblocks-labs/pqb/tree/e99da3d2ed5d7e248bfdadb6f935ca837214572d). The runner extracts the committed `pqb/` tree through `git archive` into a temporary directory. Local edits, untracked files, and bytecode caches in that checkout cannot change the executed source. Git replacement objects are disabled. Dependency files are copied into a separate temporary tree with bytecode removed, and Python starts with `-I -S -B`.

The script seed in the receipt is public test data. Funding this fixture would expose its signing material. The suite uses synthetic outpoints, makes no payments, and performs no broadcasts or GPU puzzle search.

## Run

Use Python 3.12 and a Linux x86_64 host to run the tracked interpreter helpers shipped by this upstream revision. Create the source checkout and install the pinned Python package before starting the offline suite:

```sh
git clone https://github.com/fireblocks-labs/pqb.git /tmp/shz-pqb-source
git -C /tmp/shz-pqb-source checkout --detach e99da3d2ed5d7e248bfdadb6f935ca837214572d
python3 -m pip install --target /tmp/shz-pqb-python coincurve==21.0.0
python3 research/pq_migration/run_pqb.py \
  --source /tmp/shz-pqb-source \
  --python-deps /tmp/shz-pqb-python \
  --mode smoke --timeout-seconds 180 \
  --receipt evidence/pq/pqb.json
python3 -m unittest discover -s research/pq_migration -p test_pqb_runner.py -v
```

Source acquisition and package installation need network access. The worker installs a Python audit hook that rejects DNS lookup and outbound socket operations. The receipt records that guard and every blocked attempt. This guard covers Python code in the worker; native helper subprocesses have no operating-system network sandbox. The selected tracked helpers perform local interpreter checks. Cloud, paid computation, provisioning, and live funding test modules are excluded from both modes.

The default smoke mode ran 45 upstream tests, with 45 passes and zero skips on the recorded Linux host. It covers the frozen script hash, consensus size caps, seed restoration, co-signature key binding, seed reuse guards, network/genesis guards, malformed rule fixtures, and the `SIGHASH_SINGLE` filter regression. A real seeded script is also constructed independently of the frozen elided fixture. The complete script hex and hashes are retained in the receipt.

| Recorded construction | Result |
| --- | --- |
| Real seeded script size | 4,696 bytes |
| Counted opcodes | 199 |
| Modeled peak stack | 307 items |
| Full-puzzle unground candidate | 1,509 transaction bytes; interpreter rejects |
| Untightened upper bound for that candidate | 1,585 vbytes |
| Elided rehearsal candidate | Interpreter accepts; Python and Core `FindAndDelete` selections agree |

These measurements come from [`evidence/pq/pqb.json`](../../evidence/pq/pqb.json). The frozen upstream artifact has elided puzzles. The separate full-puzzle script carries a fresh deterministic fixture seed, and its candidate spend leaves the proof-of-work puzzles unsolved. The suite makes no claim that a full PQB spend has been completed.

## Interpreter provenance and scope

The recorded run executes the tracked `sxlab` and `t03lab` Linux binaries. Their SHA256 digests and sizes are included in the receipt. Upstream's tracked `lab/prebuilt/SOURCE` declares Bitcoin Core commit `4519933391dd23dbf1a4eceec6dd53d2e9e71cc3`, dated 2026-09-03, with statically linked libevent 2.1 and wrappers built at `-O1`. This suite uses those distributed binaries; it does not rebuild and attest their correspondence to the declared Core source.

The helpers call Core's script, signature-hash, and `FindAndDelete` routines. No PQB transaction is mined by a stock Core node in this runner. The HDC harness under `research/pq_hdc/` separately records transaction acceptance and confirmations using stock Core 31.1. PQB's upstream construction uses legacy script behavior and requires a separate assessment of relay policy, miner delivery, puzzle cost, security assumptions, and spend recovery before any custody work.

If the platform lacks the tracked helpers, upstream optional checks can be skipped. Every skip appears with its reason; the construction records `core_verify_script` as `null` where verification is unavailable. Skipped checks contribute zero passing tests. Consumers that require interpreter coverage should check `details.consensus_oracle.can_verify_script` and the relevant case outcomes, in addition to the top-level `passed` field.

## Broader runs and deadlines

`--mode full --timeout-seconds 1800` selects the upstream guard, reproduction, spend-size, rule, single-filter, version, and seed-binding modules. It adds costly menu sweeps and funding-variant searches. The upstream `PQB_SLOW_TESTS` switch stays disabled in both modes. The broader mode has a separate time budget and is not the recorded successful baseline.

A timeout terminates the worker process group and returns status 124. Its receipt retains completed test cases, the current test, intermediate construction evidence, partial stdout/stderr, and a log digest. `evidence/pq/pqb_timeout_fixture.json` records a deliberately short deadline to exercise this path. It remains a failed run with `timed_out: true`. The runner tests also verify that a deadline preserves a child's earlier log and JSON checkpoint, while the source tests prove that worktree changes and untracked bytecode cannot enter the pinned extraction.

The receipt's `production_enabled`, `funds_used`, `broadcast_performed`, and `gpu_grinding_performed` fields remain false. Independent review, puzzle-cost validation, reproducible helper builds, operational custody controls, and Bitcoin transaction execution remain separate gates.
