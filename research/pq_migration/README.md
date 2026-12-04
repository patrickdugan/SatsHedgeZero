# PQ-03 and PQ-06 experiments

Run these commands from the repository root. Every fixture uses public test material. The source register at [`sources.json`](sources.json) pins the external code and specifications used by the experiments.

## Rust funding and channel checks

```bash
cargo test --locked -p shz-utxoref -p shz-pq-channel
cargo clippy --locked -p shz-utxoref -p shz-pq-channel --all-targets -- -D warnings
cargo run --release --locked -p shz-utxoref --example pq_inventory \
  > /tmp/shz-pq-exposure.json
cargo run --release --locked -p shz-pq-channel --example pq_channel_lab \
  > /tmp/shz-pq-channel.json
```

The inventory example can instead read a public UTXO JSON file. Its disclosure fields need the operator's knowledge of off-chain exposure. The channel example generates real SLH-DSA signatures and exercises the state machine with an ephemeral durable signing fence. Its exit plan remains a laboratory artifact.

## Source and counter regressions

```bash
python3 -m unittest discover -s research/pq_migration -p 'test_*.py' -v
```

The tests cover competing counter reservations, resume, exhaustion, trusted capacity, malformed SQLite values, rollback against an external floor, and exact source loading. They also check that a timestamp-valid poisoned Python cache cannot replace the pinned SHRINCS source.

## SHRINCS reproduction

```bash
git clone https://github.com/SHRINCS/shrincs-bip.git /tmp/shz-shrincs-source
git -C /tmp/shz-shrincs-source checkout --detach ab78e53e09736576adc53a76a0e6aa0efbc8b6b7
python3 research/pq_migration/run_shrincs.py \
  --source /tmp/shz-shrincs-source \
  --receipt /tmp/shz-shrincs.json
```

The runner obtains `impl/shrincs.py` from the pinned Git object, checks its worktree bytes, and compiles the source directly. It bypasses cached bytecode. A public depth-two unbalanced fixture burns one leaf and uses the remaining two before switching to stateless signatures. Five lifecycle messages and 25 altered-input controls run against the actual reference verifier.

`StatefulCounter` persists the burn before signing. Its API requires an independently retained floor and trusted capacity on reopen. The example's floor lives in memory, as stated in the receipt; applications must provide their own durable floor before releasing stateful signatures. The upstream implementation uses experimental parameters and variable-time Python.

The saved receipt is [`evidence/pq/shrincs.json`](../../evidence/pq/shrincs.json).

## PQB reproduction

```bash
git clone https://github.com/fireblocks-labs/pqb.git /tmp/shz-pqb-source
git -C /tmp/shz-pqb-source checkout --detach e99da3d2ed5d7e248bfdadb6f935ca837214572d
python3 -m pip install --target /tmp/shz-pqb-python coincurve==21.0.0
python3 research/pq_migration/run_pqb.py \
  --source /tmp/shz-pqb-source \
  --python-deps /tmp/shz-pqb-python \
  --mode smoke --timeout-seconds 180 \
  --receipt /tmp/shz-pqb.json
```

The runner executes an archive of the pinned Git tree in an isolated temporary directory. Its receipt retains source and binary digests, selected test results, output logs, skipped checks, and deadline information. The bounded smoke suite avoids the upstream's expensive menu and funding-variant sweeps. `--mode full` enables the broader suite and needs a separately chosen time budget.

Core-linked interpreter checks report the binary provenance separately from ordinary Bitcoin Core regtest confirmation. PQ-04's independently mined transactions are documented in [`research/pq_hdc`](../pq_hdc). PQB's GPU grinding and deployment relay path have their own remaining gates.

## Reports and design notes

| Topic | Code or report |
| --- | --- |
| Exposure inventory and funding templates | [`SHZ_PQ_03_FUNDING.md`](../../docs/SHZ_PQ_03_FUNDING.md) |
| SLH-DSA channel state, signing fence, recovery | [`SHZ_PQ_06_CHANNELS.md`](../../docs/SHZ_PQ_06_CHANNELS.md) |
| Complete six-part status | [`SHZ_PQ_01_06.md`](../../docs/SHZ_PQ_01_06.md) |
| Shared proof runtime | [`pq_proof_runtime/README.md`](../pq_proof_runtime/README.md) |

The CI workflow uploads fresh receipts for its checked revision. Committed measurements describe the local run recorded in each receipt; timing comparisons need the same machine, workload, and parameters.
