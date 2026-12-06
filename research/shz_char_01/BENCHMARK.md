# Local latency experiment

The harness runs the same frozen trace through four paths and records individual
elapsed samples. Each batch contains one canonical `Process` command, which
advances the router clock. Every arm uses the same starting configuration, and
the harness checks the final clock, risk root, batch root and clearing root.
The byte commitment to the complete command trace must also match across arms.

| Arm | Timed work |
|---|---|
| `single_router` | Legacy durable router processes one event and appends its WAL frame |
| `static_application_quorum` | Build a command-prefix proposal, persist and produce five application votes, verify a four-vote certificate, then process the event through the legacy durable router |
| `durable_shadow` | Process the event, mirror the committed WAL frame, write the checkpoint and sync its directory |
| `char_gated_mock_native` | Build the real router proposal by replay, persist and produce five application votes, verify the four-vote certificate, replay and append the certified envelope using explicitly enabled mock native evidence |

The static quorum baseline certifies the command prefix. It lacks the gated
arm's semantic state-root validation. Its signers receive the baseline's prepared
digest. This comparison isolates concrete work performed by each arm while
keeping the executed business command equal.

The default run records 200 measured batches after ten warmups for each arm at
each logical window of 100, 250, 500, 1000 and 2000 ms. That yields 4,000 measured
samples. Per-cell p99 is the 198th ordered value among 200 observations. The raw
samples are retained for further analysis. These small samples describe this
machine and build profile; they establish no service-level objective.

## Reproduce

```sh
cargo build -p shz-char-router --features mock-regtest --example shz_char_latency
python3 research/shz_char_01/benchmark.py \
  --binary target/debug/examples/shz_char_latency \
  --samples 200
```

The receipt records its build profile, executable hash, relevant source hashes,
trace commitments and per-arm timing distributions. A release build can be
measured by replacing the build command with `cargo build --release` and passing
`target/release/examples/shz_char_latency` to the wrapper. Results from different
profiles belong in separate receipts.

`benchmark.py` independently recomputes the reported local quantiles and every
modeled scenario from the raw local samples. It also verifies the cross-arm
trace and state comparisons. Bounds permit 100 through 1000 samples per cell.

## Explicit network scenarios

The receipt keeps measured local time separate from `modeled_scenarios`. No
network delay is injected during measurement. Each scenario adds these stated
assumptions to the observed local elapsed time:

1. Batch wait derives from arrival phase `(sample_index * 65537 + 17) mod
   window_microseconds`. The phase formula is fixed across every arm.
2. One-way delay is 10, 25 or 100 ms. Direct and shadow paths assume one ingress
   hop. Quorum and gated paths assume three serial control-message hops.
3. The tail scenario adds four extra one-way hops to every twentieth sample.

The model computes `local_time + batch_wait + control_hops * one_way_delay +
tail_extra`. These 120 scenario cells explore the chosen assumptions. Native
Char rounds, stake-weighted leader changes, retransmission, partitions and
packet loss require a separate model or measurement.

The benchmark has empty trading accounts and performs no matching, oracle
verification, trader approval or custody settlement. Local WAL sync occurs on
the execution environment's filesystem. The native qualification receipts
exercise actual Char evidence through the router at their separately recorded
scope.
