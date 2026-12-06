# Private native qualification

The source is [Char snapshot 36a0fa8a](https://github.com/judica-org/char/tree/36a0fa8a88cf4373d00f4a7973d19b223bed6952). A clean checkout was built with GCC 13.3, CMake and Ninja in WSL. The daemon SHA256 is `d157308a2ebb07dad774accc203fbe36436984ec014bb321de7dfe75ab6f6142`. The inherited one-daemon check reproduced four native proofs covering 40,000,000 of 50,000,000 enrolled satoshis, two consecutive application decisions, and the reorg freeze. [Baseline receipt](receipts/native-baseline/qualification.json)

The five-node run used a fresh loopback network namespace, five P2P-connected daemons, five separately funded wallet keys and one 0.1 BTC bond weight per wallet. Each router had its own WAL and application signer journal. The replay floor for each journal was saved in a separate lab directory. All processes and pins were under one lab administrator on the same WSL host.

A separate `--settle` run qualified six native ballots, including Seal, owner Prepare and owner/peer/monitor Resolve for both trading lanes. All five replicas committed the same batch and reopened at their own router and signer pins. The runner used explicit staging for the initial mark ballot and normal native leader publication for all subsequent ballots. The channel heads are signed test fixtures. The actual LDK payments below ran independently. [Native signed settlement](receipts/native-smoke/signed-settlement.json.gz) · [Application-only control](receipts/signed-custody-fixture.json) · [Earlier native transport timeout](receipts/native-settlement-attempt.json.gz)

Real BIP340 oracle, account, trader, gateway and operator signatures were exercised using private-regtest fixtures. The 100 ms policy run accepted four signed orders across two trading ballots, executed one fill and cancelled one pending post. All replicas converged on the logical journal and outcomes. Each reopened with its own physical and signer pins. Valid native proof subsets differed across communicating nodes, producing three distinct physical WAL tips for the mark ballot and five for each trade ballot. Physical WAL pins are therefore replica-specific.

| Phase, milliseconds | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Plan and propose | 30.23 | 40.36 | 40.36 |
| Complete five concurrent application votes | 34.49 | 37.08 | 37.08 |
| Publish to five exact native rolls | 3,953.44 | 4,334.37 | 4,334.37 |
| Five concurrent native verifications and WAL writes | 67.31 | 88.17 | 88.17 |

These quantiles describe two trading ballots with no injected delay. The native phase includes explicit signing wakes, relay and polling. The verification phase times the combined RPC, replay and durable write path. The run supplies neither separate fsync timing nor a sustained-throughput estimate. [Raw native signed workload, certificates, rolls and timing](receipts/native-smoke/window-100ms.json.gz)

## Injected-delay matrix

The 15 cells covered logical windows of 25, 50, 100, 250 and 500 ms at loopback packet delays of 10, 25 and 100 ms. Ten cells completed, with 40 admitted signed orders, ten fills and ten cancellations. The five failed cells stayed in the dataset. Three hit an RPC timeout and two timed out while waiting for a leader vote to propagate.

| Loopback packet delay | Cells completed | Trading ballots timed | App votes p50 / p95 / p99 | Native rolls p50 / p95 / p99 | Verify and WAL p50 / p95 / p99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 ms | 4/5 | 8 | 0.820 / 0.831 / 0.831 s | 5.556 / 7.642 / 7.642 s | 1.773 / 1.880 / 1.880 s |
| 25 ms | 5/5 | 10 | 1.995 / 2.153 / 2.153 s | 9.247 / 12.130 / 12.130 s | 4.294 / 4.396 / 4.396 s |
| 100 ms | 1/5 | 2 | 7.842 / 7.855 / 7.855 s | 18.486 / 20.654 / 20.654 s | 16.886 / 16.900 / 16.900 s |

Each cell drives two trading ballots sequentially. The results show RPC, relay and disk-path cost with injected latency on a single host. They cannot establish sustainable cadence, backlog under concurrent load, or statistically stable tail latency. Failed cells contribute no throughput count. The summary references each raw JSON receipt by its uncompressed name. The repository stores those same bytes with a `.gz` suffix. [Matrix summary](receipts/native-matrix/summary.json) · [Raw cells](receipts/native-matrix/)

With two of five peers disconnected, three actual native attestations left the ballot unresolved. The three-vote application certificate was rejected with the WAL unchanged. A recovered peer returned a fourth local attestation, but the observed nodes did not converge on a roll before the deadline. This run does not qualify one-offline recovery. [Quorum and recovery attempt](receipts/native-quorum-recovery.json.gz)

## Independent payment and exit baselines

Separate tests on stock Bitcoin Core 31.1 exercised real LDK channel payments with six cleared batches, node restart, and lost responses reconciled from durable monitors. The native signed-order run and LDK test did not share one accepted effect or the same channel outpoints. [LDK settlement](receipts/ldk-baseline/settlement.json) · [LDK crash receipt](receipts/ldk-baseline/crash.json)

The checked-in DLC exit reproduction was run on private Bitcoin Core 31.1. The unilateral CET and unattested refund both rejected early as non-final, then confirmed at heights 119 and 271, respectively. The refund and its CPFP child confirmed in the same block. These are custody-path baselines. A failed sequencer linked to this same funded contract, UTXORef closeout, and exit reorg reconciliation remain separate qualifications. [DLC receipt](receipts/exit-baseline/dlc-refund.json)

## Reproduce

Build the upstream daemon and CLI with the [inherited recipe](../shz_char_01/upstream/README.md) and build the router and fixture from this workspace. On Linux, run in a throwaway namespace with no external interfaces. The only network traffic is private regtest P2P and local cookie-authenticated RPC.

```sh
cargo build --locked -p shz-char-router --features mock-regtest --bins --example signed_window_fixture
unshare -Urn -- bash -c 'ip link set lo up; exec "$@"' namespace \
  python3 research/shz_char_02/native_windows.py \
  --char-source /path/to/pinned/char --bitcoind /path/to/pinned/char/build/bin/bitcoind \
  --router target/debug/shz-char-router --fixture target/debug/examples/signed_window_fixture \
  --output /tmp/shz-char-02-window.json --window-ms 100
```

`native_sweep.py` takes the same executable paths plus `--receipts` and runs the five configured windows at three loopback packet-delay settings. Each cell starts a fresh private chain. Loopback netem affects both P2P and RPC, including acknowledgements, so its setting is not a measured regional one-way delay.
