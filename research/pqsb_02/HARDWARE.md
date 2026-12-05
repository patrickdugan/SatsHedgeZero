# Deferred PQSB hardware runbook

Today’s validation used CPU and synthetic regtest funds. No device solver, GPU queue or paid service was used. The manifest prepares local RTX 5080 (`sm_120`), RTX 3050 (`sm_86`) and native Apple Metal arms. It includes upstream legacy 124, published SegWit baselines, the explicit 256-bit nonce worker at the published layouts, and both five-pin lengths. Published `91` and the five-pin candidates construct their exact layouts from the manifest at run time. Default mode prints the plan and invokes no compiler, device tool or Bitcoin node. [Manifest](hardware_manifest.json) · [PQSB-01 CUDA build and known-answer context](../pqsb_01/RTX5080.md)

```sh
python3 research/pqsb_02/hardware.py --device rtx5080
```

On the later local machine, provision the pinned upstream checkout, a stock Bitcoin Core executable and its separately built consensus verifier as in the CPU reproduction steps. On CUDA, use the selected device index and a toolkit compatible with its target architecture. On Apple silicon, use native macOS and Xcode’s Metal tools. The Metal adapter reuses the pinned upstream arithmetic, checks the binary job layout on-device before searching and reports the same candidates and digest probes as CUDA. The Apple kernels and hardware paths await target compilation and execution.

```sh
python3 research/pqsb_02/hardware.py --execute-local-gpu --device rtx5080 --device-index 0 \
  --source /tmp/pqsb --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier /tmp/pqsb/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify \
  --output ./research/pqsb_02/local-receipts/rtx5080-first \
  --seconds 180 --max-trials 200000000 --batch 65536
```

Select `rtx3050` or `metal` for the other targets. Repeat with a new output directory to collect independent samples. Use `--arm nonce64` for the first known-answer-plus-spend run, then increase limits for the more expensive profiles. The launcher records capped searches as right-censored observations. An upstream arm that times out retains its raw log. These baseline commands use the upstream locktime and sequence representation. The separate nonce worker uses OS-generated explicit samples and passes reported hits back to the complete reference verifier. Kernel, transfer-plus-kernel, entropy, assembly and verification timings remain separate. The verifier also records full transaction weight and default-policy acceptance where a spend completes.

Device-wide NVIDIA power and memory are sampled every 250 ms during an arm. Their peak and trapezoid energy estimate can include unrelated device activity and omit endpoints. The host records the cumulative child-process maximum RSS in platform-native units. Metal uses unified memory and this runner leaves per-device memory and energy unset when no supported counter is available. Retain the machine, driver and thermal context alongside timings.

## Device-generated nonce design

Keep the OS-random reference as the comparison. A later device-side design can derive a fresh ChaCha20 subkey in the host from a fresh 256-bit OS seed, an independently unique run ID, a hash of the frozen transaction template and the assigned device and stream IDs. Assign disjoint block ranges to kernel jobs and cap each stream before its 32-bit counter wraps. Consume each 64-byte block as two 32-byte samples. Persist reservations across retry or discard the entire seed and restart with a fresh domain. Exclude seed bytes from logs, proof inputs and benchmark outputs, and erase temporary state when the process ends.

The deterministic device stream would require a computational replacement argument for the ideal fresh nonce oracle and a threat model for compromising host or accelerator memory. Before claiming parity, compare every batch boundary to a CPU known-answer stream, test substream separation and crash/restart behavior, validate exact digest probes and accepted candidates, then rerun one-disclosure Script and security checks. Throughput, memory and energy may change with the new generator. [ChaCha20 specification](https://www.rfc-editor.org/rfc/rfc8439.html)
