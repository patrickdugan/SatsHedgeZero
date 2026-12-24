# `shz-whir-batch-01` — `LIGHTNINGER-WHIR-BATCH-01` Qualification Crate

Standalone research workspace porting the TradeLayer `TL-QPROOF-WHIR-04` (`ee560bca`) batching benchmark methodology to SatsHedgeZero / Lightninger's unmodified `LIGHTNINGER-PQ-01` (`72390d40`) / `LIGHTNINGER-PQ-02` (`3d99cefd`) PQ settlement-proof path.

- **Zero edits** to `crates/*`, `bins/*`, `ui/*`, `formal/*`, root `Cargo.toml`/`Cargo.lock`, `research/lightninger_pq_01/*`, or `research/lightninger_pq_02/*`.
- **Pure CPU (`0 MiB` GPU VRAM)**, `#![forbid(unsafe_code)]`, zero CUDA DLL imports on `shz-batch01-verifier`.
- **Strict soundness preserved:** `r1_f6_4_p16` (`JohnsonBound`, `L1 >= 100.36 b`, `L2 >= 113.60 b`), `ML-DSA-44` dual co-signing + 3-of-5 PQ oracle quorum, strict atomic fail-closed verification (`applied_settlements == 0` on any fault).

## Binaries

1. `shz-batch01-verifier`: Isolated pure-CPU verifier (`cold` single-shot + `serve` persistent warm daemon with out-of-band `STATS` Peak RSS).
2. `shz-batch01-worker`: Isolated CPU prover worker spawned with explicit `RAYON_NUM_THREADS` and `--capacity-k`.
3. `shz-batch01-bench`: End-to-end 5-stage coordinator (Stage 0 exact `K=1..16` R1CS+SPARK staircase, Stage 1 independent channels `P=1/2/4` & `K=1/2/3/4/7/8/(15/16)`, Stage 2 sequential single-channel `CH_SEQ_01 seq 0->16`, Stage 3 live Bitcoin Core v31.1.0 regtest adaptive-ladder + fixed-window burst replay, Stage 4 discrete-event queueing simulation, Stage 5 9/9 atomic rejection fixtures).

## Reproduce (Windows MSVC, sequential `-j 1` to avoid LLVM parallel commit spikes)

```powershell
$m = "research/lightninger_whir_batch_01/batch_bench/Cargo.toml"
foreach ($b in @("shz-batch01-verifier","shz-batch01-worker","shz-batch01-bench")) {
    cargo +stable-x86_64-pc-windows-msvc build --manifest-path $m --release -j 1 --bin $b
}

# Inspect exact K=1..16 R1CS + SPARK domain staircase alone:
cargo +stable-x86_64-pc-windows-msvc test --manifest-path $m --release -j 1 --lib -- --nocapture

# Run full CPU + isolated Bitcoin Core v31.1.0 regtest suite:
./target/release/shz-batch01-bench.exe `
  --bitcoind "$env:LOCALAPPDATA\Programs\BitcoinCore\bitcoin-31.1\bin\bitcoind.exe" `
  --worker-bin ./target/release/shz-batch01-worker.exe `
  --verifier-bin ./target/release/shz-batch01-verifier.exe `
  --out-dir research/lightninger_whir_batch_01/receipts
```
