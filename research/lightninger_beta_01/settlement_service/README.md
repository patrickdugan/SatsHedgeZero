# `shz-beta-01` — `LIGHTNINGER-BETA-01` Testnet-Only Settlement Service Crate

Reviewable standalone Rust workspace (`#![forbid(unsafe_code)]`, pure CPU, `0` CUDA DLL imports) built directly on `WHIR-BATCH-01 @ c5671a89006cada8dfc0e0eb56a875d52d5598ec`.

## Binaries
- `shz-beta01-service`: HTTP/JSON + HTML status UI settlement service with work-conserving scheduler, separate Independent vs. Sequential per-channel lanes, bounded queues (`HTTP 429`), fsync WAL, atomic DA store (`da_store/`), and mandatory unmodified `shz-batch01-verifier` checks.
- `shz-beta01-cli`: Operator CLI (`config-check`, `status`, `submit`, `receipt`, `replay-audit`).
- `shz-beta01-qual`: Live end-to-end Bitcoin Core v31.1.0 regtest qualification suite (11 live workloads, sequential `seq 0->8` crash/restart recovery, live `CSV(6)` payout, and `17/17` operational + preserved cryptographic controls).

## Build & Reproduce (Windows MSVC, sequential `-j 1`)
```powershell
# 1. Build unmodified WHIR-BATCH-01 worker & verifier (if not already in target/release):
$wb = "research/lightninger_whir_batch_01/batch_bench/Cargo.toml"
foreach ($b in @("shz-batch01-verifier","shz-batch01-worker")) {
    cargo +stable-x86_64-pc-windows-msvc build --manifest-path $wb --release -j 1 --bin $b
}

# 2. Build BETA-01 service, CLI, and qualification harness:
$m = "research/lightninger_beta_01/settlement_service/Cargo.toml"
foreach ($b in @("shz-beta01-service","shz-beta01-cli","shz-beta01-qual")) {
    cargo +stable-x86_64-pc-windows-msvc build --manifest-path $m --release -j 1 --bin $b
}

# 3. Validate pinned regtest & Testnet4 configs:
./target/release/shz-beta01-cli.exe config-check --config research/lightninger_beta_01/config/regtest.pinned.json
./target/release/shz-beta01-cli.exe config-check --config research/lightninger_beta_01/config/testnet4.pinned.json

# 4. Run full live Bitcoin Core v31.1.0 regtest qualification suite:
./target/release/shz-beta01-qual.exe `
  --bitcoind "$env:LOCALAPPDATA\Programs\BitcoinCore\bitcoin-31.1\bin\bitcoind.exe" `
  --worker-bin ./target/release/shz-batch01-worker.exe `
  --verifier-bin ./target/release/shz-batch01-verifier.exe `
  --cli-bin ./target/release/shz-beta01-cli.exe `
  --config-dir research/lightninger_beta_01/config `
  --out-dir research/lightninger_beta_01/receipts
```
