#!/usr/bin/env bash
# Reproducible Phase A build script for PQ-GPU-03 (Blackwell sm_120 + PTX baselines + CPU + verifiers).
# Keeps pinned upstream checkouts unmodified; writes all binaries under BUILD_ROOT.
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.elan/bin:/usr/local/cuda/bin:$PATH"

WORK_ROOT="${PQ_GPU_03_ROOT:-$HOME/pq-gpu-03}"
UPSTREAMS="$WORK_ROOT/upstreams"
BUILDS="$WORK_ROOT/builds"
LOGS="$WORK_ROOT/logs"
SHZ_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

PQSB_COMMIT="944bc932151ea61bfd4774b6855a36a2b96b62bb"
PQB_COMMIT="e99da3d2ed5d7e248bfdadb6f935ca837214572d"

mkdir -p "$UPSTREAMS" "$BUILDS/pqsb" "$BUILDS/pqb" "$BUILDS/pqsb01" "$LOGS"

if [ ! -d "$UPSTREAMS/PQSB/.git" ]; then
  git clone https://github.com/EspressoSystems/PQSB.git "$UPSTREAMS/PQSB"
fi
git -C "$UPSTREAMS/PQSB" checkout --detach "$PQSB_COMMIT"

if [ ! -d "$UPSTREAMS/pqb/.git" ]; then
  git clone https://github.com/fireblocks-labs/pqb.git "$UPSTREAMS/pqb"
fi
git -C "$UPSTREAMS/pqb" checkout --detach "$PQB_COMMIT"

PQSB_SOLVER="$UPSTREAMS/PQSB/pqai-btc-everything/implementation-app/solver"
PQB_GRINDER="$UPSTREAMS/pqb/grinder"

echo "[build] Espresso PQSB CPU builds..."
g++ -O2 -std=gnu++17 -x c++ -DQSB_HOST_BUILD -pthread -I"$PQSB_SOLVER" \
  -o "$BUILDS/pqsb/search_cpu" "$PQSB_SOLVER/search.cu"
if grep -qw sha_ni /proc/cpuinfo 2>/dev/null; then
  g++ -O2 -std=gnu++17 -x c++ -DQSB_HOST_BUILD -DQSB_X86_SHA -msha -msse4.1 -pthread -I"$PQSB_SOLVER" \
    -o "$BUILDS/pqsb/search_shani_cpu" "$PQSB_SOLVER/search.cu"
fi

echo "[build] Espresso PQSB CUDA sm_120 and upstream-default PTX builds..."
nvcc -O3 -arch=sm_120 -Xptxas -v -I"$PQSB_SOLVER" \
  -o "$BUILDS/pqsb/search_sm120" "$PQSB_SOLVER/search.cu" 2>&1 | tee "$LOGS/build_pqsb_sm120.log"
nvcc -O3 -Xptxas -v -I"$PQSB_SOLVER" \
  -o "$BUILDS/pqsb/search_ptx_default" "$PQSB_SOLVER/search.cu" 2>&1 | tee "$LOGS/build_pqsb_ptx.log"

echo "[build] Espresso PQSB Rust consensus verifier (qsb_verify)..."
cargo build --locked --release \
  --manifest-path "$UPSTREAMS/PQSB/pqai-btc-everything/implementation-app/verifier/Cargo.toml" \
  --target-dir "$BUILDS/pqsb/verifier-target"

echo "[build] Fireblocks PQB CPU emulation and CUDA sm_120 / PTX-89 builds..."
g++ -O2 -std=c++17 -DQG_EMU -x c++ -pthread -I"$PQB_GRINDER" \
  -o "$BUILDS/pqb/grind_emu" "$PQB_GRINDER/grind.cu"
nvcc -O3 -std=c++17 -gencode arch=compute_120,code=sm_120 -Xptxas -v -I"$PQB_GRINDER" \
  -o "$BUILDS/pqb/grind_sm120" "$PQB_GRINDER/grind.cu" 2>&1 | tee "$LOGS/build_pqb_sm120.log"
nvcc -O3 -std=c++17 -gencode arch=compute_89,code=compute_89 -Xptxas -v -I"$PQB_GRINDER" \
  -o "$BUILDS/pqb/grind_ptx89" "$PQB_GRINDER/grind.cu" 2>&1 | tee "$LOGS/build_pqb_ptx89.log"

echo "[build] SatsHedgeZero PQSB-01 uniform-nonce CPU and CUDA sm_120 builds..."
g++ -O2 -std=gnu++17 -x c++ -DQSB_HOST_BUILD -pthread -I"$PQSB_SOLVER" \
  -o "$BUILDS/pqsb01/nonce_search_cpu" "$SHZ_REPO/research/pqsb_01/nonce_search.cu"
nvcc -O3 -arch=sm_120 -Xptxas -v -I"$PQSB_SOLVER" \
  -o "$BUILDS/pqsb01/nonce_search_sm120" "$SHZ_REPO/research/pqsb_01/nonce_search.cu" 2>&1 | tee "$LOGS/build_pqsb01_sm120.log"

echo "[build] All PQ-GPU-03 builds complete."
