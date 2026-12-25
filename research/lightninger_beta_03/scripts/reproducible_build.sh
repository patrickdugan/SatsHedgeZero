#!/usr/bin/env bash
# Reproducible CPU-only release build script for LIGHTNINGER-BETA-03.
# Builds all five pinned release binaries sequentially with --release --locked -j 1
# (CARGO_INCREMENTAL=0, 0 MiB discrete GPU VRAM) and prints lowercase SHA-256 digests.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target/beta03-reproducible}"
DIGEST_OUT=""
ALLOW_UNLOCK_SPONSOR=0

usage() {
  cat <<'EOF'
Usage: reproducible_build.sh [--target-dir <DIR>] [--digest-out <FILE>] [--allow-unlock-sponsor]

Builds all five LIGHTNINGER-BETA-03 CPU-only release binaries with --release --locked -j 1:
  1. shz-batch01-worker
  2. shz-batch01-verifier
  3. shz-rc-service
  4. shz-rc-cli
  5. shz-beta03
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-dir)
      [[ $# -ge 2 ]] || { echo "Missing value for --target-dir" >&2; exit 2; }
      TARGET_DIR="$2"
      shift 2
      ;;
    --digest-out)
      [[ $# -ge 2 ]] || { echo "Missing value for --digest-out" >&2; exit 2; }
      DIGEST_OUT="$2"
      shift 2
      ;;
    --allow-unlock-sponsor)
      ALLOW_UNLOCK_SPONSOR=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

export CARGO_TARGET_DIR="${TARGET_DIR}"
export CARGO_INCREMENTAL=0

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  else
    echo "FAIL-CLOSED: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

RUSTC_VERSION="$(rustc --version)"
CARGO_VERSION="$(cargo --version)"
GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"

echo "========================================================================"
echo " LIGHTNINGER-BETA-03 Reproducible CPU-Only Build (--locked -j 1)"
echo "========================================================================"
echo " rustc  : ${RUSTC_VERSION}"
echo " cargo  : ${CARGO_VERSION}"
echo " commit : ${GIT_COMMIT}"
echo " policy : custody_authorized=false | mainnet_allowed=false | testnet4_broadcast_locked=true"
echo "========================================================================"

build_bin() {
  local bin_name="$1"
  local manifest_dir="$2"
  local is_sponsor="$3"
  local manifest="${manifest_dir}/Cargo.toml"
  local lockfile="${manifest_dir}/Cargo.lock"

  local -a args=(
    build
    --manifest-path "${manifest}"
    --release
    -j 1
    --bin "${bin_name}"
  )

  if [[ -f "${lockfile}" ]]; then
    args+=(--locked)
  elif [[ "${is_sponsor}" -eq 1 && "${ALLOW_UNLOCK_SPONSOR}" -eq 1 ]]; then
    echo "[WARN] sponsor_kit Cargo.lock missing; proceeding without --locked (--allow-unlock-sponsor)." >&2
  else
    echo "FAIL-CLOSED: Missing Cargo.lock for ${bin_name}; reproducible builds require a committed Cargo.lock." >&2
    exit 1
  fi

  echo ""
  echo "[BUILD] ${bin_name} ..."
  cargo "${args[@]}"
}

build_bin "shz-batch01-worker"   "${REPO_ROOT}/research/lightninger_whir_batch_01/batch_bench" 0
build_bin "shz-batch01-verifier" "${REPO_ROOT}/research/lightninger_whir_batch_01/batch_bench" 0
build_bin "shz-rc-service"       "${REPO_ROOT}/research/lightninger_beta_02/rc_service"        0
build_bin "shz-rc-cli"           "${REPO_ROOT}/research/lightninger_beta_02/rc_service"        0
build_bin "shz-beta03"           "${REPO_ROOT}/research/lightninger_beta_03/sponsor_kit"       1

RELEASE_DIR="${TARGET_DIR}/release"
BINARIES=(
  "shz-batch01-worker"
  "shz-batch01-verifier"
  "shz-rc-service"
  "shz-rc-cli"
  "shz-beta03"
)

echo ""
echo "========================================================================"
echo " Verified Release Binary SHA-256 Digests"
echo "========================================================================"

JSON_ENTRIES=""
for idx in "${!BINARIES[@]}"; do
  bin_name="${BINARIES[$idx]}"
  bin_path="${RELEASE_DIR}/${bin_name}"
  if [[ ! -f "${bin_path}" && -f "${bin_path}.exe" ]]; then
    bin_path="${bin_path}.exe"
  fi
  if [[ ! -f "${bin_path}" ]]; then
    echo "FAIL-CLOSED: Expected binary artifact not found for ${bin_name}." >&2
    exit 1
  fi
  bytes="$(wc -c < "${bin_path}" | tr -d '[:space:]')"
  digest="$(sha256_file "${bin_path}")"
  printf " %-22s %12s B  %s\n" "${bin_name}" "${bytes}" "${digest}"

  if [[ -n "${JSON_ENTRIES}" ]]; then
    JSON_ENTRIES="${JSON_ENTRIES},"$'\n'
  fi
  JSON_ENTRIES="${JSON_ENTRIES}    {\"name\": \"${bin_name}\", \"bytes\": ${bytes}, \"sha256\": \"${digest}\"}"
done
echo "========================================================================"

if [[ -n "${DIGEST_OUT}" ]]; then
  mkdir -p "$(dirname "${DIGEST_OUT}")"
  cat > "${DIGEST_OUT}" <<EOF
{
  "schema": "lightninger-beta-03/reproducible-build-digests/v1",
  "git_commit": "${GIT_COMMIT}",
  "rustc_version": "${RUSTC_VERSION}",
  "cargo_version": "${CARGO_VERSION}",
  "custody_authorized": false,
  "mainnet_allowed": false,
  "testnet4_broadcast_locked": true,
  "binaries": [
${JSON_ENTRIES}
  ]
}
EOF
  echo "Wrote build digest manifest."
fi
