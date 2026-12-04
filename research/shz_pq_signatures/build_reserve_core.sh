#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "usage: bash build_reserve_core.sh NEW_BUILD_DIRECTORY" >&2
    exit 2
fi
mkdir -- "$1"
cd -- "$1"

checkout() {
    local dir="$1" url="$2" revision="$3"
    git init -q "$dir"
    git -C "$dir" fetch -q --depth 1 "$url" "$revision"
    git -C "$dir" checkout -q --detach FETCH_HEAD
    test "$(git -C "$dir" rev-parse HEAD)" = "$revision"
}

checkout prototype https://github.com/DarkincStudio/bitcoin-pq-softfork.git 486de726b3e60d3f075b860e0c6fe84af09d02df
checkout bitcoin https://github.com/bitcoin/bitcoin.git f0de87f040621468b956f01f526a43a010310501
checkout liboqs https://github.com/open-quantum-safe/liboqs.git 5a1a854b0dc9f2141bdc771c555ee60c37950183

for patch in "$PWD"/prototype/patches/*.patch; do
    git -C bitcoin apply --check "$patch"
    git -C bitcoin apply "$patch"
done

cmake -S liboqs -B oqs-build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PWD/oqs-install-portable" \
    -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic -DOQS_USE_OPENSSL=OFF \
    -DOQS_ENABLE_SIG_ml_dsa_44_x86_64=OFF -DOQS_ENABLE_SIG_falcon_padded_512_avx2=OFF \
    '-DOQS_MINIMAL_BUILD=SIG_ml_dsa_44;SIG_slh_dsa_pure_sha2_128s;SIG_falcon_padded_512' \
    -DOQS_BUILD_ONLY_LIB=ON
cmake --build oqs-build --target install --parallel "${SHZ_RESERVE_BUILD_JOBS:-4}"

cmake -S bitcoin -B core-build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DLIBOQS_ROOT="$PWD/oqs-install-portable" -DBUILD_GUI=OFF -DBUILD_TESTS=OFF \
    -DBUILD_BENCH=OFF -DWITH_ZMQ=OFF -DENABLE_IPC=OFF
cmake --build core-build --target bitcoind bitcoin-cli --parallel "${SHZ_RESERVE_BUILD_JOBS:-4}"
core-build/bin/bitcoind --version
