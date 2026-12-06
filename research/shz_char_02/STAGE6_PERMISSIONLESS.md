# Stage 6 permissionless verification gap

The frozen Stage 6 spend is `aa3944bbee140b0edd08eddeeb26ed84573e6a1d00136f8caacc88e6ef956fda`. Its Nova proof SHA-256 is `33589ae48928d1ad2687f35195a6c6388b24146258719cdae5d1ccbab3fd36c4`, and its 304-byte settlement statement hashes to `7bf8a7077fad1bcf30912eaee74989fbe20b128d75c348bc989e77ee5d2e0e82`. [Original proof and private-regtest receipts](receipts/bitvm-char-stage6/)

The source-pinned Core interpreter re-evaluated all three inputs of that exact signed transaction using the original recorded regtest prevouts. All three passed. Adding an opcode to the assertion leaf while reusing its control block failed with `Witness program hash mismatch`. Adding the actual Nova proof digest as a witness element failed the final stack check. This was a stateless script recheck of the transaction captured on private regtest. [Raw interpreter and native Nova receipts](receipts/bitvm-stage6-permissionless/exact-spend-script-audit.json)

The original assertion output commits to the boundary-and-CSV payout, fixed-key boundary and equivocation challenges, and cooperative close leaves. Bitcoin checks their membership in the funded Taproot tree before executing them. Funding an output with a different verifier commitment changes the assertion outpoint and therefore the exact settlement txid, BIP341 signatures, and Nova public instance. A separate BitVM claim can reference the frozen statement and settle its own bond. Its verdict cannot change the original spend's authorization. [BIP341 script-path validation](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#script-validation-rules) · [Original tree source](../mnr05_bitvm3_ln_dlc/src/bitvm3_taproot.rs)

The exact wrapper inputs can now be regenerated from the published artifacts. Their manifest identifies the Nova verification key, original proof, 32 canonical public inputs, expected statement, and frozen txid. The pinned M15 wrapper is specialized for a 17-element Pallas/Vesta relation. Stage 6 uses BN256/Grumpkin and 32 elements. A Stage 6 wrapping program must call Nova verification on the exact bytes and bind its public output to their statement and input vector. The existing DLC-batcher Groth16 stand-in and fixed-key challenge leave those checks outstanding. A detached verification trial still requires a proof of this verifier's execution and a funded BitVM graph with authenticated proof inputs, public challenge data, and a dispute path available to a challenger without a setup key. Stage 6 permissionless verification remains open. [Wrapper input manifest](receipts/bitvm-stage6-permissionless/wrap-inputs.json) · [Nova wrapping work](../../docs/SHZ_CLEARING_CIRCUITS.md#8-gpu-campaign-handoff) · [DLC-batcher assumptions](../../docs/SHZ_DLC_BATCHER.md#6-what-each-party-trusts-step-by-step) · [BitVM2 public challenges](https://bitvm.org/bitvm2)

## Reproduce

Use the clean Char Core source checkout at `36a0fa8a88cf4373d00f4a7973d19b223bed6952` and the static libraries from its CMake build.

```sh
core=/path/to/pinned/char
bundle=research/shz_char_02/receipts/bitvm-char-stage6
manifest=research/lightninger_bitvm3_clearing/Cargo.toml
cargo build --locked --release --manifest-path "$manifest" --features char-stage6 \
  --example char_bitvm_stage6
verifier=research/lightninger_bitvm3_clearing/target/release/examples/char_bitvm_stage6
g++ -std=c++20 -O2 -I"$core/src" -I"$core/build/src" \
  research/shz_char_02/stage6_script_audit.cpp -L"$core/build/lib" \
  -Wl,--start-group -lbitcoin_consensus -lbitcoin_common -lbitcoin_util -lbitcoin_crypto \
  "$core/build/src/secp256k1/lib/libsecp256k1.a" -Wl,--end-group -pthread \
  -o /tmp/stage6-script-audit
python3 research/shz_char_02/stage6_script_audit.py "$bundle" "$core" \
  /tmp/stage6-script-audit "$verifier"
"$verifier" export-wrap-inputs "$bundle" /tmp/stage6-wrap-inputs
```

The export writes the regenerated key locally. Its canonical SHA-256 is recorded in the manifest.
