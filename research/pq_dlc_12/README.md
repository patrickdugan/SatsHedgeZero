# PQ-DLC-12: Batch settlement adapter

Status: **SERIALIZER_TESTED / CUSTODY_INTEGRATION_PENDING**. Parent f1531ad22750b2d229e3960bc25ed90b079a5d65. Root, research and new-directory AGENTS.md returned 404. No inherited modules modified. Synthetic regtest research only, production disabled.

## Scope

One reserve input, 1..32 distinct ordered P2WSH payouts, one zero-value 32-byte OP_RETURN nonce output, fixed version 2 and sequence 0xfffffffe, height locktime. Amount conservation, positive fixed fee, 330-sat research dust floor, exact integer types and canonical lengths are checked. The independent parser is intentionally narrow. It does not check consensus, fee relay policy, economic dust at arbitrary node settings, spendability of recipients or contract entitlements. No transaction or key material is produced for a live network.

BatchPolicy extends PQ-DLC-08 Policy and commits its ordered payouts and pinned Espresso backend in a new identity domain. The existing Prepared plan includes the policy identity and every unsigned byte. The inherited VaultBinding uses that identity and the original pool identifier, so the same independent fence must reject re-enrollment under any changed policy, including migration from a single-payout policy. Both recovery and refund use the same frozen vector, with branch-specific locktime and oracle authorization. Only use this where the same owner payout vector is lawful on both paths. A batch cannot merge distinct oracle events or independent funding conditions. Independent trust in correct initial enrollment and the separately monotone fence is still required. A separate fence per attempted policy would defeat the one-disclosure assumption.

The wrapper delegates to the pinned Core bridge, which must rederive the candidate and independently check the actual BIP143 digests, predicate and arrangement cutoff. Existing GPU kernels may assume two outputs; do not use their old digest template for a batch. No new search kernel or signing implementation is included. The existing Core bridge's mempool-present reorg limitation remains inherited; test and fix it in a separate reviewed patch before claiming live reorg support.

## Executed results

Python 3.13.5: six standalone serializer/parser tests passed, including all 32 payout counts, one-output byte parity against a manually reconstructed legacy template, 2,448 per-byte bit flips rejected across 1/2/3/8/32 payouts, amount redistribution and output reorder rejection, invalid policy and malformed encoding rejection. Adapter and eight inherited-custody integration tests compile, but the latter have not been executed. The synthetic witness tests use verifier doubles; even after they pass, they cannot establish Bitcoin consensus or PQ security. Container could not resolve github.com and lacks bitcoind and Lean. GitHub connector used for repository publication. Receipt includes hashes from the local runtime for byte-level remote verification.

## Replay

```sh
python3 -m unittest discover -s research/pq_dlc_12 -p 'test_batch_template.py' -v
python3 -m unittest discover -s research/pq_dlc_12 -p 'test_batch_custody.py' -v
```

Run the second suite in the repository checkout with pinned inherited modules, on POSIX for the two SIGKILL tests. Verify hashes in receipt.json. Retain failing results; never label syntax checks as integration passes.

## Live handoff

1. Verify parent and backend pins, use fresh synthetic pools and isolated stock Core 31.1 regtest (networkactive=false, peers=0). Run prior 47-test suite and the new two suites. Check actual pool enrollment, mutation handling, race, crash after claim, cache/seal recovery and exact-byte replay.
2. Derive BIP143 hashOutputs independently for each actual payout vector and nonce; cross-check against pinned qsb2 on all gate code separators. Extend the nonce-search host template to use the correct ordered output prefix; require CPU/GPU parity on smoke fixtures. Keep witness generation behind the claim fence. No reused keys across arms.
3. Use 1/2/3/8 payouts, matched baseline and size-optimized layouts. Start with reduced-work smoke parameters; mark them as such. Compare exact serialized weight, consensus verification, testmempoolaccept and isolated mining. Mutate amount/destination/order/count/nonce/locktime/sequence/sighash and oracle selectors in synthetic fixtures. Verify no additional assembly after policy failure, crash, reorg or refund race. Fix the known mempool-present reorg issue independently.
4. Then measure fresh full Target-80 trials with right censoring, <=12 GiB VRAM and <=120 minutes GPU wall time, zero cloud spend. Measure retention and actual batch-specific candidate throughput; 28x remains hypothetical. Report preparation/finalization/total separately. Stop on any mismatch or disclosure failure. Do not deploy.
