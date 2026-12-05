# HASH-DLC-01: HD-02D.1 through HD-04 qualification, 2026-11-30

Status: research only. Do not fund keys or transactions from these fixtures. This report supersedes earlier pending-test statements only for the files named below.

## Executed

Command: `python -W error::ResourceWarning -m unittest test_hash_dlc test_hash_agreement test_threshold_custody test_tx_boundary test_end_to_end -q`

Result: 29 tests in 2.333s, OK. Original 9, authenticated agreement 6, custody 6, transaction model 6, integration/tree 2. Final tested Git blob SHA-1s, independently fetched and matched against the branch:

- hash_dlc.py: 7d81891d6da09fc60d638b93ee094435c1c3e9c2
- test_hash_dlc.py: 90235629f38dd088601eb9310e1455e22bfe123e
- hash_agreement.py: bb6a82e77532cd3b0fdaf0c91cc268a7f9066073
- test_hash_agreement.py: 9ddf864aec62ad31e7a83a28d0f80a32e98a36a4
- threshold_custody.py: 1043e15ac38681e0c0960318a496a71544888cd7
- test_threshold_custody.py: 0a6cd85e13c64eda42c47d3cf7ca9ad4ab01076f
- tx_boundary.py: 392983f1e6281584805ec78bcd7b114b4a48f110
- test_tx_boundary.py: ae7c59117d2bd9cffb4735c65d4684688923bb36
- template_tree.py: cd7af608483430d474cd28f0aadc94e402251c08
- test_end_to_end.py: fa4d6f99c14b3d6ce08c433fb80f6fd4066a5325

The earlier HD-02C and ideal-auth HD-02D fixtures were not included in this local run; neither an entire repository test run nor checked Lean compilation is claimed.

The JavaScript explorer was executed directly before pushing. See HD02D1_EXPLORATION.json. Two views complete: 11,912 states, 28,221 transitions, no conflicting decisions. Three views capped at 250,000 discovered, 130,155 expanded, no conflict observed. Both intentionally weakened rules produced conflicts. Honest replica permutations are symmetry-reduced; trace indices refer to positions in the current canonical state, not persistent identities. This is an abstraction and does not check the Python source.

## Authenticated agreement and custody

Fixed four-member roster, q=3, at most one faulty identity over a key's lifetime. One Lamport key per member/view/phase; roster commitment signed in every receipt. SQLite FULL-synchronous reservation commits before receipt release; retry can reproduce an already reserved receipt, including after view advance. Database state and seeds must not be rolled back or copied outside the trusted member process. The model does not implement authenticated networking, leader election, a pacemaker, unbounded views, membership change, or liveness. The initial roster-substitution flaw was repaired: final Holder retains the enrolled frozen Book and release accepts only view, message and receipt wires. A fresh substitute roster's actual quorum certificate is rejected. Python objects are not isolation boundaries; arbitrary local code can read shares or seeds.

Custody is a trusted-dealer 2-of-4 Shamir experiment over p=2^521-1. Each Lamport leaf secret has an independent random degree-one polynomial. One share alone reveals no extra information about its secret beyond the public hash, by uniformity of the random slope. Two compromised holders recover all leaf secrets. Dealer erasure and independent private share delivery are assumptions; no DKG, proactive refresh, hardware-backed key isolation or side-channel hardening. Invalid shares can be bypassed by trying all pairs, provided two genuine honest shares are available. This is not a threshold FROST replacement with algebraic adaptor signatures.

Integration: four independent oracle keys, each with its own custody group and consensus roster. Three groups issue quorum-gated Lamport signatures on the same contract-scoped outcome. Exact authorized payout accepted; two signatures, altered price, and cross-event replay rejected. Global safety requires at most one fully corrupted oracle group, as well as the inner group assumptions for each honest oracle. Correlated compromise and honest-but-wrong prices are outside the proof.

## Transaction and commitment boundary

201 prices, 101 distinct payout templates; 1,000 sats collateral plus separate 100 sat fixed fee reserve in the fixture. Positive outputs below an illustrative local 330 sat minimum reject 64 price points and leave 37 templates. Zero outputs omitted. The test scripts are deliberately trivial placeholders; no actual funding, script execution or broadcast. BIP119 default hash is specialized to one input, empty scriptSig and fixed current input index 0. It does not bind funding txid or prevout amount. Policy separately checks both. Pre-funding terms digest excludes the eventual txid; enforcement of that commitment is assumed. No Bitcoin Core vector parity established.

With lower-bound timelocks, both settlement and refund are eligible at expiry. UTXO single-spend prevents both confirmation on one history, but miner choice and reorgs affect the winner. The ideal strict-cutoff predicate is additional assumed functionality. Do not claim that CTV or P2MR alone enforces expiry or verifies oracle signatures.

Interval tree: 201 price leaves reduce to 101 contiguous payout intervals. Branch depth falls from 8 to 7 under the implemented duplicate-last tree. 201 permitted outcomes verified; with local dust restriction 137 verified and 64 correctly omitted. Root correctness is an enrollment assumption; a verifier of a single inclusion proof cannot prove complete/nonoverlapping coverage of a maliciously constructed tree. The code is off-chain and uses its own domain-separated hashing, not a BIP360 script tree.

## Reproduction
Run the command above in research/hash-dlc-01. Run `node explore_agreement.js` for the bounded abstract exploration. For all historical Python fixtures use `python -W error::ResourceWarning -m unittest discover -v`; full discovery has not been rerun here. Lean source remains uncompiled; no Lean executable or compatible Mathlib project was available locally.
