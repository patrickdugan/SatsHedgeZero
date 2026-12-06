# PQ-DLC-04: single-input net-transfer settlement

Base: dd785fb23d9cc1fd0162c9c64f12bc935a80ef48 (PQ-DLC-03 live results).
Keep all prior experiments, including the exact two-input CET and disabled ACP variant, unchanged.

## Economic construction

Each participant contributes its own independently refundable dual-pool P2WSH vault (PQ-DLC-02/03). Terms bind both outpoints, scripts, contribution amounts, maturity/expiry, oracle identities, outcome table, recipient scripts, fee allocations and settlement authority. For deposits a,b and fixed fee allocations f_a,f_b, the refund baselines are A0=a-f_a, B0=b-f_b. A valid outcome (P_A,P_B) satisfies P_A+P_B=A0+B0, with both payouts nonnegative. Define d=P_A-A0.

If d>0, spend B's settlement vault with outputs (d to A, B0-d to B); A independently refunds A0. If d<0, spend A's settlement vault with outputs (A0+d to A, -d to B); B independently refunds B0. If d=0, both refund, with zero outcome-dependent spends. Omit zero-valued payout outputs. Check actual relay policy and dust for each resulting output, not just its parent payout. Fee budgets must cover both transactions; refund fees chosen by the owner can change realized net receipts relative to this fixed-fee model. No external fee inputs are required in the model.

Example: 50,000 sats each, 1,250 sats fee allocation each. Outcome A pays 90,000 / 7,500. B's CET pays 41,250 to A, 7,500 to B and fee 1,250; A retains a refund entitlement of 48,750. Outcome B mirrors this. Choose adequate fees for actual Core policy in the live experiment, adapting example amounts as needed and documenting the change.

Use ordinary SIGHASH_ALL and the existing dual-pool verifier. One outcome-dependent input and one independent owner refund means no product of two independent search probabilities. The current measured two-input CET smoke sizes were 2751–2836 vB; net-transfer total blockspace is not yet measured, and two separate transactions may cost more. The expected single-vault search projections from PQ-DLC-02's front-cosig model are 15.072 s (nominal 80) and 3858.455 s (nominal 88) at the borrowed 1.335 G/s rate. These are model figures, not a device measurement for this script, nor a guarantee of latency. Both the winner's later refund and losing vault's CET still need independent signing work.

## Threat model and changed semantics

The authorized net transfer is one exact transaction spending the losing vault. A monotone contract-level fence must bind the full outcome and designated losing vault, across both settlement pools, before signing. Separate pool fences alone cannot prevent contradictory outcome transfers on different UTXOs. Require the existing 3-of-4 SLH-DSA oracle policy with independent oracle anti-equivocation assumptions. Verify funding and approved terms; honest custodian/signing mechanism remains trusted. A malicious holder of the full settlement secrets can bypass this service. No claim of distributed or trustless settlement.

Both owner refund pools remain independent of settlement claims. The winner's confirmed refund does not cancel the authorized losing-vault CET; this is intentional and differs from PQ-DLC-03's strict joint input consumption. If the loser refunds first, the CET cannot confirm while that refund remains confirmed. A prior authorized CET can race with the losing owner's refund after expiry. CLTV enforces earliest refund inclusion, not a settlement upper bound. Oracle timeout or signer crash can leave both owners able to refund, but it may cancel the intended economic transfer. Define finality, deadline and dispute semantics explicitly. The payout equation describes entitlements, not simultaneous spendable funds; a winner's refund may remain pending. Secure owner key retention, proof assumptions, successful search, available fees and confirmation are needed for refund liveness. Reorgs reopen UTXOs but must not reopen a signing decision. No ACP variant, no new sighash flags, no soft fork, no deployment.

The payout theorem generalizes to any two-party conserved payoff table, with the stated nonnegative and fee constraints. A multiparty netting cycle requires separate analysis; do not extrapolate one-input atomicity to a multilateral contract.

## Executed CPU preflight

- python3 -m unittest discover -s research/pq_dlc_04 -p 'test_*.py' -v : 10/10 passed, 0.382 s.
- 91,091 exhaustive small integer payout decompositions; conservation and at most one nonzero cross-owner transfer verified.
- python3 research/pq_dlc_04/net_transfer.py : 46 states, 73 edges, maximum one transferred vault.
- Initial test run had a wrong expected enumeration count (662480 vs actual 91091); all per-case invariants had passed. Corrected count and reran.
- Tested git blob IDs net_transfer.py d780d96c1f6621289f814693a8f0dd067ff786b8; test_net_transfer.py c66d891aac5d7e87057108b57b32c0fd60ee719d. Both remote blobs matched.
- No Core, Lean, GPU or signature generation in this preflight.

## Local execution

Run all 10 tests and save output. Reuse pinned Espresso and Core versions from PQ-DLC-03. Use isolated private regtest and fresh synthetic dual-pool locks only. Do not reuse pools, generate alternate witnesses under the same pool, connect external wallets, or enable production custody.

Implement a thin net-transfer policy adapter over the existing oracle and split-vault lifecycle. Bind the whole contract and outcome before selecting the single settlement vault. Preserve validated SIGHASH_ALL and the frozen output template. Start with the existing reduced-work smoke limits and label security correctly. Validate both A/B outcomes, neutral outcome, fee conservation, dust/zero payout cases, wrong oracle/terms/outpoint, payout mutations, expiry, settlement-service crash, losing refund before transfer, winning refund before transfer, conflicting oracle outcomes across different pools, and chain reorg with identical-byte replay. Report real stock Core mempool acceptance and mining separately. Verify both transactions and measured vsize, actual fees, nonce search times and full input binding. For neutral outcome no CET is needed. The winner must be able to refund without service/counterparty; keep separate independent refund fences. A synthetic test must show contract-wide decision fence blocks rival claims across both settlement pools.

Add Lean proofs of nonnegative decomposition, per-vault conservation, global payout conservation, one cross-owner transfer, and conditional lifecycle invariants. Retain explicit assumptions and proof logs. Do not represent the proof as quantum-security or real-world liveness evidence.

Optional bounded GPU smoke after CPU/regtest: use the previously validated single-input search path only if compatible with the shared-verifier script and its fixed locktime; record actual workload and rate, no transfer of upstream timings by assumption. Budget 30 min CPU/regtest, zero cloud spend; do not interrupt other work.

Write code, receipts, report, source hashes, test logs, failures, and scrubbed archive under research/pq_dlc_04. Push on child branch of research/pq-dlc-04-net-transfer, return commit SHA, reproducible bundle URI and rerun commands. No merge or production enablement.
