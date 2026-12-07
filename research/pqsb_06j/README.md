# PQSB-06J: native evidence adapter and durable journal

Research-only, Unix, private regtest. Stacked on PQSB-06I 2eb7e8c56478cf07f2b8af4908fb96ecb4e6248e, PR #71. No signer or witness-egress API.

The preceding hosted Rust test command succeeded; the Char integration workflow failed strict Clippy on an inherited manual is_multiple_of in char_ordering.rs (run 47763630540). This change also fixes the two parity expressions.

## Implemented

Dedicated consumer-private command wrapper in a pinned native domain, fixed electorate and fixed anchor, first ballot, config, execution policy, tariff and confirmations. The journal header binds the policy hash. Deterministic proposal construction commits exact registry command bytes, pre/post state roots and a separate transcript root, avoiding self-reference through the proposal digest. Validate exact reconstructed proposal, batch and strict application certificate. Public append_native_metadata accepts CookieRpcTransport, checks native domain, pinned anchor and enrolled electorate, reobserves every historical decision, observes the new decision and rechecks the anchor. Offline observation verification checks binding, thresholds and enrolled member weights; native signatures remain trusted through the local node. No mock or fast-path release.

Length-prefixed evidence journal, explicit create-new provisioning, exclusive writer lease, sync_all for each append, bounded complete replay against a supplied external head, refusal of truncation and mismatch. Crash leaves the lease; there is no timeout unlock. Freeze live instance on failed or conflicting native observations or failed append. No automatic truncation/reorg rollback. 128 records, 8 MiB per envelope, 64 MiB total; historical reobservation O(N) each append. JSON evidence is transport only; canonical proposal/batch and registry checkpoint digest bind the transition.

Five new tests authored: deterministic proposal and strict BIP340 certificate, payload substitution, exclusive writer and reopen, wrong policy/head and truncation, stale lease. Inherited registry tests exercise nonempty abstract checkpoint replay. The new tests do not yet establish a successful native registry-specific append or replay of such a decision. Local Rust toolchain unavailable; hosted compilation and execution pending at new head.

Run: cargo test --locked -p shz-char pqsb_
Run: cargo clippy --locked -p shz-char --all-targets -- -D warnings

## Remaining blockers

The append result is metadata only, not a release permit. Expected head is caller-supplied; no authenticated external pin/CAS service or freshness proof has been implemented. Both local history and external pin may roll back together, independent path aliases/clones can bypass the local lease, and administrative directory integrity/filesystem durability are assumptions. Irreversible exposure history must live outside the reorgable native sequence, with globally exclusive registry identity, independently authenticated monotone authority, fault-domain policy, epoch fencing and safe handover. Persist exact witness bytes separately and mediate all egress. Authenticate request authority and actual commitment set/outpoint/output validation. Classical BIP340 and native authentication require separate PQ migration. No rotation in this fixed-anchor pilot.

Next: build a fresh dedicated Char regtest domain, generate signed registry proposal and real native decision, verify append/reopen/nonempty replay, reorg and crash controls and latency. Implement authenticated irreversible exposure-history pin before signer integration. Do not authorize from preview, mock, offline replay or local journal alone. No mainnet funds.
