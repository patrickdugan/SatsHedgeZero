# Espresso PQSB technical reference (2026-12-05)

Upstream: https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228 (gets, Ben Fisch, Benedikt Bünz; paper, code and Lean links in opening post).
Native alternative: https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin and https://blog.blockstream.com/shrincspl-us-challenge (2026-12-03).

## Updated evidence
The multi-position-pin P2WSH design uses 105 HASH160 commitments, eight distance positions, three pins, 2,526 script bytes, 201 counted operations, 44 witness items and 33 ECDSA checks. Standard spend ~1,139–1,140 vB without nonce output, ~1,182–1,183 with it. Published classical in-flight targets 80/88/95/96 bits; projected RTX 5090 search 0.11 s/28 s/80 min/2 h; Apple M3 8.6 s/37 min/4.4 d/6.5 d. 95-bit variant allows two permutations; others target unique ordering. Earlier layouts demonstrated mainnet relay; updated layout tested end-to-end and fuzzed by authors. Legacy 124-bit design needs direct miner submission, ~10 kB funding output; measured M3 end-to-end 17.1 s. At-rest target ~150 classical bits. Shor does not defeat the distance counting argument; concrete quantum in-flight cost remains open. Do not equate classical targets with 128-bit quantum security.
 
## Integration constraints
One-time lock: never release distinct authorizations for the same commitment pool; persist reservation before disclosure, fail closed on rollback or uncertain broadcast; exact transaction replay is distinct from signing a replacement. Design fee sponsorship/CPFP and reorg handling with explicit tests. Model prolonged mempool exposure, adversarial withholding and reorgs; no fixed ten-minute guarantee. Current script has no spare counted opcodes. No native Taproot support. Lean 4.36 proofs cover mathematical and resource bounds, not full consensus interpreter semantics. Upstream research code is unaudited and stores secrets in plaintext JSON. Keep experimental and opt-in; no production funds.

## Native alternative
SHRINCS draft offers 548-byte minimum stateful signatures and 5,777-byte stateless fallback as of Dec 3. Native verification removes transaction grinding, improves repeated signing and backup workflows and can target stronger security; activation and migration are required. Stateful signing still needs durable state; Taproot deployments must avoid quantum-vulnerable key-path bypass. Neither signature scheme alone gives covenants, dynamic-output enforcement or PQ oracle/bridge security.

This is a literature update, not an independent proof replay or benchmark.
## Local follow-up
Extend existing PQ-DLC custody and settlement tests with the latest pin layout; compare 80/88-bit latency, fee sponsorship, oracle authorization and reserve rollover. Keep authorization separate from WHIR computation proofs.
