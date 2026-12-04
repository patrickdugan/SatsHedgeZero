# PQ-03: funding exposure and migration experiments

`shz_utxoref::pq` inventories public funding outputs and constructs isolated P2WSH and P2MR templates. The existing UTXORef funding path keeps its current behavior. Each result states which keys are exposed and which assumptions remain with the wallet operator.

## Exposure inventory

`inventory` accepts public outpoints, amounts, scriptPubKeys, and explicit disclosure observations. It rejects duplicate outpoints, amounts above Bitcoin's monetary limit, and an aggregate value above that limit. The report separates exposed value from unknown or activation-gated value and operator-attested hidden value.

| Output or observation | Classification |
| --- | --- |
| P2PK or P2TR | A curve public key is already visible in the output. A NUMS internal key leaves the Taproot output key visible. |
| P2PKH, P2SH, P2WPKH, or P2WSH with a known key/script reveal or reuse | Revealed or reused key |
| A hash-committed output whose operator explicitly attests that its keys remain hidden | Operator-attested hidden |
| A hash-committed output with unknown off-chain disclosure | Unestablished |
| A witness-v2 32-byte program | Requires consensus activation |
| Other script patterns | Unestablished |

The hash commitment width is recorded separately: 160 bits for P2PKH/P2SH/P2WPKH and 256 bits for P2WSH or the witness-v2 candidate. These widths describe the encoding. A numeric quantum security claim requires further analysis. Every report sets `short_exposure_protection_established` to false.

The example accepts JSON containing `PublicUtxo` records with explicit disclosure fields. It limits the input to 2 MiB and rejects unknown fields. With no file argument it emits the public synthetic fixture stored in [`evidence/pq/exposure_synthetic.json`](../evidence/pq/exposure_synthetic.json).

```bash
cargo run --locked -p shz-utxoref --example pq_inventory
cargo run --locked -p shz-utxoref --example pq_inventory -- /path/to/public-utxos.json
```

A real exposure audit requires the wallet's public UTXO inventory and a record of keys or scripts disclosed through channels, backups, counterparties, or past spends. This change contains synthetic inventory evidence only.

## P2WSH funding template

`p2wsh_sorted_2of2` validates two distinct compressed secp256k1 public keys, sorts them lexicographically, and builds the 71-byte `2 <key1> <key2> 2 CHECKMULTISIG` witness script. It returns the SHA-256 P2WSH scriptPubKey and a `wsh(sortedmulti(...))` descriptor body. Bitcoin Core's `getdescriptorinfo` can add the descriptor checksum.

The funding layout follows the pinned [BOLT 3 funding specification](https://github.com/lightning/bolts/blob/191462825ae341f0a27098765c075f01ca9bc6c2/03-transactions.md). Keys remain behind the script hash until disclosure. Spending still requires ECDSA and exposes the witness script. Key reuse and off-chain disclosure therefore change the exposure assessment. The returned template sets `requires_ecdsa` to true.

PQ-04 separately executes more complex P2WSH hashlocked contracts on Bitcoin Core regtest. Its confirmation evidence appears in [the HDC report](SHZ_PQ_04_HDC.md).

## P2MR research gate

The implementation pins [BIP 360 draft 0.12.1](https://github.com/bitcoin/bips/blob/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0360.mediawiki) to this file digest:

```text
d010d3ec60bc04a049960b62939433a75301c57d88c9e77ecc9a48f4fd0cafcd
```

The constructor requires an explicit experimental `regtest` profile, the exact specification digest, an affirmative activation observation, a nonzero observed block hash, and a height at or above activation. Those inputs are observations supplied by the caller. The library performs no node RPC query and establishes no activation claim for a public network.

Two distinct bounded nonempty scripts produce a depth-one Merkle tree. The template uses the draft's witness-v2 program, TapLeaf version `0xc0`, sorted TapBranch hashing, and control byte `0xc1`. A depth-zero path is refused because the pinned draft specifies unconditional success for that case. The separate membership checker bounds path length at 128 nodes and rejects malformed control bytes or paths.

Membership tests establish the commitment calculation. Script execution requires a node that implements and activates the pinned rules. The report's `production_enabled` flag stays false.

## PQB experiment

[`run_pqb.py`](../research/pq_migration/run_pqb.py) exercises the pinned [Fireblocks Labs PQB source](https://github.com/fireblocks-labs/pqb/tree/e99da3d2ed5d7e248bfdadb6f935ca837214572d). Its source archive isolates execution from untracked Python caches or worktree files. The runner records each selected check, its output, and any timeout.

PQB's research construction has its own transaction format, grinding requirements, and relay constraints. Its evidence must be read at the scope stated by the runner: construction checks, reference spend checks, and any Core-linked interpreter results have separate fields. A miner-direct path and the required GPU work remain deployment obligations. Ordinary P2WSH funding cannot acquire PQB's properties by changing a label.

Reproduction commands and source pins are in [`research/pq_migration/README.md`](../research/pq_migration/README.md). The bounded run keeps expensive parameter sweeps separate so CI can exercise the critical checks within a recorded budget.

## Acceptance gates

Migration needs the actual wallet inventory, a selected on-chain spending construction, and reviewed recovery behavior for that construction. An activated P2MR implementation or PQB deployment must be qualified against its own rules. These research templates authorize no transfer of funds.
