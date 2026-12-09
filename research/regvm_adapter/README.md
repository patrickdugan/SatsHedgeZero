# RegVM Adapter for SatsHedgeZero (PQ-DLCs) and Lightninger (PQ Channels & Delegation)

Candidate soft-fork backend adapter propagating verified **REGVM-06** (SatsHedgeZero PQ-DLCs) and **REGVM-07** (Lightninger PQ Channels & Scoped Authorization Delegation) measurements and executable payout/delegation checks into `SatsHedgeZero`, while preserving all stock-consensus (`main` / `pq-dlc-01` / `whir-clearing`) implementations untouched.

- **Pinned RegScript Upstream:** `JeremyRubin/regscript@ed47cbc31d41388149563d86713e9a997f738e2d`
- **Shared RegVM Suite:** `patrickdugan/jurassic-bitcoin` (`research/regvm-suite-20261209`, `research/regvm-06`, `research/regvm-07`, `research/regvm-report`)
- **Activation Status:** Candidate soft-fork research only (BIP 360 + RegScript `0xe8` + Scoped Delegation `0xea` are NOT active on Bitcoin mainnet).

## Measured Comparison (`shz-margin` $1,000 2x Inverse Perp @ $60k Entry)

| Construction | CETs / 100 Contracts | Off-Chain Sigs | Per-Contract Settle | 100-Contract Settle | Trustless Refund | On-Chain Oracle Equivocation Slash |
|---|---:|---:|---:|---:|:---:|:---:|
| Stock ECC Adaptor DLC (broken under CRQC) | 1,910,500 | 124.18 MB | 247 vB | 24,700 vB | Yes | ECC secret extraction only |
| Stock PQ-DLC-02 (P2WSH, `UNVERIFIED` <=80b HASH160) | 0 | 0 MB | 1,492 vB | 149,200 vB | **No** | Off-chain only |
| **RegVM-06 Direct Arithmetic PQ-DLC** | **0** | **0 MB** | **329 vB** (`382 B` prog) | **32,900 vB** | **Yes (`237 vB`)** | **Yes (`286 vB`, zero ECC!)** |
| **RegVM-06 Threshold 2-of-3 PQ-DLC** | **0** | **0 MB** | **462 vB** (`610 B` prog) | **46,200 vB** | **Yes (`237 vB`)** | **Yes (`286 vB`, zero ECC!)** |
| **RegVM-06 + REGVM-07 Scoped Delegation Batch** | **0** | **0 MB** | **135.3 vB/contract** | **13,535 vB** | **Yes** | **Yes** |

## Lightninger PQ Channels & Scoped Delegation (`N = 1..1,024` Inputs)

- **Symmetric monotonic PQ channel (`state_num_new > state_num_old`):** `319 vB` update (`O(1)` watchtower state), `245 vB` `REL_BLOCKS 144` unilateral exit, `222 / 205 / 195 vB` PQ HTLC leaves, `437 vB` 2-channel atomic liquidity rebalance.
- **Scoped Cross-Input Delegation (SLH-DSA-SHA2-128s, `8,222 B` source + `37 B` Depth-1 / `69 B` Depth-2 blinded delegate):**
  - `N = 1`: `2,193 vB/in`
  - `N = 64`: `83.73 vB/in` (`25.06×` reduction)
  - `N = 1,024`: Unamortized `2,146,915 vB` (`8.59M WU`, exceeds 4M WU block cap by >2.1×) -> Delegated **`53,601 vB` (`52.34 vB/in`, `40.05×` reduction, fits in 1 standard tx!)**; Depth-2 blinded ancestor leaks **0 bits at funding** for `60.34 vB/in`.

## Run Adapter Tests

```sh
python3 -m unittest discover -s research/regvm_adapter -v
```
