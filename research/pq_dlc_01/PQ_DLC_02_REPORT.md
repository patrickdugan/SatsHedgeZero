# PQ-DLC-02: Shared Verification Machinery for Independent Settlement and Refund Authorization

This report investigates independent settlement and timelocked refund authorization within Bitcoin SegWit v0 (P2WSH) consensus (`MAX_OPS = 201`, `MAX_SCRIPT = 10,000` bytes) and Bitcoin Core standard relay policy (`MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3,600` bytes, `<= 100` witness items, `<= 80`-byte witness elements). All calculations use exact integer/rational arithmetic (`fractions.Fraction`) via [`pq_dlc_02_study.py`](pq_dlc_02_study.py), with full machine-readable measurements in [`receipts/pq_dlc_02_study.json`](receipts/pq_dlc_02_study.json).

## 1. Reproduction of `refund_budget.py` & Source Opcode Cross-Check

Reproducing [`refund_budget.py`](refund_budget.py) verbatim yields:
- **Naive full branch duplication** (`OP_IF <PQSB_S> OP_ELSE <expiry> OP_CLTV OP_DROP <PQSB_R> OP_ENDIF`): `5` control/CLTV ops leave `196` ops across two full verifiers, so the weaker branch has `<= 98` ops. Exact enumeration gives optimum **`(N=50, h=4, c=2, ops=98)`**, selection ratio `W/mu = 2,332,890`, `log2(W/mu) = 21.15368685` bits. At `b = 80` bits and the borrowed `1.335 G/s` locktime rate, the lower bound on expected work is `388,171,929 s` (`12.3 years`).
- **Single-branch baseline** (`201` ops): **`(N=99, h=8, c=5, ops=201)`**, `W/mu = 744,503,334,541,120`, `log2(W/mu) = 49.40327164` bits.

Cross-checking the formula `16h + 6c + ceil((N - h - c)/2) + [c = 0]` against pinned `EspressoSystems/PQSB` (`944bc932151ea61bfd4774b6855a36a2b96b62bb`, `qsb2.p2wsh_pins.script_of` and `qsb2.script.count_ops`) produced **13 / 13 exact matches** across published presets (`79/9/4`, `110/8/4`, `88/8/6`), candidates (`99/8/5`), weak branch (`50/4/2`), edge cases (`c = 0`, `c = h`), and shared-verifier sizes. Compiling an actual naive duplicated dual-branch script at `50/4/2` confirmed `201` counted ops and `2,455` bytes.

## 2. Why Naive Duplication Fails — And How Shared Verification Machinery Solves It

In `qsb2/p2wsh_pins.py`, **data pushes (`<C_{N-1}> ... <C_0>`) cost zero counted opcodes** (`opcode <= OP_16` does not increment `nOpCount` in Bitcoin Core's `EvalScript`). All `201` counted opcodes are spent in:
1. Pick/pin commitment extraction: `5h + 6c - [c > 0]` ops.
2. Unused pool cleanup (`OP_2DROP` / `OP_DROP`): `ceil((N - h - c)/2)` ops.
3. Gate verification loop (`OP_OVER`, `OP_PICK`, `OP_SIZE`, `OP_EQUALVERIFY`, `OP_CODESEPARATOR`, `4 × OP_CHECKSIGVERIFY` per position): `11h` ops.
4. Ordinary ECDSA co-signature: `1` op.

Sharing only the gate loop (3) while duplicating pick/pin loops (1–2) still stalls at `52/6/2` (`200` ops, `log2(W/mu) = 28.83` bits). Instead, **moving ONLY the disjoint commitment pushes, `CLTV`, and branch co-signature pubkey inside `OP_IF / OP_ELSE` shares 100% of stages (1), (2), and (3)**:

### Layout A — Shared Verifier + Altstack Co-Signature (`+7` ops overhead)
```text
OP_IF
  <C_settle[N_S-1]> ... <C_settle[0]>   # 0 counted ops (21*N_S bytes)
  <pub_settle>                           # 0 counted ops (34 bytes)
OP_ELSE
  <expiry> OP_CHECKLOCKTIMEVERIFY OP_DROP
  [OP_0 × (N_S - N_R)]                   # optional 1-byte unopenable dead slots if N_R < N_S
  <C_refund[N_R-1]> ... <C_refund[0]>    # 0 counted ops (21*N_R bytes)
  <pub_refund>                           # 0 counted ops (34 bytes)
OP_ENDIF
OP_TOALTSTACK
<shared pick/pin loop, OP_2DROP cleanup, h-position gate loop>
OP_FROMALTSTACK OP_CHECKSIG
```
Exact counted opcodes: `7 + 16h + 6c + ceil((N_S - h - c)/2) + [c = 0]` (verified against `qsb2.script.count_ops`).

### Layout B — Shared Verifier + Front-Loaded Co-Signature (`+6` ops overhead)
Checks `<pub_settle> OP_CHECKSIGVERIFY` inside `OP_IF` and `<pub_refund> OP_CHECKSIGVERIFY` inside `OP_ELSE`, replaces the final gate's `OP_CHECKSIGVERIFY` with `OP_CHECKSIG`, and drops both altstack ops — saving 1 counted opcode (`6 + 16h + 6c + ceil((N_S - h - c)/2) + [c = 0]`), which buys `+2` pool commitments on both branches (`76/8/6` vs `74/8/6`).

### Layout C — Asymmetric `OP_0` Dead-Slot Padding (Standard `<= 3,600` Bytes)
Because `HASH160(opening)` and `RIPEMD160(tag)` always output 20 bytes while `OP_0` pushes `b""` (0 bytes), padding the bottom of a smaller refund pool `N_R < N_S` with `(N_S - N_R)` `OP_0` bytes equalizes stack depth at **0 counted ops** and saves `20` script bytes per shifted commitment. For `h=8, c=5` (where symmetric standardness is byte-capped at `77/77`), asymmetric `OP_0` padding reaches `(N_S=85, N_R=68)` in `3,591` bytes and `201` ops (or `85/67` in `3,571` bytes).

## 3. Exact Rational Architecture Comparison

| Architecture | Max Bytes | Best `(N, h, c)` | Ops | Bytes | `log2(W/mu)` | Gain vs Naive | Illustrative 80b LB @ 1.335 G/s |
|---|---:|---|---:|---:|---:|---:|---:|
| Naive full duplication (`refund_budget.py`) | 3,600 | `(50, 4, 2)` | 201 (98/branch) | 2,455 | `21.1537` | baseline | `388,171,929 s` (`12.3 yr`) |
| Shared gates only (duplicated picks/pins) | 10,000 | `(52, 6, 2)` | 200 | — | `28.8274` | `+7.67` bits | `1,897,755 s` (`22.0 d`) |
| **Shared verifier + altstack (standard)** | **3,600** | **`(74, 8, 6)`** | **201** | **3,474** | **`47.0588`** | **`+25.91` bits** | **`6.18 s`** |
| **Shared verifier + front cosig (standard)** | **3,600** | **`(76, 8, 6)`** | **201** | **3,558** | **`47.4131`** | **`+26.26` bits** | **`4.83 s`** |
| Shared verifier + altstack (consensus) | 10,000 | `(85, 8, 5)` | 201 | 3,931 | `47.4594` | `+26.31` bits | `4.68 s` |
| Shared verifier + front cosig (consensus) | 10,000 | `(87, 8, 5)` | 201 | 4,015 | `47.7580` | `+26.60` bits | `3.80 s` |
| Reference: classical ECDSA+CLTV refund (non-PQ) | 3,600 | `(89, 8, 5)` settle | 201 (196 settle) | ~2,235 | `48.0491` | non-PQ refund | `3.11 s` |
| Reference: single-branch PQSB ceiling | 3,600 | `(99, 8, 5)` | 201 | 2,402 | `49.4033` | single branch | `1.22 s` |

### Exact Concrete Security Targets (Standard-Relayable `<= 3,600` Bytes, Empirical `f` from 5,000 IID Samples)

| Target | Architecture | `(N, h, c)` + Lengths | Ops / Bytes | Exact Target Bits | Empirical `f` (99% Hoeffding LB) | `log2(trials)` (emp `f`) | Borrowed 1.335 G/s | RTX 5090 4.05 G/s |
|---:|---|---|---:|---:|---:|---:|---:|---:|
| `>= 64` | Altstack std | `65/9/4` `(58, 59*8)` | `201` / `3,094` | `64.093` | `0.9238` (`0.9023`) | `18.691` | `0.0003 s` | `0.0001 s` |
| `>= 80` | Altstack std | `65/9/4` `(56, 59*8)` | `201` / `3,094` | `80.093` | `0.9238` (`0.9023`) | `34.691` | `20.77 s` | `6.85 s` |
| `>= 80` | Front-cosig std | `67/9/4` `(56, 59*8)` | `201` / `3,178` | `80.093` | `0.9326` (`0.9111`) | `34.228` | `15.07 s` | `4.97 s` |
| `>= 88` | Altstack std | `65/9/4` `(55, 59*8)` | `201` / `3,094` | `88.093` | `0.9238` (`0.9023`) | `42.691` | `5,317 s` (`88.6 m`) | `1,753 s` (`29.2 m`) |
| `>= 88` | Front-cosig std | `67/9/4` `(55, 59*8)` | `201` / `3,178` | `88.093` | `0.9326` (`0.9111`) | `42.228` | `3,858 s` (`64.3 m`) | `1,272 s` (`21.2 m`) |
| `>= 91` | Front-cosig std | `77/8/4` `(54, 59*7)` | `191` / `3,580` | `91.415` | `0.9644` (`0.9429`) | `47.158` | `117,612 s` (`32.7 h`) | `38,769 s` (`10.8 h`) |

*(Note: Because ECDSA DER scalar lengths step in 8-bit bytes, `h=9, c=4` wins the exact `>= 80` and `>= 88` thresholds while `76/8/6` with `(55, 59*7)` targets `~87.00` bits with `47.41` bits of selection advantage. Borrowed rates are illustrative projections only, not dual-branch GPU benchmarks.)*

## 4. Live Bitcoin Core 31.1 Regtest & `libbitcoinconsensus` Validation

Compiled and executed two real shared-verifier dual-pool configurations (smoke limits `(58, 59*7)`) on isolated stock Bitcoin Core `/Satoshi:31.1.0/` and `qsb_verify`, using **8 completely fresh disjoint pools (600 distinct commitments; zero multi-disclosure from any pool)**:

| Config | Branch | Ops / Script Bytes | Witness Items / vSize | Search Trials (s) | `qsb_verify` & Core Mempool | Negative Controls | Txid |
|---|---|---:|---:|---:|---|---|---|
| `symmetric_74_74_h8_c6` | `settle` (`OP_IF`) | `201` / `3,472` | `48` / `1,476` vB | `55,003` (`0.179 s`) | Pass (`arr=2/2`, fee `2,500`) | Selector flip + payout mutation rejected | `17d11d19...26fc5067` |
| `symmetric_74_74_h8_c6` | `refund` (`OP_ELSE`) | `201` / `3,472` | `48` / `1,475` vB | `87,009` (`0.302 s`) | Pass (`arr=2/2`, fee `2,500`) | Selector flip + payout mut + CLTV (`non-final` at `h=113`) rejected | `14a4f855...be50b9a7` |
| `asymmetric_op0_85_67_h8_c5` | `settle` (`OP_IF`) | `201` / `3,569` | `47` / `1,492` vB | `15,674` (`0.049 s`) | Pass (`arr=6/6`, fee `2,500`) | Selector flip + payout mutation rejected | `357b94a1...160672fb` |
| `asymmetric_op0_85_67_h8_c5` | `refund` (`OP_ELSE`, 18B `OP_0`) | `201` / `3,569` | `47` / `1,492` vB | `149,580` (`0.434 s`) | Pass (`arr=6/6`, fee `2,500`) | Selector flip + payout mut + CLTV (`non-final` at `h=122`) rejected | `24c6df61...c871a14` |

## 5. Security Boundaries & Open Problems (No Claim of Solved Trustless Refund)

1. **Cross-branch isolation under shared `OP_CODESEPARATOR` suffixes**: Positions `1..h-1` share the same BIP 143 `scriptCode` suffix across both branches while position `0` hashes the full dual-pool script. Because `Pool_S` and `Pool_R` are disjoint HASH160 commitment sets (`C_S ∩ C_R = ∅`), openings and tags revealed on `Pool_R` cannot open any slot in `Pool_S` (empirically verified via selector-flip consensus rejections).
2. **Public script exposure**: Sharing the funding P2WSH script before funding reveals both public commitment lists (`C_S`, `C_R`), permitting precomputation of challenge digests once a witness is disclosed; however, disclosing a `Pool_R` witness leaks **zero secret openings or tags** from `Pool_S`.
3. **What remains unsolved for trustless DLC refund**: Shared verification machinery eliminates the **Script 201-opcode / 3,600-byte feasibility bottleneck** for two independent PQSB branches, **not** the covenant/custody problem. Without Bitcoin covenants (`OP_CTV` / `OP_CAT`) or threshold/verifiably-encrypted PQSB signing, whoever holds `Pool_R`'s secret openings after `expiry` can spend to arbitrary outputs unless the refund transaction is pre-signed at funding and `Pool_R`'s unused secrets are provably erased (which starts `Pool_R`'s exposure window at funding, requiring a long-horizon security budget for `Pool_R`).
