# PQ-05: versioned settlement proof runtime

## Decision

Keep the existing Nova path and add a common execution layer that can accept new prover/verifier backends. WARP is the first target for research into hash-based accumulation; Arc follows. WHIR provides a candidate commitment and final-proof component. A pinned Spartan-WHIR runner now proves the actual Nova v2 transcript and accounting relation for initial batches of one, two, and four rows. Signature and nullifier validation retains the existing external native boundary.

## Measured relation proofs

These runs used an Intel Xeon Platinum 8573C host with nine visible CPUs. The runner unrolls each batch from count and sums zero, hashes every complete 600-byte signed-row transcript, links the tagged SHA-256 chain in order, enforces the native amount bounds, and binds the final state to the exact 276-byte journal. The verifier receives byte-valued public field elements, which preserve each native digest and integer without reduction into the 31-bit KoalaBear field.

| Rows | Constraints | Witness variables | Prove seconds | Verify seconds | Proof bytes | Peak RSS bytes |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 662,747 | 648,473 | 0.759 | 0.220 | 485,287 | 483,819,520 |
| 2 | 1,105,454 | 1,081,922 | 23.445 | 0.691 | 603,291 | 873,562,112 |
| 4 | 1,990,868 | 1,948,820 | 17.815 | 1.245 | 604,379 | 1,274,380,288 |

Each case produced a verified proof and then verified its serialized proof and key. A separate replay rebuilt the key from the circuit, matched its independently retained hash, and verified the saved proof. Verifier keys contain the sparse matrices and occupy 73,056,413 / 121,845,993 / 219,425,273 bytes. The repository retains the proofs and key hashes; replay regenerates the large keys.

Both eight-row attempts ended with signal 9 during setup. The first ran while compilation was active and reached 2,304,311,296 bytes of child peak RSS in 25.006 seconds. A retry after workspace builds stopped reached 1,998,151,680 bytes in 23.124 seconds. Both used a 3 GiB address-space cap and a 600-second deadline; neither timed out. Their receipts preserve `proof_verified=false`. The recorded exits do not identify the cause of the kills. The eight-row circuit contains 3,761,696 constraints and 3,682,616 witness variables, and its R1CS checks passed before setup. See [the measurements and artifacts](../research/pq_proof_runtime/results/nova-v2/).

Timing consists of one diagnostic sample per case. Upstream's recommended 20-variable WHIR schedule uses two grinding bits; the larger measured shapes use a 22-bit setting. The timings therefore include different grinding work. GPU execution, a 5080 memory measurement, and ten complete settlement batches per second remain unmeasured.

## Executable components

`crates/shz-proof-runtime` contains `Manifest`, `BatchPin`, `ResourceLimits`, `NativeRuntime`, `Checkpoint`, `NovaExport`, and explicit backend status records. Witness digests and full 276-byte journal values arrive from the application's accepted signing plan. `NativeRuntime` accepts the independently retained manifest digest before doing work. Its verifier reuses `shz-nova-bitvm::verify_batch_bytes` directly.

Manifest validation requires a continuous nullifier-root sequence, unique batch IDs, monotonic epoch/height, canonical journals, bounded job counts, and a worker reservation within the configured memory budget. The scheduler groups already signed leaf batches into deterministic worker waves. Applications execute each leaf against the original signatures and transaction. It never repartitions a signed batch.

The reservation is supplied by the operator and is checked arithmetically. It is not a memory measurement or OS sandbox. The included benchmark executes native work sequentially and records hardware measurements only when they exist.

Every state advance occurs after witness hashing, canonical decoding, native verification, and exact journal comparison. A failed leaf leaves the checkpoint unchanged. On restart, the runtime reconstructs all completed receipts from their witnesses and compares the resulting chain digest with the checkpoint. Receipt files cannot promote a backend, manufacture a verified proof, skip a leaf, or change its journal. A caller seeking rollback detection must keep its latest accepted checkpoint digest in a trusted store.

`NovaExport` regenerates the existing 600-byte signed-row transcripts and eight-field expectation structure. Its external-verification flag remains set. The Python Nova adapter requires retained file and executable pins before invoking the external verifier. It verifies the existing transcript/accounting relation and preserves the native-versus-circuit boundary documented by `shz-nova-bitvm`.

## Statement compatibility

The existing leaf accepts at most 32 rows. `64/256/1024/4096` in the runtime workload means total rows across 2/8/32/128 leaves. No existing constant or circuit dimension changes. Each leaf carries one exact `LNMJNL01` journal. The native source's existing domain and P2TR constraints remain part of that relation.

The orchestration deployment ID is an additional manifest pin; it is not a change to the existing circuit's domain. Moving to a new network domain requires a new relation and verifier-key qualification. Likewise, a new signature algorithm requires proof constraints that enforce its verification, or a documented external verification boundary.

## Backend acceptance

| Backend | Executed scope | Runtime acceptance |
|---|---|---|
| Native replay | Complete existing native settlement checks | Native receipts with proof flags false |
| Nova v2 | Exact transcript export; external bundle verifier adapter | Caller-pinned external verifier and expectations required |
| Spartan-WHIR | Actual Nova v2 initial-batch relation proofs for 1/2/4 rows; separate arithmetic workload | Experimental runner with external native boundary |
| WARP | Research/source register | Unavailable error for settlement requests |
| Arc | Research/source register | Unavailable error for settlement requests |
| Stwo / Plonky3 | Source pins | Unavailable error for settlement requests |

No implemented backend creates a recursively aggregated SHZ settlement proof in this change. A parent proof must check child proofs and cover the signed jobs in order before this gate can change. The receipt chain is retained for job integrity and replay.

### Circuit checks and scope

The independently written SHA-256 R1CS uses Boolean inputs, constrained XOR/choice/majority gates, and 16-bit addition columns. Each column's integer range stays below the KoalaBear modulus. The circuit checks all four 51-bit row amounts, the 51-bit payout and collateral sums, and the 56-bit cumulative totals. Its public journal fixes the epoch and row count; the initial chain binds that epoch and the journal's SHA-256. Every later chain uses the preceding constrained digest.

Positive tests compare SHA-256 with the standard hash implementation across padding boundaries and validate changed valid witnesses against the same circuit matrix. Independent negative fixtures rebuild the transcript hash, journal hash, and chain after introducing an oversized component, payout overflow, collateral overflow, or a 64-bit wrap attempt. They still fail the arithmetic constraints. A reordered two-row witness passes after updating the accepted final chain and fails while retaining the original final-chain pin. Actual proofs also reject altered public journal bytes, digests, chain values, payout totals, and witness commitments.

The native verifier continues to enforce signature validity, Merkle and nullifier relations, transaction construction, and the wider settlement rules. The proof includes signature bytes in each hashed transcript; signature verification remains external. This runner supplies a semantic port of the existing Nova transcript/accounting relation with a byte-based public interface. Its proof format and keys are specific to Spartan-WHIR.

## Source findings and qualification

[WARP](https://eprint.iacr.org/2025/753) gives hash-based accumulation with linear prover time and logarithmic verifier time. [Arc](https://eprint.iacr.org/2024/1731) accumulates Reed–Solomon proximity claims with unbounded depth. [WHIR](https://eprint.iacr.org/2024/1586) supplies a proximity protocol that can support polynomial commitments. These statements describe protocol results under their stated models and do not determine a finite SHZ work factor.

The checked WARP author page links its paper. A third-party README links an Arc implementation at `beekayg15/arc_accumulation`; that link failed web retrieval and git cloning on 2026-12-04. This records the access result without assuming that no implementation exists elsewhere.

Spartan-WHIR is pinned to [`14d6da4211eda59e65cfd0af5e2dcd89d523edc3`](https://github.com/ethereum/spartan-whir/tree/14d6da4211eda59e65cfd0af5e2dcd89d523edc3). Its [security configuration](https://github.com/ethereum/spartan-whir/blob/14d6da4211eda59e65cfd0af5e2dcd89d523edc3/src/security.rs) caps classical security at 123 bits because of its KoalaBear Poseidon digest. The experiment requests 116 bits using the Johnson-bound configuration. It establishes no numeric quantum security target. Its licensing also requires review before deployment because the checked package omits a license field and the checkout contains no license file.

The upstream `leanvm_m0` qualification suite returned two passes and three failures at the pinned commit. The failures concern checked-in deterministic proof/trace fixtures and an expected rejection message; fresh proof verification passed in those failing tests. The full outcomes remain in [the qualification receipt](../research/pq_proof_runtime/results/upstream-qualification.json). Production qualification remains blocked by these failures and the open license review.

See [the runnable benchmark instructions](../research/pq_proof_runtime/README.md) and [the source register](../research/pq_proof_runtime/sources.json). The 5080's 16 GiB target, ten settlement batches per second, a qualified recursive final proof, and Bitcoin dispute costs remain separate implementation and measurement gates.
