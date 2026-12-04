# SHZ-ARC-01 CPU evidence

The A6/R4 clearing exports at drill positions 0 and 1 were byte-identical. The R1CS SHA-256 is `517f0bee3edb85778e565cd4c6fed5d3c59c58ff25b23f8d54f8843c486753c8`. The Nova baseline matched the archived 304-byte statement SHA-256 `107cf27634e87a4ffe8c97abc38277f7405272737ef93cbac8b4fed21fa755a7`, compression verifier key SHA-256 `e314976c5d20bca0735782d216d2431e43cc8dec40ea48dedcb38dbd5467b1e5`, and proof size of 13,112 bytes. All three MNR-05 folds exported to the same 950,671-constraint matrix with SHA-256 `bb590be30839d5aed2f8e186a8ad8356a9aff1376efee05f6b10b9c3d97c65e6`. Their consecutive nullifier roots matched at both boundaries. The Nova baseline proof and its statement are checked in.

## Matched CPU runs

The following are single measurements on Windows with 20 logical CPUs. The 4,096-batch trial used eight Rayon threads per process. The other rows used four. Other qualification experiments ran on the same host. Prove and verify columns include process startup, workload generation, I/O, and any negative controls in the prover command. They are elapsed times for these trials. The JSON includes internal stage timings and observed memory. WARP rows above two batches report proof bytes for the entire retained, witness-disclosing tree.

| Workload | Batches | Backend | Prove wall s | Verify wall s | Prover peak MiB | Proof bytes |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Drill | 2 | Nova | 109.13 | 17.85 | 1,142.1 | 13,112 |
| Drill | 2 | WARP | 11.36 | 4.91 | 1,302.1 | 14,059,456 |
| Drill | 2 | Arc | 33.15 | 7.77 | 623.5 | 28,105,568 |
| Bounded cycle | 16 | Nova | 125.40 | 17.71 | 1,142.1 | 13,112 |
| Bounded cycle | 16 | WARP tree | 218.73 | 67.21 | 2,617.1 | 212,082,120 |
| Bounded cycle | 64 | Nova | 166.78 | 18.76 | 1,145.8 | 13,112 |
| Bounded cycle | 64 | WARP tree | 995.08 | 310.82 | 3,134.9 | 891,016,968 |
| Bounded cycle | 256 | Nova | 595.37 | 37.88 | 1,146.3 | 13,112 |
| Bounded cycle | 1,024 | Nova | 1,903.97 | 35.86 | 1,148.1 | 13,112 |
| Bounded cycle | 4,096 | Nova | 4,405.92 | 98.95 | 1,143.2 | 13,112 |
| Random walk | 16 | Nova | 118.41 | 18.58 | 1,149.3 | 13,112 |
| Random walk | 16 | WARP tree | 246.89 | 70.22 | 2,614.5 | 212,082,120 |
| Random walk | 64 | Nova | 180.89 | 22.54 | 1,139.5 | 13,112 |
| Random walk | 64 | WARP tree | 944.79 | 335.89 | 3,122.4 | 891,016,968 |
| Random walk | 256 | Nova | 440.91 | 34.93 | 1,143.5 | 13,112 |
| Random walk | 1,024 | Nova | 1,432.96 | 66.59 | 1,149.0 | 13,112 |

The Nova bounded-cycle runs at 64, 256, 1,024 and 4,096 batches folded 0.975, 0.649, 0.593 and 0.928 batches/s respectively across the middle 80% of observed fold timestamps. The 4,096-batch prover processed 0.930 batches/s over its full process lifetime. Serial proving and independent verification together processed 0.909 batches/s for that one job. The different thread counts and overlapping local work limit comparisons between runs. WARP and Arc unsupported counts are explicit in their bounded-cycle receipts.

The 16-batch WARP cycle had eight leaves, seven merges and three merge levels. Merge computation took 67.16 s in aggregate. The 64-batch cycle had 31 merges taking 311.00 s in aggregate. Setup, persistence and terminal verification are measured separately. It retains 114,627,936 bytes of raw witness material per accumulator during WARP operations, excluding allocator and container overhead. The two-batch WARP opening itself was 13,964,672 bytes. The verifier driven by the independently generated public claim verified the persisted two-batch WARP proof in 2.93 seconds, including shape reconstruction and I/O.

For the random-walk tree, omitting non-root openings lowered the 16-batch transport archive from 212,082,120 to 16,576,712 bytes and the 64-batch archive from 891,016,968 to 25,207,304 bytes. Independent public-claim verification of those archives took 3.15 s and 4.06 s respectively. Every authenticated reduction and the root opening are checked. The same root proof hash verifies in both the full and transport archives. Saving the index once per process also reduces repeated setup. The run with a shared index verified the full 16-batch cycle tree in 36.09 s. Because these runs shared the host with other jobs, treat the timings as single observations.

Nova, WARP and Arc each verified persisted proofs for the public venue journal's adjacent sequences 306 and 307. The independent Arc public verifier took 6.03 seconds for that pair. Separate WARP and Arc proofs from a Testnet4 epoch journal cover batches 1 and 2 and signed payouts of −139 and +139 sats in the second batch. The source and proof digests are in `receipts/`. The journal proofs bind clearing statements using the selected research envelope. Testnet4 settlement transaction validation remains outside these proofs.

The same 119 WARP challenge positions require 1,444 sibling digests in a binary multiproof compared with 2,380 independent siblings. That is 29,952 bytes of potential savings for this commitment and challenge set, or 39.3% of the standalone sibling bytes. The estimate comes from the actual indices. The verifier uses independent authentication paths.

The Nova retained-state probe measured 29,902,568 serialized witness bytes at both 2 and 16 batches, including the primary relaxed witness, secondary relaxed witness and secondary step witness. Each whole recursive state serialized to 29,905,080 bytes. WARP's 114,627,936-byte retained-size estimate includes its tree and codeword caches as well as the folded witness. Arc's two serialized oracle openings total 27,933,216 field bytes before authentication paths and framing.

The four-batch interruption trial terminated after saving one leaf, then resumed with two workers. It reused the saved leaf and reproduced the uninterrupted root proof hash. A separate process reverified the resulting tree and rejected swapped child files. The hosted CPU run for implementation commit `f710a755830ff54a0535ae8284dae953dc85fea8` completed successfully and produced downloadable proof evidence. [Hosted CPU CI](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47324637128)

## Conditional collateral example

Repeatedly serving 16-batch epoch jobs at the single-trial prove-plus-verify times would imply about 0.112 batches/s for Nova and 0.056 batches/s for the WARP tree. This assumes serial proving and verification, independent jobs and no pipeline overlap. With a hypothetical arrival rate of 0.1 batches/s and 100,000 sats reserved per unfinalized batch, that WARP service rate would add about 15.9 million sats of reserve demand per hour in the fluid backlog model. These are scenario assumptions, not a measured stable rate, a measured reserve, or a proposed Lightninger collateral setting. Compare actual sustained admitted/finalized rates before using the model for capital policy.

## Limits of the comparison

The two-batch WARP and Arc results are faster than the cold-start Nova compression path on this host and produce witness-disclosing artifacts roughly three orders of magnitude larger. The measured 16- and 64-batch WARP trees prove more slowly than Nova. Transport verification retains linear transcript data and removes the per-node witness openings. These timings leave the amortized performance question open for a compact recursion circuit, alternative WARP codes and multi-level Arc. The WARP runtime bounds its experimental tree to 64 batches. Arc has a terminal proof for two fresh clearing batches. WHIR full recursion and conventional STARKs lack matching terminal clearing proofs. BitVM vsize and fees, GPU acceleration and VRAM scaling have no verified measurements in these receipts.
