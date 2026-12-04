# SHZ-ARC-01 CPU evidence

The A6/R4 clearing exports at drill positions 0 and 1 were byte-identical. The R1CS SHA-256 is `517f0bee3edb85778e565cd4c6fed5d3c59c58ff25b23f8d54f8843c486753c8`. The Nova baseline matched the archived 304-byte statement SHA-256 `107cf27634e87a4ffe8c97abc38277f7405272737ef93cbac8b4fed21fa755a7`, compression verifier key SHA-256 `e314976c5d20bca0735782d216d2431e43cc8dec40ea48dedcb38dbd5467b1e5`, and proof size of 13,112 bytes. The independently exported terminal MNR-05 step has 950,671 constraints and a different relation and statement. The proof and statement for the two-batch Nova baseline are checked in.

## Matched CPU runs

The following are single measurements on Windows with 20 logical CPUs and four Rayon threads per reported process. Other qualification experiments ran on the same host. Prove and verify columns include process startup, workload generation, I/O, and any negative controls in the prover command. They are elapsed times for these trials. The JSON includes internal stage timings and observed memory. WARP rows above two batches report proof bytes for the entire retained, witness-disclosing tree.

| Workload | Batches | Backend | Prove wall s | Verify wall s | Prover peak MiB | Proof bytes |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Drill | 2 | Nova | 109.13 | 17.85 | 1,142.1 | 13,112 |
| Drill | 2 | WARP | 11.36 | 4.91 | 1,302.1 | 14,059,456 |
| Bounded cycle | 16 | Nova | 125.40 | 17.71 | 1,142.1 | 13,112 |
| Bounded cycle | 16 | WARP tree | 218.73 | 67.21 | 2,617.1 | 212,082,120 |
| Bounded cycle | 64 | Nova | 166.78 | 18.76 | 1,145.8 | 13,112 |
| Random walk | 16 | Nova | 118.41 | 18.58 | 1,149.3 | 13,112 |
| Random walk | 16 | WARP tree | 246.89 | 70.22 | 2,614.5 | 212,082,120 |

The 16-batch WARP cycle had eight leaves, seven merges and three merge levels. Merge computation took 67.16 s in aggregate, with setup, persistence and terminal verification measured separately. The root file was about 14.2 MB and every node is required in the current verifier. It retains 114,627,936 bytes of raw witness material per accumulator during WARP operations, excluding allocator and container overhead. The two-batch WARP opening itself was 13,964,672 bytes. The verifier driven by the independently generated public claim verified the persisted two-batch WARP proof in 2.93 seconds, including shape reconstruction and I/O.

The 16-batch random-walk transport archive kept one terminal opening and reduced the bundle from 212,082,120 to 16,576,712 bytes with the identical root proof SHA-256. In a fresh process, public-claim verification of that bundle took 3.15 seconds, including shape reconstruction and I/O. The archive builder also checked the full tree, which took 36.49 seconds in the same cached-index implementation. The root witness is still disclosed and a verifier still processes every authenticated reduction.

The same 119 WARP challenge positions require 1,444 sibling digests in a binary multiproof compared with 2,380 independent siblings. That is 29,952 bytes of potential savings for this commitment and challenge set, or 39.3% of the standalone sibling bytes. The estimate comes from the actual indices. The verifier uses independent authentication paths.

The four-batch interruption trial terminated after saving one leaf, then resumed with two workers. It reused the saved leaf and reproduced the uninterrupted root proof hash. A separate process reverified the resulting tree and rejected swapped child files. The [first hosted CPU run](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47316056540) completed successfully and produced downloadable proof evidence.

## Conditional collateral example

Repeatedly serving 16-batch epoch jobs at the single-trial prove-plus-verify times would imply about 0.112 batches/s for Nova and 0.056 batches/s for the WARP tree. This assumes serial proving and verification, independent jobs and no pipeline overlap. With a hypothetical arrival rate of 0.1 batches/s and 100,000 sats reserved per unfinalized batch, that WARP service rate would add about 15.9 million sats of reserve demand per hour in the fluid backlog model. These are scenario assumptions, not a measured stable rate, a measured reserve, or a proposed Lightninger collateral setting. Compare actual sustained admitted/finalized rates before using the model for capital policy.

## Limits of the comparison

The two-batch WARP result is faster than the cold-start Nova compression path on this host and produces a witness-disclosing artifact roughly three orders of magnitude larger. The measured 16-batch full WARP tree is slower than Nova and its verification and artifact size grow with the tree. These timings do not settle the amortized performance question for a compact recursion circuit, alternative WARP codes or Arc. The WARP runtime currently bounds its full-opening tree to 64 batches. Arc, WHIR full recursion and conventional STARKs lack matching terminal clearing proofs. BitVM vsize and fees, GPU acceleration and VRAM scaling have no verified measurements in these receipts.
