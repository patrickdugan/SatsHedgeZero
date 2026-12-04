# SIG-06 Current-consensus custody

Fireblocks PQB and StarkWare QSB use bare Bitcoin scripts with one-time hash authorization and transaction-bound search. Both require a separate qualification of consensus, relay policy, and operational funding. The full public spends passed offline Script verification. The stock-regtest result used a synthetic vault and local mining. All search measurements used unfunded templates.

## Source pins and security boundaries

| Construction | Pinned primary source | Assumptions that matter for Lightninger |
| --- | --- | --- |
| Fireblocks PQB v1 | Source `e99da3d2ed5d7e248bfdadb6f935ca837214572d`. Paper SHA-256 `986cc43d895085153f8bd47d0887ed93ed94c18402a9b2d64e44dd46f4170399`. [Source and paper](https://github.com/fireblocks-labs/pqb/tree/e99da3d2ed5d7e248bfdadb6f935ca837214572d/whitepaper) | A private menu, one-time hash preimages, and an ECDSA co-signature. The paper’s `2^128.108` classical digest work and `2^64.054` Grover-query model concern its single-exposure hash-based profile under the stated assumptions. State rollback, key leakage, a second witness, and network access during the vulnerable publication window affect those assumptions. |
| StarkWare QSB | Source `b22f81c093488d09b9cd59c171c79b6c40812cf1`. Paper SHA-256 `37bcec4564e4950967803b7482e28614de4acbfbacd5e6de4ad0341b13fac6ba`. [Source and paper](https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions/tree/b22f81c093488d09b9cd59c171c79b6c40812cf1/paper) | A hash-to-DER predicate binds the transaction and two subset rounds; released hash preimages authorize the selected indices. Historical sizes and search parameters depend on the exact transaction profile. |
| Binohash | Paper SHA-256 `1be2b63034a86db1f9f4a35c7963248d307583723079ff25284a9fc4affee94a`. [Original paper](https://robinlinus.com/binohash.pdf) | Legacy signature deletion gives restricted transaction introspection. The original size-based pinning instantiation has an elliptic-curve assumption about attaining small signature components. A hash-based pinning construction and one-time authorization are separate obligations. The Binohash-derived PQB and QSB profiles are the concrete spends measured here. |

## Archived Script verification and stock regtest

The interpreter shipped with Fireblocks is linked against Core revision `4519933391dd23dbf1a4eceec6dd53d2e9e71cc3`. The driver checks the public transaction IDs and reconstructs every previous output from the pinned raw funding transactions before calling `VerifyScript` for every input. Each custody input separately failed with standard Script flags. A one-sat payout change, destination change, locktime change, sequence change and funding-outpoint substitution each failed under consensus flags. These checks exercise the concrete witnesses. The security estimates come from the papers’ search models. [Regtest and archive receipt](receipts/current-custody-regtest-linux.json)

| Archived spend | Locking script bytes | Legacy unlocking script bytes | Total transaction vB | Original fee sats |
| --- | ---: | ---: | ---: | ---: |
| PQB | 4,696 | 1,424 | 1,508 | 4,743 |
| QSB | 9,923 | 1,168 | 1,321 | 5,179 |

The QSB transaction also has an ordinary SegWit input. The listed unlocking bytes belong only to its bare custody input. The unmodified Core 31.1 release archive used in the local fixture has SHA-256 `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e`. With strict relay enabled, the node refused both synthetic funding transactions with `scriptpubkey` and both spends with `bad-txns-nonstandard-inputs`. Local `generateblock` confirmed a 4,817-vB funding transaction at a 24,510-sat synthetic fee and a 1,510-vB rehearsal spend at a 5,000-sat synthetic fee. The rehearsal elides the puzzle predicate while keeping transaction signing and the hash authorization paths. Full-puzzle funding also confirmed. Its unsolved spend failed the DER consensus check. Changing the rehearsal’s fee under the old witness failed block validation.

The separate upstream regression verified 24 frozen script rows with the linked interpreter. The published miner-policy matcher passed nine offline tests with one skip. It recognizes narrow script templates and leaves consensus verification to the node. The pinned QSB Python gate verified its test’s HORS and ECDSA operations with the puzzle relaxed and refused the replayed first-round data. The network-disabled fixture used synthetic funds. [Published miner-policy matcher](https://github.com/fireblocks-labs/pqb/tree/e99da3d2ed5d7e248bfdadb6f935ca837214572d/integrations/mara)

## Measured preparation throughput

The unmodified CUDA binary matched the published source and executable hashes and passed both known-answer round checks. Each stage ran for about ten seconds on the local RTX 5080 Laptop GPU with driver 577.05. The CPU column measures the same Fireblocks kernels built with `QG_EMU`, one local process. Both columns include setup and represent one run per stage. The driver returned sampled device-wide GPU memory. It peaked at 15,879 MiB against baseline samples of 14,518–14,646 MiB. A process-local VRAM high-water mark was unavailable. Process RSS peaked at 91.4 MiB for CUDA and 133.2 MiB for CPU emulation. [Fireblocks kernel receipt](receipts/current-custody-grind-linux.json)

| Fireblocks stage | RTX 5080 million hash trials/s | CPU emulation million hash trials/s |
| --- | ---: | ---: |
| Pinning | 551.16 | 12.35 |
| First digest round | 317.41 | 14.91 |
| Second digest round | 217.01 | 8.38 |

The short kernel runs found gate hits and the CPU checked samples against the canonical evaluator. They produced zero complete puzzle solutions. The handover models roughly `2^47.198` total hash trials. Dividing that count by the fastest and slowest whole-process CUDA samples gives an illustrative 81–207 serial GPU hours under those rates. This range is a throughput calculation. The actual search has per-stage variance, finite digest-round spaces, and possible repinning. Use an independently measured device power profile and an agreed electricity rate to convert compute time to cost. Spending fees, historical miner acceptance, and compute are separate quantities. [Fireblocks cost model](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/whitepaper/whitepaper.tex)

The QSB Config A CPU runner with `coincurve` recorded 8,860 pinning candidates per second, then 40.1 and 35.0 complete digest-round candidates per second. Those are candidate rates from its Python driver. The Fireblocks numbers above count individual hash trials across a menu and use compiled kernels. [QSB CPU receipt](receipts/current-custody-qsb-cpu-linux.json)

## Reserve and exit decision

- **Infrequently spent reserves.** Treat the scheme as an experiment under current consensus. Authorizing one fixed withdrawal with long lead time is the strongest fit. Funding requires a compatible miner. Reserve records need one script per deposit, a pinned fee and exact unsigned transaction, a rollback-resistant record of the first witness publication, and the ability to retain the exact signed bytes for rebroadcast. The archived Script check and local block assembly establish acceptance under the observed rules. They provide no service-level guarantee from a miner.
- **Emergency collateral migration.** The initial funding transaction uses the underlying UTXO’s existing authorization. Any planned migration needs enough lead time to complete that transition and independently verify the new output and miner handling. Pending funds and preauthorization should be accounted for as encumbered while the exact transaction is being prepared.
- **Preauthorized settlements.** An exact transaction can be prepared in advance when its outpoint, amounts, destinations and fee are already known. Any economic change calls for a new search before the one permitted release. If the witness is already exposed, rebroadcast the exact bytes after interference or reorganization. The published base profile has no supported RBF or CPFP path. [Fireblocks limitations](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/whitepaper/whitepaper.tex#L1455-L1491)
- **Time-critical unilateral DLC exits.** This profile remains unqualified. A DLC may need to choose a payout, compete before a refund height, and adapt fees on short notice. A one-time vault’s preauthorization fits one exact transaction and its miner route. Independent timing and one-time-key analysis would be needed for several mutually exclusive prepared exits before the scheme could substitute for a force-close path.

## Local reproduction

Use a clean checkout at the Fireblocks pin, an unmodified Core 31.1 binary, and Python with the pinned Fireblocks requirements. The first command checks archived inputs offline and uses an isolated, network-disabled regtest for synthetic funding.

```sh
python research/shz_pq_signatures/custody_regtest.py \
  /path/to/bitcoin-31.1/bin/bitcoind /path/to/pinned-pqb /tmp/shz-custody-regtest.json
g++ -O3 -std=c++17 -DQG_EMU -x c++ /path/to/pinned-pqb/grinder/grind.cu -o /tmp/shz-grind-cpu
python research/shz_pq_signatures/custody_grind_benchmark.py \
  /path/to/pinned-pqb /tmp/shz-custody-grind.json --cpu /tmp/shz-grind-cpu --cuda --seconds 10
```

Omit `--cuda` for a CPU-only run. The [Colab notebook](custody_colab.ipynb) reproduces the CPU test and can opt into an already allocated CUDA device. Its inputs are synthetic and unfunded. M4 Metal and RTX 3050 measurements remain unqualified.

The unified `benchmark.py` accepts `--custody-core` and `--custody-source` for the stock-node custody check and `--channel-core` and `--channel-fixture` for the separate patched-node channel check. A combined CPU smoke run completed the BIP340 and four SLH-DSA profiles with one sample apiece, confirmed the six channel spends, and reproduced both archived custody checks and the stock-regtest rehearsal. [Combined smoke receipt](receipts/current-custody-unified-smoke-linux.json)
