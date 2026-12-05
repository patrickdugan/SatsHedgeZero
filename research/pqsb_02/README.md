# LIGHTNINGER-PQSB-02

This branch connects the UTXORef accounting verifier to an opt-in SegWit PQSB reserve withdrawal. It uses a real Bitcoin Core consensus verifier and a stock private regtest node. The application signs once after settlement has selected one outcome. Existing venue, LDK and DLC entry points retain their current authorization. [PQSB-01 base](https://github.com/patrickdugan/SatsHedgeZero/pull/48) · [Pinned upstream](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb)

## Authorization and custody

`shz-utxoref::authorization` gives the receiver an explicit algorithm and capability interface. It supports BIP340 and low-S DER ECDSA over an independently derived digest. The application-level hybrid verifier requires both configured signatures. Future native verification can implement the same interface. The experimental feature `pqsb-regtest` adds SegWit PQSB artifact verification, a legacy verification-only entry point marked nonstandard, and the reserve manager adapter. The SegWit worker requires the regtest genesis and a local node with networking disabled. The fixture uses the upstream level-64 profile. The domain, layout, bounded solver latency, transaction binding and fixed-parent child fee option are explicit. Only the profile's single one-time key spends the reserve on Bitcoin.

1. Provision independently generated full commitment pools and their P2WSH scripts, then enroll an exact confirmed UTXO. The registry records scheme, parameter set, pool, funding outpoint, script, value and deployment. It rejects substitute scripts, duplicate outpoints and duplicate pools.
2. Verify the independently pinned UTXORef snapshot. Its native flow computes payouts, residual balances and the next accounting root. A synthetic inverse BTC/USD position uses the existing payoff arithmetic to generate the real accounting obligation. Freeze a one-input Bitcoin template with the authorized payout, independently provisioned rollover script, exact amounts, fee, sequence and lock height.
3. Verify a proof adapter receipt and three independent approvals over the exact settlement digest. The regtest fixture uses a public Schnorr test key to authenticate a synthetic proof fixture. Negotiate exposure before sending a witness to anybody. The executable verification uses no Nova, STARK or Groth16 prover.
4. Persist the selected statement locally and claim the one-time key in a separately retained fence before the first solver invocation. Reuse PQSB-01's OS-random nonce search and Script, relay and arrangement-count checks. The only permitted unsigned change is an appended zero-value `OP_RETURN PUSH32` with the nonce. Ordinary output replacement and fee mutation are rejected. The Rust verifier independently checks the complete canonical artifact and the pinned Script backend. The local verifier processes are inside the trusted custody boundary.
5. Persist and seal complete bytes before release, and record the first audience before returning the witness. Broadcast and reconcile both the payout and the successor UTXO. A reorg clears confirmation status while retaining the claim and first audience. Restart and rebroadcast use exactly the cached bytes. A fresh successor cannot reuse any commitment from its predecessor in the fixture.

The prototype runs the local wallet and independent SQLite fence on the same physical workstation. The fence must be retained outside wallet and key backup rollback. Its loss leaves the operator unable to distinguish an unused key from one that signed or disclosed an artifact. A recovered signer must freeze that pool. Restoring both stores from the same old point, copying the raw seed to an alternate signer, or operator override can defeat the fence. If a signer dies before it caches a complete artifact, new signing remains blocked. If it dies after caching, the existing bytes can finish sealing without another search. An interrupted enrollment across the independent records can require operator recovery before availability resumes.

The benchmark receipt covers actual UTXORef PnL, source funding, a 1,147-vB transaction with a 10,000-sat payout and a 2,500-sat fee, successor enrollment of 87,500 sats, and exact reconciliation across an invalidated block and new confirmation. It also checks a classical P2WPKH withdrawal through the same regtest node and verifies the archived nonstandard legacy transaction offline with the hybrid Rust policy. Synthetic interruption and competing-attempt tests run alongside it. [Private regtest receipt](receipts/regtest-wsl.json)

## DLC and Lightning

| Route | Model decision | Bitcoin entitlement |
| --- | --- | --- |
| Cooperative settlement | A final event and bilateral consent authorize a fresh signing attempt for the current state before expiry. | Existing settlement remains in place until the new artifact is validated and handed to the broadcaster. |
| Liquidation | Require a verified liquidation signal, final oracle evidence and bilateral approval for this PQSB route. | An adversarial or offline signer still requires the existing independent liquidation path. |
| Unilateral withdrawal | Require an independently valid existing exit and its final oracle evidence. | The parent reserve key and solver are outside the unilateral path. |
| Refund | At or beyond refund height, require an independently enforceable refund. | The PQSB reserve output has no built-in CLTV or covenant refund. |
| Channel closure | Bilateral state can produce an on-demand reserve withdrawal. Otherwise require an independently valid existing exit. | Current classical channel funding, revocation and on-chain exits keep their existing security assumptions. |
| Expired or obsolete states | Expiry blocks new cooperative reserve authorization. Advancing a revision requires a verified successor exit and old requests fail. | A previously released witness stays valid under its Bitcoin rules. Off-chain revision numbers cannot revoke it. |

Sharing a fully signed transaction discloses the openings before broadcast. A pre-signed CET given to a counterparty can be exposed for months. Releasing several alternative CETs under one pool increases the union of disclosed openings and tags. A different pool for every alternative blocks pooling of openings, but one independently funded output per choice fragments and locks capital. Placing all alternatives into one Bitcoin lock requires an exclusive branch selector, practical script budgets and a revocation mechanism. Standard SegWit profiles already consume 201 counted operations. A simple hash condition needs a re-parameterized script and a new extraction argument. Proof-mediated execution needs a Bitcoin-enforced binding and a live challenge and exit mechanism. A proof receipt checked only by the signer supplies no unilateral entitlement. [PQSB-01 custody design](../pqsb_01/custody_design.md) · [Existing LDK adapter](../../crates/shz-ldk/src/adapter.rs)

## Committee and proof boundaries

The committee verifies three to five distinct SLH-DSA-SHAKE-128f signatures over a receiver-pinned deployment, epoch, roster fingerprint, member slot and frozen statement digest. A three-signer certificate adds 51,267 bytes including slot bytes. Under independently available operators with availability `a`, 3-of-5 availability is `10a³(1−a)² + 5a⁴(1−a) + a⁵`. Shared operators, infrastructure, key recovery and deployment governance invalidate that independence model. Two 3-of-5 quorums need share only one signer. A custodian isolated from those role IDs can refuse a spend, or bypass advisory approvals if it controls raw key material. The one-use fence prevents a second authorization only within custody. Bitcoin sees one PQSB key and no committee signatures. A genuine threshold design needs distributed generation, private search and coordinated partial disclosure, abort-resilient commitments, a proof against adaptive corruptions, and a matching Bitcoin verifier. Bonded FROST is curve-based and remains a separate control path.

The statement binds chain and deployment, prior ledger root and verified snapshot, next ledger root, contract, oracle event and resolved price, exact unsigned template, source and successor pools, destination script, amounts, fee and timelock policy. The nonce changes the final Bitcoin txid. `shz-nova-bitvm::pqsb_binding` therefore binds the *final* txid and companion statement digest after artifact verification while preserving the existing 304-byte v0 statement codec. It computes candidate digest limbs for a future circuit. An existing v0 proof cannot attest a new companion public input. Separately qualify the oracle, economic relation, proof-system soundness, dispute liveness and Bitcoin enforcement. The synthetic proof verifier only demonstrates exact binding. [Existing BitVM3 bridge](../../crates/shz-nova-bitvm/src/bitvm3.rs) · [Existing claim graph](../../docs/SHZ_DLC_BATCHER.md)

Lean 4.19.0 checks a finite-state abstraction of the independent claim, immutable cached artifact, disclosure and confirmation. The theorems cover a single distinct artifact, conserved payments, exact replay, reorg fencing and external unilateral exits under their stated prerequisites. It assumes truthful verification, a faithfully serialized transition and persistent fence state. It proves neither Bitcoin Script equivalence nor a quantum-query reduction. Those obligations and nonce-sampling assumptions are tracked in the PQSB-01 formal review. [Lean model](formal/Reserve.lean) · [PQSB formal review](../pqsb_01/formal_review.md)

## Reproduce

```sh
git clone https://github.com/EspressoSystems/PQSB.git /tmp/pqsb
git -C /tmp/pqsb checkout --detach 944bc932151ea61bfd4774b6855a36a2b96b62bb
cargo build --locked --release --manifest-path /tmp/pqsb/pqai-btc-everything/implementation-app/verifier/Cargo.toml
cargo test --locked --release -p shz-utxoref -p shz-nova-bitvm --features pqsb-regtest
cargo build --locked --release -p shz-nova-bitvm --features pqsb-regtest --example pqsb_reserve_lab
python3 -m unittest discover -s research/pqsb_02 -p 'test_*.py' -v
python3 research/pqsb_02/regtest.py --source /tmp/pqsb \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier /tmp/pqsb/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify \
  --lab target/release/examples/pqsb_reserve_lab --receipt /tmp/pqsb-regtest.json
python3 research/pqsb_02/capital.py --receipt /tmp/pqsb-capital.json
lean research/pqsb_02/formal/Reserve.lean
```

The [capital analysis](CAPITAL.md) models the funded-reserve and fee bounds. The [hardware runbook](HARDWARE.md) covers the deferred CUDA and Metal suite. The [paper text](PAPER_PROPOSAL.md) is a proposed Lightninger paper update.
