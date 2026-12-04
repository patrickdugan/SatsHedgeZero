# shz-hdc

PQ-04 hashlocked DLC research crate. It binds a compressed inverse-contract payout schedule to a pinned PQ oracle committee and independent 3-of-5 hash openings. A bounded P2WSH compiler supports four CET branches plus a pre-signed CLTV refund.

`HdcSchedule` validates the contract and committee. `HdcPlan` freezes the complete commitment matrix. Both parties can sign every immutable template before funding; `HdcSession` subsequently prepares a CET from a verified oracle certificate and matching openings, or prepares the refund at expiry. `PreparedSpend::finalize` verifies the saved BIP-143 ECDSA signatures and serializes the transaction.

The funding signatures remain classical ECDSA. The executable scripts, tests, research limits, and measured regtest results are documented in [SHZ_PQ_04_HDC.md](../../docs/SHZ_PQ_04_HDC.md).

```bash
cargo test --locked -p shz-hdc
cargo build --locked -p shz-hdc --example regtest_fixture
python3 research/pq_hdc/regtest.py --bitcoind /tmp/bitcoin-31.1/bin/bitcoind
```
