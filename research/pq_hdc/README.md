# PQ-04 Bitcoin regtest harness

`regtest.py` creates an isolated Bitcoin Core 31.1 chain and asks the Rust `regtest_fixture` example to supply transactions. The fixture signs every CET and refund before it seals its funding ceremony and drops its funding signing keys. Subsequent completion uses saved signatures and authenticated oracle openings.

The harness confirms every compiled CET branch, another 3-of-5 signer subset, the full 5-of-5 set, and the pre-signed refund. It submits altered witnesses and a redirected payout directly to Core, which exercises consensus rules independently of the Rust admission checks. Early maturity, early refund, and replay attempts are also recorded.

```bash
cargo build --locked -p shz-hdc --example regtest_fixture
python3 research/pq_hdc/regtest.py \
  --bitcoind /tmp/bitcoin-31.1/bin/bitcoind \
  --fixture-binary target/debug/examples/regtest_fixture \
  --output evidence/pq04_regtest.json
```

The [implementation report](../../docs/SHZ_PQ_04_HDC.md) records the Core archive checksum, contract assumptions, and remaining production gates. `known_test_keys: true` identifies the fixture. All its coins are generated on the temporary regtest chain.
