# MVP-02 operator qualification tools

For a quiescent, authenticated pair of WAL snapshots and the matching `journal_checkpoint` object from a trusted venue, publish to independent storage on Linux:

```sh
python3 ops/mvp02/checkpoint.py --router snapshots/router.wal --fees snapshots/fees.wal --expected snapshots/status.json --destination /independent/shz/pin.json --bootstrap
```

Remove `--bootstrap` on subsequent updates. The tool checks every frame hash, verifies both previously pinned ancestors, compares the exact snapshot tips to the independently captured expected pair, and atomically publishes the two tips under a lock. It refuses a missing prior checkpoint unless explicitly bootstrapped. Use a trusted local operator or authenticated transfer; the tool does not authenticate the source or enforce independent hardware. Stop the venue or otherwise obtain a consistent pair before copying. Do not expose WAL snapshots publicly. Tests: `python3 -m unittest discover -s ops/mvp02 -p 'test_checkpoint.py'`.

The campaign receipt gate verifies structural and integer accounting consistency, monotonic times, unique payment IDs/hashes, owner/agent separation at key level, and gross reservations for a full-day run. Use `node ops/mvp02/campaign_receipt.mjs --self-test` or pass a JSON receipt. The schema is illustrated by the synthetic fixture in source. The simplified accounting assumes all account cash changes are included in batch net amounts and no extra deposits/withdrawals during the run; final balances are before final withdrawal fees. Gross and net metrics are per batch; aggregate concurrent liquidity still needs native admission enforcement. Actual block/transaction membership, signature authenticity, independent monitor identity and independent operator control must be independently verified. The tool always reports `external_evidence_verified: false`. Never present synthetic receipts as live results.

No host configuration, funds or secrets are included. See docs/SHZ_MVP02_FUNDED_AUTONOMOUS_CLEARING.md for deployment gates.
