# Executable safety model

Run `python3 research/shz_char_01/model/run.py` from the repository root. The
runner emits `receipt.json` with source hashes, finite enumeration counts and
the full list of test names.

The quorum enumeration covers every weight assignment in `1..4` for five
members. For each assignment it checks every unordered pair of application
quorums, every pair of inclusive native quorums, and every faulty subset that
satisfies the corresponding fault budget. A separate example demonstrates the
inclusive boundary at exactly one-third faulty stake.

The coordinator model checks acceptance, ordered consumption, write-ahead
recovery, operation claims and asset balances. Its crash points occur after a
durable prepare and after application. Recovery replays that prepare once. A
claim remains recorded across restart, reorg and explicit resume, while shared
collateral cannot be claimed by an operation from another market.

`signature_valid` and the authorization fields represent facts established by
an implementation verifier. Tests of those flags cover control flow. Rust
signature tests and native Char qualification establish different facts. The
model uses Python integers and an explicit accumulator bound; Lean separately
proves arithmetic over mathematical integers.

The model has a trusted genesis and immutable input log. Hash-chain corruption,
filesystem durability and malicious replacement of a whole valid log need the
implementation's independent pinned checkpoint and executable storage tests.
Model runtime measures the test program only; it provides no network latency
estimate.
