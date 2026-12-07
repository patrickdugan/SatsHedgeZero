# PQSB-06L: verified history extension and crash reconciliation

Base 4534f925ccea8723cdb51ebad6c5bc0fa479d87d, PR #71. Research only, no witness egress.

Previous CPU job (run 47765392773) passed the Rust tests, probe build and exposure-pin tests. Native job was still building at initial check.

## Authority implementation

verified_pin.py replaces bare caller-supplied next digests with an authority-owned verifier callback. The intended adapter launches pqsb_verify_extension using locally configured executable, policy and node. It copies old and candidate bytes into a temporary private directory. The Rust verifier demands an exact one-record prefix extension of authority-owned history, replays old history against its pinned head, derives the candidate head by full deterministic replay and strict application certificate checks, and reobserves all native decisions and the pinned anchor using its own configured cookie RPC connection. Native signature validation is still trusted through that local node. An orphan decision prevents advancing; never erase an earlier accepted pin.

The SQLite authority stores the exact verified suffix and derived head in one FULL synchronous transaction. Verification occurs outside the write lock; the compare-and-set rechecks the exact original head and bytes. Concurrent conflicting advances therefore cannot both commit within one intact authority database. Read/reconcile distinguishes matched, restore-required, verify-pending-extension, and freeze-divergence. These are metadata states, not release permits. Reconciliation returns pinned public evidence; no automatic overwrite, truncation, unlock, or signer release. Exact retry of already pinned bytes is metadata-only and does not reassert live canonical native history.

## Executed local receipt

Python 3.13.5: 10/10 tests passed, 0.088 seconds, synthetic verifier. Cases: valid exact retry/conflict, malformed and multi-record refusal, concurrent conflicting advances, recovery before and after pin, real child process exits before/after commit, no reset, verifier refusal, authority rollback negative control. Python emitted a fork-in-multithreaded-process deprecation warning during this run; migrate crash tests to subprocess exec for production qualification. Local tested Git blob 6ae9c0566dbe06e12beb9f1954893364f83fb884; SHA256 5149b9747fb68c7436c8117bf17adf281b95ad04a9b112086d01e35bc7f346cb.

## Authored native qualification

The existing private-regtest probe now calls verify_native_extension with a separate RPC client before invalidating the pinned tip, verifies the derived head, refuses a non-extension and mutated prefix, then requires independent refusal after orphaning the anchor. Hosted workflow adds verifier executable compilation and the Python tests. No local Rust compiler/bitcoind. Pending CI. The native probe tests the Rust function, not the full Python-subprocess pipeline. CLI config example shape: electorate (existing Electorate JSON), first_ballot, min_confirmations, config/execution_policy/tariff (32-byte arrays), rpc (loopback socket address), cookie (trusted path), domain_preimage_hex. All are provisioned independently at authority, never supplied by a signing worker.

## Remaining trust boundary

The new authority is a local callable prototype; it does not carry forward the old HMAC transport, and the Python unit tests use a synthetic verifier rather than calling the Rust executable. Independent administrative deployment, authenticated read/write authorization, trusted immutable verifier configuration, live end-to-end subprocess verification, and replica fault-tolerance remain open. The rollback negative control still permits a different extension if the authority database itself is restored to a stale snapshot. Global registry identity, permanent history across native reorgs and safe membership handover are mandatory. A native observation can become stale between verification and CAS; for metadata it is retained irreversibly, while any future egress needs a separately specified fresh validation and atomic authorization policy. Do not authorize egress from these receipts, previews or exact-retry alone. Validate actual Bitcoin scripts, commitment identities, outcomes and request permissions. No mainnet funds.
