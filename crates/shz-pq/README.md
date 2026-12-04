# `shz-pq`: PQ-01 and PQ-02

This crate supplies hybrid authorization for off-chain agent intents and oracle
votes. Every accepted authorization carries a BIP340 signature and an ML-DSA-65
signature, and the verifier requires both. The ML-DSA implementation comes from
PQClean through the exact `pqcrypto-mldsa = 0.1.2` release; BIP340 uses the
workspace's `k256` implementation. The portable C backend is selected explicitly.

The crate introduces new entry points. Existing wallet, Bitcoin script, FROST,
Lightning, adaptor-signature, and Nova paths retain their current authorization
rules. A service adopts hybrid admission by routing a protected operation through
`SignedIntent::admit` and committing its replay transition with the operation.

## Build and validation

```sh
cargo test -p shz-pq
cargo clippy -p shz-pq --all-targets -- -D warnings
cargo run -p shz-pq --release --example pq_hybrid_benchmark -- 32
```

The PQClean dependency needs a C compiler. The tests use freshly generated keys
and execute both signature schemes. They cover message mutation, substituted
keys, missing signature components, replay races, nonce exhaustion, committee
duplication, invalid extra votes, and forged equivocation allegations. Benchmark
output reports measured wall time and exact compact message sizes; the iteration
count appears in the output. Results depend on the measured host.

The [local receipt from December 4, 2026](benchmarks/local-2026-12-04.json)
records 32 release-mode iterations on an Intel Xeon Platinum 8573C. Mean hybrid
intent signing took 844 microseconds, verification took 254 microseconds, and a
three-member certificate took 991 microseconds to verify. The receipt includes
compiler versions and source hashes. A hybrid public key occupies 1,984 bytes;
its two signatures occupy 3,373 bytes. With a 256-byte payload, the signed intent
occupies 3,845 bytes. The three-member certificate occupies 10,459 bytes.

## PQ-01: signing and admitting an intent

```rust
use shz_pq::{HybridSigningKey, InMemoryReplayStore, Intent, IntentAction,
    IntentPolicy, SignedIntent};

fn example() -> Result<(), shz_pq::PqError> {
let key = HybridSigningKey::generate();
let enrolled_public_key = key.public_key();
let expected = IntentPolicy {
    chain_id: [1; 32],
    deployment_id: [2; 32],
    account_id: [3; 32],
    action: IntentAction::PlaceOrder,
    policy_hash: [4; 32],
    max_validity_seconds: 60,
};
let intent = Intent::new(&expected, &enrolled_public_key,
    b"application-defined canonical order bytes".to_vec(), 0, 100, 160)?;
let signed = SignedIntent::sign(intent, &key)?;
let incoming = SignedIntent::from_wire(&signed.to_wire()?)?;
let replay = InMemoryReplayStore::new();
let admitted = incoming.admit(&enrolled_public_key, &expected, 110, &replay)?;
assert_eq!(admitted.intent().nonce, 0);
assert!(incoming.admit(&enrolled_public_key, &expected, 110, &replay).is_err());
Ok(())
}
```

Supply `IntentPolicy`, the enrolled key, and the current time from trusted service
state. A client cannot establish trust by attaching its own key. The account's
enrollment must authenticate both public keys and their common owner.

### Canonical intent transcript

Each intent authenticates the following sequence. Integers use little endian.
All IDs and hashes have exactly 32 bytes.

| Position | Value | Width |
| --- | --- | --- |
| 1 | ASCII `SHZ/PQ/AgentIntent/v1` followed by a zero byte | 22 bytes |
| 2 | Protocol version, currently 1 | u16 |
| 3 | Hybrid suite, currently 1 | u16 |
| 4 | Chain ID | 32 bytes |
| 5 | Deployment ID | 32 bytes |
| 6 | Account ID | 32 bytes |
| 7 | Application policy hash | 32 bytes |
| 8 | Fingerprint of the enrolled hybrid public key | 32 bytes |
| 9 | Action code | u16 |
| 10 | Nonce | u64 |
| 11 | Inclusive start time, Unix seconds | u64 |
| 12 | Exclusive expiry time, Unix seconds | u64 |
| 13 | Payload byte count | u32 |
| 14 | Exact application payload bytes | Byte count above |

Action values are PlaceOrder=1, CancelOrder=2, Withdraw=3, MoveMargin=4,
Settle=5, Governance=6. Payloads have a 65,536-byte maximum. The binary signed
frame appends the 64-byte BIP340 signature and the 3,309-byte ML-DSA-65 signature
without optional fields. The decoder checks total size before allocation and
rejects unknown action codes, unsupported suites, and trailing bytes.

`k256` signs SHA-256 of the complete canonical transcript using BIP340.
ML-DSA signs the complete transcript through FIPS 204's contextual signing API
with context `SHZ/HYBRID/V1`. The separate key fingerprint and application policy
are signed by both components. `HybridPublicKey::fingerprint` hashes its fixed
domain, suite number, BIP340 key, and ML-DSA key in that order.

The payload's semantic codec belongs to the application. Pass the admitted bytes
to that codec and validate order amounts, destinations, and operation permissions
before applying the operation. An application's policy hash should commit the
rules that the account intended to authorize.

### Replay storage

`InMemoryReplayStore` uses a mutex to compare and advance one monotone nonce per
`(chain_id, deployment_id, account_id)`. The first nonce is zero. Key rotation,
action changes, and policy revisions keep the same nonce scope. Invalid
signatures and expired messages never call the store. A `u64::MAX` nonce is
rejected before storage changes.

The memory adapter covers a single running process. A persistent service must
implement `ReplayStore::consume` with an atomic compare-and-advance operation and
preserve it across restart. Execute the action and advance its nonce in the same
durable transaction. This crate's admission receipt alone cannot make an external
database or wallet operation atomic. A clock source and account enrollment also
remain service responsibilities.

## PQ-02: three-of-five oracle certificates

`OraclePolicy::new` enrolls exactly five members and fixes the threshold at three.
The constructor rejects repeated signer IDs, repeated BIP340 keys, and repeated
ML-DSA keys separately. Enrollment order is canonicalized by signer ID. The
policy hash commits the version, suite, chain, deployment, epoch, threshold,
member count, and every member's ID and hybrid key fingerprint.

```rust
use shz_pq::HybridSigningKey;
use shz_pq::oracle::{OracleCertificate, OracleMember, OraclePolicy,
    OracleStatement, OracleVote};

fn example() -> Result<(), shz_pq::PqError> {
let keys: Vec<_> = (0..5).map(|_| HybridSigningKey::generate()).collect();
let members = keys.iter().enumerate().map(|(i, key)| OracleMember {
    signer_id: [i as u8 + 1; 32],
    public_key: key.public_key(),
}).collect();
let policy = OraclePolicy::new([1; 32], [2; 32], 7, members)?;
let statement = OracleStatement::new(&policy, [8; 32], [9; 32], 100, 160)?;
let votes = keys.iter().take(3).enumerate().map(|(i, key)|
    OracleVote::sign(statement.clone(), [i as u8 + 1; 32], key)
).collect::<Result<Vec<_>, _>>()?;
let certificate = OracleCertificate::new(statement, votes);
let verified = certificate.verify(&policy, 110)?;
assert_eq!(verified.signer_ids().len(), 3);
Ok(())
}
```

`OracleStatement` authenticates version, suite, chain, deployment, event, epoch,
policy hash, outcome, start time, and expiry. Each `OracleVote` also authenticates
its signer ID and full hybrid key fingerprint under its own domain. Verification
accepts three through five distinct enrolled members after verifying every
supplied vote. An invalid fourth vote makes the certificate fail. Votes must
carry the identical statement.

`VerifiedOracleCertificate` has private fields and exposes the statement,
authenticated signer IDs, policy hash, and a hash of the canonical certificate.
It has no deserializer. A consumer must bind the event and outcome to its own
contract and check deadlines again when a receipt is used later. The HDC consumer
also checks per-member hashlock preimages against those same authenticated IDs.

The compact certificate encoding includes its domain, one full statement, a
u16 vote count, and the member IDs plus signatures sorted by ID. Its hash is
independent of input vote ordering. Signature randomness can produce multiple
valid certificates for the same statement; use the statement/event identity for
business idempotency. Public keys come from enrolled policy state and are omitted
from each certificate.

Three authenticated keys establish quorum within the enrolled committee. The
operator must establish whether separate people or organizations control them.
The crate does not aggregate signatures or emulate threshold ML-DSA. A three-vote
certificate carries 10,119 signature bytes, plus IDs and framing.

### Equivocation

`OracleEquivocationEvidence::verify` authenticates both votes against the pinned
policy before comparing their signer, event, and outcomes. Evidence succeeds
when the same member signs conflicting outcomes for one event under the same
epoch and policy. Cross-event statements, repeated copies of one outcome, forged
signatures, and statements under another committee fail. Historical evidence can
be checked after the votes expire.

The returned `VerifiedEquivocation` identifies the responsible member and both
statement hashes. Enforcing a bond penalty requires a separate verifier and bond
contract in the settlement system.

## Suite evolution and security scope

Suite 1 is BIP340 plus ML-DSA-65. Suite 2 reserves BIP340 plus
SLH-DSA-SHA2-192s as a hash-based extension; the current production verifier
rejects that identifier. Adding a backend requires explicit key and signature
encodings, enrollment rules, and tests. No negotiation path can remove either
component or select a suite from an untrusted certificate. PQ-06 separately
measures candidate signatures.

ML-DSA-65 follows FIPS 204 and relies on lattice assumptions. Its public key has
1,952 bytes and its signature has 3,309 bytes. Hash-based SLH-DSA follows FIPS 205.
Standardization describes an algorithm; this crate makes no claim of FIPS module
validation or an independent audit of its integration. The hybrid requirement
preserves message authenticity when at least one component resists forgery,
subject to the common hash, enrollment, implementation, and application
assumptions. Chain consensus and existing classical authorization retain their
own assumptions.

`HybridSigningKey::generate` creates the two secret keys from independent OS
randomness. The software wrapper exposes neither a debug representation nor
serialization of secrets. The upstream PQClean Rust secret-key wrapper provides
no zeroization-on-drop guarantee. Persistent key custody, HSM integration, and
an external audit remain deployment work.

## Primary references

- [NIST FIPS 204: ML-DSA](https://doi.org/10.6028/NIST.FIPS.204).
- [NIST FIPS 205: SLH-DSA](https://doi.org/10.6028/NIST.FIPS.205).
- [BIP340 specification](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki).
- [pqcrypto-mldsa 0.1.2 API](https://docs.rs/pqcrypto-mldsa/0.1.2/pqcrypto_mldsa/mldsa65/index.html).
- [pqcrypto-mldsa 0.1.2 source](https://docs.rs/crate/pqcrypto-mldsa/0.1.2/source/).
- [k256 0.13.4 Schnorr API](https://docs.rs/k256/0.13.4/k256/schnorr/index.html).
