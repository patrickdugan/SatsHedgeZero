# PQSB-06I: Rust disclosure-registry foundation

Base: SHZ-CHAR-03 0beee16263f7ad588bd325a90a7d938ca5d6f79e. Jurassic specification: https://github.com/patrickdugan/jurassic-bitcoin/blob/5bb43d9c79c4bd6aa658d823585517211b8324c4/research/pqsb-06/FINALITY-REGISTRY.md

Research-only Rust module in shz-char. Uses existing tagged_hash and standard collections, no added dependencies. Includes bounded versioned binary command and batch encoding; ordered pool identity; atomic scope/commitment uniqueness; immutable reservation and monotone quarantine; deterministic receipts; checkpoint parent/sequence/pre/post-state and receipt binding; bounded length-prefixed journal replay against a supplied expected head. Six unit tests include malformed inputs, overlap, reorg, all truncation points of a small journal, tampering, preview isolation and independently supplied conflicting heads as a negative control.

The expected head MUST come from an independently authenticated fresh authoritative history. A native_reference is opaque metadata; neither candidate nor replay verifies a Char decision, signs a transaction or permits witness egress. This module is intentionally detached from the existing trading command codec. No command kind number assigned. No persistent writer or fsync integration, cryptographic signature migration, actual scope/script validation, native finality adapter or real funds. No claims of crash-proof persistence or production BFT.

Run: cargo test --locked -p shz-char pqsb_registry
Run: cargo clippy --locked -p shz-char --all-targets -- -D warnings

Rust compiler was unavailable in the chat container. Compilation/tests are pending hosted CI until a result is observed. Review codec cross-language vectors, limits and performance of full-state hashing/replay before integration.

Next: bind a dedicated authenticated registry namespace to native Char's verified application certificate and native observation (never provisional fast or mock mode), establish a fresh irreversible exposure-history barrier, append via durable writer with external head pinning and exact-witness recovery, and test actual native reorg/freeze under isolated regtest. Do not unlock prior reservations under membership rotation or reorg. No mainnet deployment.
