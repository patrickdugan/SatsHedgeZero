//! Cryptographic assurance audit, zero-CUDA verifier binary scanner, and exhaustive
//! residual classical dependency catalog for `LIGHTNINGER-BETA-02`.
//!
//! Grounds every security claim and trust-boundary flag in actual repository code and
//! Cargo manifests, separating off-chain post-quantum application assurance (`ML-DSA-44`
//! + 3-of-5 PQ oracle quorum + `Spartan-WHIR r1_f6_4_p16`) from stock Bitcoin L1
//! consensus enforcement (`custody_authorized = false`, `mainnet_allowed = false`).

use std::{fs, path::Path};

use serde::{Deserialize, Serialize};

use crate::{
    PINNED_VK_SHA256_K1, PINNED_VK_SHA256_K2, PINNED_VK_SHA256_K4, PINNED_VK_SHA256_K8,
    RC02_PINNED_REFS, Rc02PinnedRefs, RcCustodyBoundary, config::RcServiceConfig,
};

pub const ASSURANCE_AUDIT_SCHEMA: &str = "lightninger-beta-02-rc/assurance-audit/v1";

const CUDA_DLL_PREFIXES: [&[u8]; 5] = [b"nvcuda", b"cudart", b"cublas", b"cusparse", b"nvrtc"];
const MAX_DLL_VERSION_SUFFIX_LEN: usize = 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassicalDependencyEntry {
    pub id: &'static str,
    pub component: &'static str,
    pub crate_or_module: &'static str,
    pub primitive: &'static str,
    pub layer: &'static str,
    pub pq_mitigation_status: &'static str,
    pub quantum_impact: &'static str,
    pub upstream_prerequisite: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssuranceAuditReport {
    pub schema: &'static str,
    pub pinned_refs: Rc02PinnedRefs,
    pub custody_boundary: RcCustodyBoundary,
    pub whir_soundness_preserved: bool,
    pub pq_auth_preserved: bool,
    pub zero_swap_enforced: bool,
    pub vk_pins_complete: bool,
    pub verifier_cuda_dll_matches: Option<usize>,
    pub independent_verifier_zero_cuda: bool,
    pub residual_classical_dependencies: Vec<ClassicalDependencyEntry>,
    pub classical_dependencies_count: usize,
    pub real_value_blockers: Vec<&'static str>,
}

/// Returns the exact pinned `WHIR-BATCH-01` (`r1_f6_4_p16`) VK SHA-256 hex digest for rung `k`.
pub const fn expected_pinned_vk_sha256(k: usize) -> Option<&'static str> {
    match k {
        1 => Some(PINNED_VK_SHA256_K1),
        2 => Some(PINNED_VK_SHA256_K2),
        4 => Some(PINNED_VK_SHA256_K4),
        8 => Some(PINNED_VK_SHA256_K8),
        _ => None,
    }
}

/// Checks for case-insensitive `.dll` extension without embedding a contiguous `.dll` literal
/// in read-only data so self-scans of RC service/CLI binaries cannot false-positive.
fn starts_with_dll_ext(slice: &[u8]) -> bool {
    slice.len() >= 4
        && slice[0] == b'.'
        && slice[1].eq_ignore_ascii_case(&b'd')
        && slice[2].eq_ignore_ascii_case(&b'l')
        && slice[3].eq_ignore_ascii_case(&b'l')
}

/// Pure-Rust ASCII case-insensitive byte scanner matching `nvcuda`, `cudart`, `cublas`,
/// `cusparse`, or `nvrtc` followed by an optional version/variant suffix (`[0-9a-zA-Z_-]{0,24}`)
/// and `.dll`.
pub fn scan_bytes_cuda_dll_matches(bytes: &[u8]) -> usize {
    let mut matches = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let first = bytes[i].to_ascii_lowercase();
        if first != b'n' && first != b'c' {
            i += 1;
            continue;
        }

        let mut matched_end: Option<usize> = None;
        for prefix in CUDA_DLL_PREFIXES {
            if bytes.len().saturating_sub(i) < prefix.len() + 4 {
                continue;
            }
            if !bytes[i..i + prefix.len()].eq_ignore_ascii_case(prefix) {
                continue;
            }

            let mut j = i + prefix.len();
            let max_j = (j + MAX_DLL_VERSION_SUFFIX_LEN).min(bytes.len().saturating_sub(4));
            while j <= max_j {
                if starts_with_dll_ext(&bytes[j..]) {
                    matched_end = Some(j + 4);
                    break;
                }
                if j == max_j {
                    break;
                }
                let b = bytes[j];
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                    j += 1;
                } else {
                    break;
                }
            }

            if matched_end.is_some() {
                break;
            }
        }

        if let Some(end) = matched_end {
            matches += 1;
            i = end;
        } else {
            i += 1;
        }
    }
    matches
}

/// Scans `bin_path` bytes case-insensitively for `nvcuda`, `cudart`, `cublas`, `cusparse`,
/// and `nvrtc` DLL references (including versioned Windows PE names such as `cudart64_12`)
/// and returns the total count of matching DLL references.
pub fn audit_binary_zero_cuda(bin_path: &Path) -> Result<usize, String> {
    let bytes = fs::read(bin_path)
        .map_err(|e| format!("failed to read binary '{}': {e}", bin_path.display()))?;
    Ok(scan_bytes_cuda_dll_matches(&bytes))
}

/// Exhaustive, repository-grounded catalog of residual classical cryptographic and
/// operational/liveness dependencies across `LIGHTNINGER-BETA-02` and baseline `SatsHedgeZero`.
pub fn residual_classical_dependency_catalog() -> Vec<ClassicalDependencyEntry> {
    vec![
        ClassicalDependencyEntry {
            id: "CLS-01",
            component: "Optimistic P2WSH Funding Vault, Assertion, CSV Timeout & Disprove Slash Signing",
            crate_or_module: "shz-pq-proof-settlement::bitcoin_settlement (research/lightninger_pq_01/proof_settlement/src/bitcoin_settlement.rs; Cargo.toml: k256 0.13)",
            primitive: "ECDSA over secp256k1 (low-S DER SIGHASH_ALL, 33-byte compressed pubkeys, BIP-143 P2WSH OP_CHECKMULTISIG and OP_CHECKSIG)",
            layer: "Bitcoin L1 Transaction Authorization & Settlement Escrow",
            pq_mitigation_status: "UNMITIGATED_ON_L1 (off-chain intent & oracle authorization use NIST FIPS 204 ML-DSA-44, but L1 2-of-2 P2WSH funding, assertion, CSV timeout, and disprove slash spends still rely on secp256k1 ECDSA)",
            quantum_impact: "CRITICAL under a cryptographically relevant quantum computer (CRQC / Shor ECDLP): recovering secp256k1 private keys from exposed pubkeys allows forging funding or challenge-escrow spends on L1.",
            upstream_prerequisite: "Bitcoin L1 consensus soft fork adding native post-quantum signature opcodes (e.g., SLH-DSA / ML-DSA) and/or covenant output binding.",
        },
        ClassicalDependencyEntry {
            id: "CLS-02",
            component: "Baseline DLC Adaptor Signatures, Taproot NUMS Funding, FROST Oracle & Lightning Subchannel Engine",
            crate_or_module: "crates/shz-dlc, crates/shz-utxoref, crates/shz-oracle, crates/shz-frost-member, crates/shz-nova-bitvm, crates/shz-ln-testnet4, crates/shz-ldk, crates/shz-dex, crates/shz-venue, crates/shz-wasm-sign (root Cargo.toml: k256 0.13, ed25519-dalek 2.1, lightning 0.2.8)",
            primitive: "BIP-340 Schnorr, BIP-341 Taproot (P2TR), Schnorr adaptor signatures, 3-of-5 secp256k1 FROST, Ed25519 relay signatures, Curve25519/Ristretto255 Nova sketch",
            layer: "Untouched Baseline SatsHedgeZero Workspace (read-only baseline; only BtcOutPoint data struct and optional disabled-by-default hybrid BIP-340 co-sign hook touch the PQ lane)",
            pq_mitigation_status: "REPLACED_OFFCHAIN_ONLY (BETA-02 RC replaces DLC adaptors & FROST on the proof-settlement path with ML-DSA-44 + 3/5 PQ oracle quorum + Spartan-WHIR while preserving baseline crates untouched; classical-only downgrade is rejected fail-closed)",
            quantum_impact: "CRITICAL on baseline classical DLC/FROST paths under CRQC (Shor breaks secp256k1 and Ed25519); insulated on BETA-02 off-chain verification while require_pq_mldsa44_auth=true.",
            upstream_prerequisite: "Full migration of venue, LDK/Lightning peer transport, and L1 settlement paths off secp256k1/Ed25519 once PQ Bitcoin L1 and PQ Lightning standards mature.",
        },
        ClassicalDependencyEntry {
            id: "CLS-03",
            component: "Stock Bitcoin Core P2WSH Output Binding (QproofVM PR #13 Obstruction)",
            crate_or_module: "shz-pq-proof-settlement::bitcoin_settlement (optimistic_challenge_p2wsh_script, hash_only_p2wsh_script, execute_banked_consensus_limitation_probes Probe L1)",
            primitive: "BIP-143 OP_CHECKSIG sighash output commitment vs. non-covenant hash-only P2WSH (OP_SHA256 <H> OP_EQUAL)",
            layer: "Bitcoin L1 Consensus Enforcement Boundary",
            pq_mitigation_status: "UNSOLVED_BLOCKER (output_binding_under_ecc_compromise_solved=false; empirically reproduced on Core v31.1.0 where an identical hash-only witness validates a 99,000-sat attacker redirection; BitVM3 garbled WHIR verifier remains open: bitvm3_onchain_verified=false)",
            quantum_impact: "CRITICAL under full ECC compromise: once OP_CHECKSIG fails, hash-only L1 scripts cannot bind payout outputs, permitting mempool front-running and arbitrary output redirection.",
            upstream_prerequisite: "Bitcoin L1 covenant soft fork (e.g., OP_CTV / OP_TXHASH / OP_CAT+CSFS) or native L1 PQ signature verification, plus completed malicious-garbler-sound BitVM3 WHIR verifier compilation (EspressoVM PQGC-06-C).",
        },
        ClassicalDependencyEntry {
            id: "CLS-04",
            component: "Bitcoin Core Node Wallet Signing, RPC/P2P Transport & L1 Block Consensus",
            crate_or_module: "External bitcoind v31.1.0 / bitcoin-cli invoked via shz-pq-proof-settlement::bitcoin_settlement (IsolatedCoreRegtest) and shz-beta-02-rc::scheduler",
            primitive: "Bitcoin Core descriptor wallet secp256k1 ECDSA/Taproot keys, BIP-324 v2 P2P (EllSwift secp256k1 + ChaCha20Poly1305) / local JSON-RPC, SHA-256d PoW consensus",
            layer: "External Bitcoin Core Daemon & L1 Network Infrastructure",
            pq_mitigation_status: "EXTERNAL_STOCK_INFRASTRUCTURE (BETA-02 RC runs strictly on isolated regtest -connect=0 -acceptnonstdtxn=0; Testnet4 broadcast hard-locked off; mainnet permanently blocked)",
            quantum_impact: "HIGH on public Bitcoin networks under CRQC (classical wallet UTXO keys and secp256k1 P2P key exchange broken by Shor; SHA-256d PoW subject to quadratic Grover speedup); LOW on isolated regtest.",
            upstream_prerequisite: "Upstream Bitcoin Core post-quantum wallet/script support, PQ-authenticated P2P/RPC transport, and Bitcoin network-wide PQ migration.",
        },
        ClassicalDependencyEntry {
            id: "CLS-05",
            component: "SHA-256 / SHA-384 Statement Commitments, OP_SHA256 Disprove Hashlock, DA & VK Pins",
            crate_or_module: "shz-pq-proof-settlement::{statement, whir_circuit, bitcoin_settlement, whir_envelope}, shz-beta-02-rc::{wal, config, assurance} (sha2 0.10)",
            primitive: "SHA-256 (256-bit) for OP_SHA256 disprove preimage, 40-byte OP_RETURN anchor, in-circuit R1CS transition digest, DA/VK integrity pins; SHA-384 (384-bit) wide statement digest",
            layer: "Symmetric Hash Commitment, Script Hashlock & Transcript Integrity",
            pq_mitigation_status: "PARTIALLY_QUANTUM_RESISTANT (128-bit Grover preimage security on SHA-256; ~85.3-bit BHT quantum collision bound on 256-bit digests; SHA-384 provides 192-bit Grover / 128-bit BHT)",
            quantum_impact: "LOW_TO_MODERATE: immune to Shor's algorithm; SHA-256 keeps 128-bit preimage resistance while generic BHT collision finding on 256-bit hashes scales as ~2^85.3 quantum queries (with substantial qRAM overhead).",
            upstream_prerequisite: "Preserve strict domain separation and unique funding outpoints/sequences; widen collision-sensitive off-chain commitment surfaces to SHA-384 where Bitcoin Script OP_SHA256/OP_RETURN constraints do not dictate 32 bytes.",
        },
        ClassicalDependencyEntry {
            id: "CLS-06",
            component: "Spartan-WHIR KoalaBear Poseidon2-16 Merkle Tree & Fiat-Shamir Sponge",
            crate_or_module: "shz-pq-proof-settlement::{soundness_gate, whir_circuit} -> upstream spartan-whir@14d6da42 + Plonky3@458ef546 (p3-whir)",
            primitive: "Poseidon2-16 over KoalaBear prime (p = 2^31 - 2^24 + 1), 8-element Merkle digest (247.91 raw bits; ~120.05b composed classical; 81.25-81.33b composed BHT quantum collision)",
            layer: "WHIR Layer-3 Hash Commitment & Layer-2 Fiat-Shamir ROM Sponge",
            pq_mitigation_status: "EXPLICITLY_BANKED_BELOW_128B_PQ (whir_poseidon2_meets_128bit_pq_collision_bound=false; Layer-1 interactive >= 100.36b and Layer-2 ROM+PoW >= 113.60b pass JohnsonBound gate, but Layer-3 BHT quantum collision is 81.25-81.33b < 128b)",
            quantum_impact: "MODERATE under a large-qRAM BHT collision adversary (81.25-81.33 bits composed quantum collision resistance across all WHIR commitment trees, plus ongoing algebraic cryptanalysis of Poseidon2 vs SHA-2/SHA-3).",
            upstream_prerequisite: "Upstream spartan-whir / Plonky3 widening of KoalaBear Poseidon2 Merkle digests from 8 elements (247.91 raw bits) to >= 13 elements (~403 raw bits) for >= 128-bit BHT quantum collision resistance, plus QROM analysis.",
        },
        ClassicalDependencyEntry {
            id: "CLS-07",
            component: "Local Loopback HTTP/1.1 Control-Plane API & Operator Dashboard",
            crate_or_module: "shz-beta-02-rc::http_api (research/lightninger_beta_02/rc_service/src/http_api.rs; std::net::TcpListener)",
            primitive: "Plaintext HTTP/1.1 bound to loopback (127.0.0.1) without native TLS, hybrid PQ key exchange (ML-KEM), or mTLS client authentication",
            layer: "Service Control-Plane & Operator API Transport",
            pq_mitigation_status: "LOOPBACK_ONLY_MITIGATION (bound to 127.0.0.1 by default; settlement payloads carry ML-DSA-44 intent & oracle signatures, but control endpoints lack transport encryption/authentication off-host)",
            quantum_impact: "MODERATE if exposed beyond loopback: active MITM can tamper control calls or spoof status; classical TLS without hybrid ML-KEM remains exposed to harvest-now-decrypt-later eavesdropping.",
            upstream_prerequisite: "Terminate external traffic behind a hardened TLS 1.3 + hybrid PQ-KEM (X25519MLKEM768) mTLS reverse proxy with authenticated operator roles before any non-loopback Testnet4 exposure.",
        },
        ClassicalDependencyEntry {
            id: "CLS-08",
            component: "Optimistic Challenger Liveness, Off-Chain Data Availability & Mempool Fee-Market Confirmation",
            crate_or_module: "shz-pq-proof-settlement::{bitcoin_settlement, replay}, shz-beta-02-rc::{scheduler, wal} (dispute_csv_blocks, da_store/, CPFP anchor)",
            primitive: "Non-cryptographic liveness & game-theoretic security: 1-of-N honest online watchtower + off-chain DA availability + disprove confirmation prior to BIP-68 CSV timeout",
            layer: "Economic, Liveness & Bitcoin Mempool Inclusion Layer",
            pq_mitigation_status: "NON_CRYPTOGRAPHIC_ASSUMPTION (relies_on_optimistic_challenger_liveness=true; regtest uses CSV=6 with zero fee congestion or pinning; DA currently resides on local fsync'd da_store/ without multi-party DA proofs)",
            quantum_impact: "INDEPENDENT_OF_QUANTUM (persists regardless of PQ signature strength: mempool congestion, RBF/CPFP transaction pinning, eclipse attacks, or watchtower outage during CSV window can allow dishonest settlement finalization).",
            upstream_prerequisite: "Independent multi-host watchtower fleet, Testnet4 dispute_csv_blocks >= 36-72, TRUC (v3) / package-relay CPFP fee-bumping under full-mempool stress, and replicated multi-party DA mirrors.",
        },
    ]
}

/// Evaluates an `RcServiceConfig` (and optional verifier binary path) into a structured
/// `AssuranceAuditReport`, failing closed on any relaxed soundness, missing VK pin,
/// zero-swap violation, or non-zero CUDA DLL reference.
pub fn build_assurance_audit_report(
    cfg: &RcServiceConfig,
    verifier_bin: Option<&Path>,
) -> AssuranceAuditReport {
    let whir_soundness_preserved =
        cfg.whir_profile_id == "r1_f6_4_p16" && cfg.strict_interactive_soundness;
    let pq_auth_preserved = cfg.require_pq_mldsa44_auth;
    let zero_swap_enforced =
        cfg.enforce_zero_runtime_swap && cfg.prewarm_rss_mib() <= cfg.max_rss_mib_ceiling;

    let vk_pins_complete = !cfg.allowed_rungs.is_empty()
        && cfg.allowed_rungs.iter().all(|&k| {
            let Some(expected) = expected_pinned_vk_sha256(k) else {
                return false;
            };
            cfg.pinned_vk_sha256_by_k
                .get(&k.to_string())
                .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
        });

    let verifier_cuda_dll_matches = match verifier_bin {
        Some(path) => audit_binary_zero_cuda(path).ok(),
        None => None,
    };
    let independent_verifier_zero_cuda = matches!(verifier_cuda_dll_matches, Some(0));

    let residual_classical_dependencies = residual_classical_dependency_catalog();
    let classical_dependencies_count = residual_classical_dependencies.len();

    let mut real_value_blockers = vec![
        "NO_L1_CONSENSUS_WHIR_OR_PQ_SIG_VERIFICATION: stock Bitcoin Core enforces only UTXO exclusion, BIP-68 CSV, OP_SHA256, OP_RETURN relay, and classical ECDSA/Schnorr (stock_consensus_verifies_whir_proof=false, stock_consensus_verifies_pq_signatures=false, bitvm3_onchain_verified=false, custody_authorized=false).",
        "OUTPUT_BINDING_OBSTRUCTION_UNDER_ECC_COMPROMISE: QproofVM PR #13 obstruction reproduced on Core v31.1.0 (Probe L1); hash-only P2WSH witnesses cannot bind payout outputs under full Shor ECC failure without a Bitcoin covenant or PQ-opcode soft fork (output_binding_under_ecc_compromise_solved=false).",
        "WHIR_LAYER3_POSEIDON2_QUANTUM_COLLISION_BELOW_128B: upstream 8-element KoalaBear Poseidon2 Merkle digest yields 81.25-81.33 bits composed BHT quantum collision resistance (< 128-bit PQ target; widening to >= 13 KoalaBear elements required; whir_poseidon2_meets_128bit_pq_collision_bound=false).",
        "RESIDUAL_L1_SECP256K1_ECDSA_FUNDING_AND_ESCROW: 2-of-2 P2WSH funding, assertion, CSV timeout, and disprove slash spends still depend on classical k256 secp256k1 ECDSA (CLS-01).",
        "OPTIMISTIC_CHALLENGER_LIVENESS_AND_MEMPOOL_PINNING: settlement security relies on watchtower liveness and disprove inclusion inside dispute_csv_blocks without full-mempool congestion, TRUC/package-relay CPFP, or eclipse-attack hardening (CLS-08).",
        "LOCAL_DA_STORE_AND_LOOPBACK_CONTROL_API: local fsync da_store/ lacks multi-party DA proofs, and HTTP/1.1 API lacks external hybrid PQ-TLS/mTLS termination and HSM-backed participant/oracle key management (CLS-07).",
        "APPROVAL_AND_AUDIT_GATES_UNMET: Testnet4 live broadcast remains disabled pending separate human approval, mainnet is hard-blocked (mainnet_allowed=false, real_value_use_authorized=false), and independent external cryptographic/systems audit is uncompleted.",
    ];

    if !whir_soundness_preserved {
        real_value_blockers.push(
            "CONFIG_INVARIANT_VIOLATED: whir_profile_id != r1_f6_4_p16 or strict_interactive_soundness == false.",
        );
    }
    if !pq_auth_preserved {
        real_value_blockers.push("CONFIG_INVARIANT_VIOLATED: require_pq_mldsa44_auth == false.");
    }
    if !zero_swap_enforced {
        real_value_blockers.push(
            "CONFIG_INVARIANT_VIOLATED: enforce_zero_runtime_swap == false or prewarm RSS exceeds max_rss_mib_ceiling.",
        );
    }
    if !vk_pins_complete {
        real_value_blockers.push(
            "CONFIG_INVARIANT_VIOLATED: one or more allowed_rungs lack exact pinned WHIR-BATCH-01 VK SHA-256 digests.",
        );
    }
    if verifier_bin.is_some() && !independent_verifier_zero_cuda {
        real_value_blockers.push(
            "VERIFIER_BINARY_CUDA_AUDIT_FAILED: verifier binary could not be read or contains CUDA DLL references.",
        );
    }

    AssuranceAuditReport {
        schema: ASSURANCE_AUDIT_SCHEMA,
        pinned_refs: RC02_PINNED_REFS,
        custody_boundary: RcCustodyBoundary::default(),
        whir_soundness_preserved,
        pq_auth_preserved,
        zero_swap_enforced,
        vk_pins_complete,
        verifier_cuda_dll_matches,
        independent_verifier_zero_cuda,
        residual_classical_dependencies,
        classical_dependencies_count,
        real_value_blockers,
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, env};

    use super::*;
    use crate::profiles::OperationalProfile;

    #[test]
    fn cuda_dll_byte_scanner_handles_clean_and_tainted_inputs() {
        let clean = b"MZ\0kernel32.dll\0vcruntime140.dll\0ntdll.dll\0nvcuda_doc.txt\0nvcuda\0other.dll";
        assert_eq!(scan_bytes_cuda_dll_matches(clean), 0);

        let tainted =
            b"MZ\0nvcuda.dll\0NVCUDA.DLL\0cudart64_12.dll\0cublasLt64_12.dll\0cusparse64_12.dll\0nvrtc64_120_0.dll\0kernel32.dll";
        assert_eq!(scan_bytes_cuda_dll_matches(tainted), 6);

        // Missing .dll extension or boundary gap must not match
        assert_eq!(scan_bytes_cuda_dll_matches(b"cudart64_12.so"), 0);
        assert_eq!(scan_bytes_cuda_dll_matches(b""), 0);
    }

    #[test]
    fn audit_binary_zero_cuda_reads_files_and_errors_on_missing() {
        let base = env::temp_dir();
        let pid = std::process::id();
        let clean_path = base.join(format!("shz_beta02_clean_bin_{pid}.tmp"));
        let tainted_path = base.join(format!("shz_beta02_tainted_bin_{pid}.tmp"));
        let missing_path = base.join(format!("shz_beta02_missing_bin_{pid}.tmp"));

        fs::write(&clean_path, b"PE\0kernel32.dll\0bcryptprimitives.dll\0").unwrap();
        fs::write(&tainted_path, b"PE\0CUDART64_12.DLL\0nvrtc64_120_0.dll\0").unwrap();
        let _ = fs::remove_file(&missing_path);

        assert_eq!(audit_binary_zero_cuda(&clean_path).unwrap(), 0);
        assert_eq!(audit_binary_zero_cuda(&tainted_path).unwrap(), 2);
        assert!(audit_binary_zero_cuda(&missing_path).is_err());

        let _ = fs::remove_file(&clean_path);
        let _ = fs::remove_file(&tainted_path);
    }

    #[test]
    fn classical_dependency_catalog_is_complete_and_unique() {
        let catalog = residual_classical_dependency_catalog();
        assert_eq!(catalog.len(), 8);
        let expected_ids = [
            "CLS-01", "CLS-02", "CLS-03", "CLS-04", "CLS-05", "CLS-06", "CLS-07", "CLS-08",
        ];
        let mut seen = BTreeSet::new();
        for (entry, expected_id) in catalog.iter().zip(expected_ids) {
            assert_eq!(entry.id, expected_id);
            assert!(seen.insert(entry.id));
            assert!(!entry.component.is_empty());
            assert!(!entry.crate_or_module.is_empty());
            assert!(!entry.primitive.is_empty());
            assert!(!entry.layer.is_empty());
            assert!(!entry.pq_mitigation_status.is_empty());
            assert!(!entry.quantum_impact.is_empty());
            assert!(!entry.upstream_prerequisite.is_empty());
        }
    }

    #[test]
    fn assurance_report_enforces_invariants_and_fails_closed() {
        let pid = std::process::id();
        let clean_path = env::temp_dir().join(format!("shz_beta02_verifier_ok_{pid}.tmp"));
        fs::write(&clean_path, b"MZ\0kernel32.dll\0ntdll.dll\0").unwrap();

        let cfg =
            RcServiceConfig::regtest_preset(OperationalProfile::BandwidthFirst, "127.0.0.1:18450");
        let report = build_assurance_audit_report(&cfg, Some(&clean_path));
        assert_eq!(report.schema, ASSURANCE_AUDIT_SCHEMA);
        assert!(report.whir_soundness_preserved);
        assert!(report.pq_auth_preserved);
        assert!(report.zero_swap_enforced);
        assert!(report.vk_pins_complete);
        assert_eq!(report.verifier_cuda_dll_matches, Some(0));
        assert!(report.independent_verifier_zero_cuda);
        assert_eq!(report.classical_dependencies_count, 8);
        assert_eq!(report.residual_classical_dependencies.len(), 8);
        assert!(!report.real_value_blockers.is_empty());
        assert!(!report.custody_boundary.custody_authorized);
        assert!(!report.custody_boundary.stock_consensus_verifies_whir_proof);
        assert!(!report.custody_boundary.mainnet_allowed);
        assert!(!report.custody_boundary.whir_poseidon2_meets_128bit_pq_collision_bound);

        // JSON serialization smoke test
        let val = serde_json::to_value(&report).unwrap();
        assert_eq!(val["schema"], ASSURANCE_AUDIT_SCHEMA);
        assert_eq!(val["classical_dependencies_count"], 8);
        assert_eq!(val["independent_verifier_zero_cuda"], true);

        // None verifier_bin fails closed on zero-CUDA verification flag
        let no_bin = build_assurance_audit_report(&cfg, None);
        assert_eq!(no_bin.verifier_cuda_dll_matches, None);
        assert!(!no_bin.independent_verifier_zero_cuda);

        // Relaxed soundness, disabled PQ auth, zero-swap overflow, and tampered VK pin all trip flags
        let mut degraded = cfg.clone();
        degraded.whir_profile_id = "r2_f6_4_p24".into();
        degraded.require_pq_mldsa44_auth = false;
        degraded.allowed_rungs = vec![1, 2, 4, 8];
        degraded
            .pinned_vk_sha256_by_k
            .insert("4".into(), "0".repeat(64));
        let bad = build_assurance_audit_report(&degraded, Some(&clean_path));
        assert!(!bad.whir_soundness_preserved);
        assert!(!bad.pq_auth_preserved);
        assert!(!bad.zero_swap_enforced);
        assert!(!bad.vk_pins_complete);
        assert!(bad.real_value_blockers.len() > report.real_value_blockers.len());

        let _ = fs::remove_file(&clean_path);
    }
}
