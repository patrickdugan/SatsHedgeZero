//! `shz-pq-proof-settlement` — Isolated `LIGHTNINGER-PQ-01` Qualification Crate.
//!
//! Evaluates replacing SatsHedgeZero's classical secp256k1 DLC / BIP-340 adaptor-signature
//! settlement path with a four-predicate post-quantum proof-settlement architecture built on
//! standardized NIST application-layer signatures (`FIPS 204` ML-DSA, `FIPS 205` SLH-DSA),
//! unmodified upstream `spartan-whir@14d6da42` + `Plonky3@458ef546`, the pinned 4-layer
//! soundness release gate from `SatsHedgeZero@c6e99c5a`, and isolated Bitcoin Core 31.1 regtest.
//!
//! # Security & Honesty Boundary
//! - `#![forbid(unsafe_code)]`, pure CPU (`0 MiB` GPU VRAM), MIT licensed.
//! - Root SatsHedgeZero baseline crates (`shz-margin`, `shz-dlc`, `shz-oracle`, `shz-utxoref`)
//!   are imported read-only and remain 100% untouched.
//! - Off-chain WHIR proof acceptance NEVER implies stock Bitcoin consensus enforces WHIR or PQ
//!   signatures (`stock_consensus_verifies_whir = false`, `stock_consensus_verifies_pq_sigs = false`,
//!   `bitvm3_onchain_verified = false`, `custody_authorized = false`, `production_ready = false`).
#![forbid(unsafe_code)]

pub mod bitcoin_settlement;
pub mod oracle_evidence;
pub mod pq_auth;
pub mod r1cs_gadgets;
pub mod replay;
pub mod soundness_gate;
pub mod state_validity;
pub mod statement;
pub mod whir_circuit;
pub mod whir_envelope;

use serde::{Deserialize, Serialize};

/// Exact commit pins across all repositories audited in `LIGHTNINGER-PQ-01`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedRepoManifest {
    pub satshedgezero_baseline_main: &'static str,
    pub satshedgezero_whir_production_prover: &'static str,
    pub satshedgezero_shz_espresso_01: &'static str,
    pub satshedgezero_pq_review: &'static str,
    pub qproofvm_pr13_qpvm15_head: &'static str,
    pub qproofvm_main: &'static str,
    pub qproofvm_qproof11_whir_slh: &'static str,
    pub espressovm_shz_espresso_01: &'static str,
    pub espressovm_shz_espresso_02_pqgc06c: &'static str,
    pub tradelayer_rust_pqsb_legacy_bench: &'static str,
    pub spartan_whir_upstream: &'static str,
    pub plonky3_upstream: &'static str,
    pub zk_rusto_no_bitcoino_whir_bitvm: &'static str,
}

pub const PINNED_REPOS: PinnedRepoManifest = PinnedRepoManifest {
    satshedgezero_baseline_main: "9e96ed39a5e96ffdb0e067a49f6c3435b56753d0",
    satshedgezero_whir_production_prover: "c6e99c5a7e58848400b8e930a44ae4b9fc8ebf92",
    satshedgezero_shz_espresso_01: "fd47914261b9b4bd0f674228755fad60a876eb7c",
    satshedgezero_pq_review: "bd160b661d5b9a2995f172c45c25add3a6932dad",
    qproofvm_pr13_qpvm15_head: "12699ed7d9b041bba755c2316f036eca8681aad0",
    qproofvm_main: "1a8600e51e7f414fa20a417c5f658006dc74ecd9",
    qproofvm_qproof11_whir_slh: "8ab0729e6e3c18afdcacd3554430de28864987e8",
    espressovm_shz_espresso_01: "6826c8fe2120cdc7bc982f125aa11345604c37ca",
    espressovm_shz_espresso_02_pqgc06c: "baf280e30cb599b2ab449b55167bd2f199cb9c39",
    tradelayer_rust_pqsb_legacy_bench: "3f9a522f36463ff096168b3e1124b4deec8cbb5d",
    spartan_whir_upstream: "14d6da4211eda59e65cfd0af5e2dcd89d523edc3",
    plonky3_upstream: "458ef546a251ab4d9d73c453d24a414334786ca0",
    zk_rusto_no_bitcoino_whir_bitvm: "c2060240",
};

/// Mandatory explicit trust-boundary and security flags emitted in every receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualificationBoundaryFlags {
    pub offchain_four_predicates_verified: bool,
    pub offchain_whir_proof_verified: bool,
    pub stock_consensus_enforces_utxo_exclusion_and_csv: bool,
    pub stock_consensus_verifies_whir_proof: bool,
    pub stock_consensus_verifies_pq_signatures: bool,
    pub bitvm3_onchain_verified: bool,
    pub output_binding_under_ecc_compromise_solved: bool,
    pub whir_poseidon2_meets_128bit_pq_collision_bound: bool,
    pub relies_on_optimistic_challenger_liveness: bool,
    pub relies_on_external_oracle_honest_threshold: bool,
    pub relies_on_offchain_data_availability: bool,
    pub custody_authorized: bool,
    pub production_ready: bool,
}

impl QualificationBoundaryFlags {
    pub const fn default_research_boundary(offchain_verified: bool) -> Self {
        Self {
            offchain_four_predicates_verified: offchain_verified,
            offchain_whir_proof_verified: offchain_verified,
            stock_consensus_enforces_utxo_exclusion_and_csv: true,
            stock_consensus_verifies_whir_proof: false,
            stock_consensus_verifies_pq_signatures: false,
            bitvm3_onchain_verified: false,
            output_binding_under_ecc_compromise_solved: false,
            whir_poseidon2_meets_128bit_pq_collision_bound: false,
            relies_on_optimistic_challenger_liveness: true,
            relies_on_external_oracle_honest_threshold: true,
            relies_on_offchain_data_availability: true,
            custody_authorized: false,
            production_ready: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bitcoin_settlement::{
            BitcoinSettlementEvidence, op_return_anchor_spk, p2wsh_single_key_spk,
        },
        oracle_evidence::{
            PqOracleVote, SyntheticPqOracleQuorum, detect_oracle_equivocation,
            verify_oracle_evidence_predicate,
        },
        pq_auth::{PqKeypair, PqSuite, cosign_settlement_intent, verify_participant_auth_predicate},
        replay::{
            PROOF_SETTLEMENT_BUNDLE_SCHEMA, ProofSettlementBundleV1, fixed_synthetic_contracts,
            verify_proof_settlement_bundle,
        },
        state_validity::{compute_net_payout_allocation, verify_state_validity_predicate},
        statement::{
            SettlementIntentV1, SettlementNetwork, SettlementStatementV1,
            derive_initial_nullifier_root, derive_initial_state_root, derive_next_nullifier_root,
            derive_settled_state_root, derive_tx_template_digest, sha256,
        },
        whir_circuit::{
            CircuitProfile, PreparedWhirKeys, REL_PQ_PROOF_SETTLEMENT_K1_ID,
            build_settlement_batch_r1cs, prove_settlement_whir, verify_settlement_whir_cold,
        },
        whir_envelope::{VerifyExitCode, run_shzw01_parser_controls},
    };
    use shz_dlc::BtcOutPoint;

    fn build_valid_fixture(
        suite: PqSuite,
    ) -> (
        SettlementIntentV1,
        SettlementStatementV1,
        pq_auth::ParticipantAuthEvidence,
        SyntheticPqOracleQuorum,
        oracle_evidence::PqOracleAttestationV1,
        BitcoinSettlementEvidence,
    ) {
        let case = &fixed_synthetic_contracts()[0];
        let spec = case.spec();
        let long_kp = PqKeypair::generate_seeded(suite, [0x11; 32]).unwrap();
        let short_kp = PqKeypair::generate_seeded(suite, [0x22; 32]).unwrap();
        let quorum = SyntheticPqOracleQuorum::generate(
            SettlementNetwork::Regtest,
            suite,
            3,
            5,
            1,
        )
        .unwrap();

        let (long_spk, _) = p2wsh_single_key_spk(&[0x31; 32]);
        let (short_spk, _) = p2wsh_single_key_spk(&[0x32; 32]);
        let (anchor_spk, _) = p2wsh_single_key_spk(&[0x33; 32]);

        let funding_op = BtcOutPoint {
            txid: [0xaa; 32],
            vout: 0,
        };
        let intent = SettlementIntentV1::from_spec(
            SettlementNetwork::Regtest,
            1,
            1,
            funding_op.clone(),
            &spec,
            long_kp.pk_sha256(),
            short_kp.pk_sha256(),
            &long_spk,
            &short_spk,
            &anchor_spk,
            quorum.policy.policy_id(),
            "SHZ-SYNTH-EVENT-0001".into(),
            1_800_000_000,
            case.max_fee_sats,
            case.anchor_sats,
            case.dispute_csv_blocks,
            500,
        )
        .unwrap();

        let (auth_ev, _) =
            cosign_settlement_intent(&intent, &long_kp, &short_kp, None, [0x44; 32]).unwrap();
        let (oracle_att, _) = quorum
            .attest_price(
                &[1, 3, 5],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 2,
                case.settlement_price_usd,
                sha256(b"synthetic-vwap-root"),
            )
            .unwrap();

        let alloc = compute_net_payout_allocation(
            &spec,
            case.settlement_price_usd,
            case.fee_sats,
            case.anchor_sats,
        )
        .unwrap();
        let cid = intent.contract_id();
        let old_state = derive_initial_state_root(&cid, intent.funded_sats);
        let new_state = derive_settled_state_root(
            &old_state,
            &cid,
            1,
            case.settlement_price_usd,
            alloc.long_net_sats,
            alloc.short_net_sats,
            case.fee_sats,
            case.anchor_sats,
        );
        let old_null = derive_initial_nullifier_root(&intent.genesis_hash);
        let new_null = derive_next_nullifier_root(&old_null, &funding_op, 1);
        let tx_tpl = derive_tx_template_digest(
            SettlementNetwork::Regtest,
            &funding_op,
            alloc.long_net_sats,
            &intent.long_payout_spk_sha256,
            alloc.short_net_sats,
            &intent.short_payout_spk_sha256,
            case.anchor_sats,
            &intent.anchor_spk_sha256,
            case.fee_sats,
            case.dispute_csv_blocks,
        );

        let stmt = SettlementStatementV1 {
            network: SettlementNetwork::Regtest,
            epoch: 1,
            old_seq: 0,
            new_seq: 1,
            genesis_hash: SettlementNetwork::Regtest.genesis_hash(),
            contract_id: cid,
            funding_outpoint: funding_op.clone(),
            funded_sats: intent.funded_sats,
            usd_notional: spec.usd_notional,
            entry_price_usd: spec.entry_price_usd,
            long_margin_sats: spec.long_margin_sats,
            short_margin_sats: spec.short_margin_sats,
            settlement_price_usd: case.settlement_price_usd,
            long_payout_sats: alloc.gross_split.long_sats,
            short_payout_sats: alloc.gross_split.short_sats,
            long_net_sats: alloc.long_net_sats,
            short_net_sats: alloc.short_net_sats,
            anchor_sats: case.anchor_sats,
            fee_sats: case.fee_sats,
            max_fee_sats: case.max_fee_sats,
            dispute_csv_blocks: case.dispute_csv_blocks,
            program_id: sha256(REL_PQ_PROOF_SETTLEMENT_K1_ID.as_bytes()),
            verifier_config_id: sha256(b"r1_f6_4_p16"),
            oracle_policy_id: quorum.policy.policy_id(),
            old_state_root: old_state,
            new_state_root: new_state,
            old_nullifier_root: old_null,
            new_nullifier_root: new_null,
            auth_commitment_digest: auth_ev.commitment_digest(),
            oracle_evidence_digest: oracle_att.evidence_digest(),
            tx_template_digest: tx_tpl,
        };

        // Construct mock tx bytes containing OP_RETURN + payout outputs for pure-unit test
        let mut fake_assert = vec![0x02, 0x00, 0x00, 0x00];
        fake_assert.extend_from_slice(&op_return_anchor_spk(&stmt.op_return_payload().unwrap()));
        let mut fake_final = vec![0x02, 0x00, 0x00, 0x00];
        fake_final.extend_from_slice(&alloc.long_net_sats.to_le_bytes());
        fake_final.push(long_spk.len() as u8);
        fake_final.extend_from_slice(&long_spk);
        fake_final.extend_from_slice(&alloc.short_net_sats.to_le_bytes());
        fake_final.push(short_spk.len() as u8);
        fake_final.extend_from_slice(&short_spk);

        let btc_ev = BitcoinSettlementEvidence {
            funding_outpoint: funding_op,
            funded_sats: intent.funded_sats,
            long_payout_spk_hex: hex::encode(&long_spk),
            short_payout_spk_hex: hex::encode(&short_spk),
            anchor_spk_hex: hex::encode(&anchor_spk),
            assertion_tx_hex: hex::encode(&fake_assert),
            final_payout_tx_hex: hex::encode(&fake_final),
            assertion_txid: hex::encode([0xbb; 32]),
            final_payout_txid: hex::encode([0xcc; 32]),
            assertion_vbytes: 185,
            assertion_witness_bytes: 220,
            final_payout_vbytes: 195,
            final_payout_witness_bytes: 188,
            dispute_csv_blocks: case.dispute_csv_blocks,
            assertion_confirmed_height: Some(110),
            final_confirmed_height: Some(116),
        };

        (intent, stmt, auth_ev, quorum, oracle_att, btc_ev)
    }

    #[test]
    fn test_statement_canonical_roundtrip_and_negative_controls() {
        let (_intent, stmt, _, _, _, _) = build_valid_fixture(PqSuite::MlDsa44);
        let enc = stmt.encode().unwrap();
        assert_eq!(enc.len(), SettlementStatementV1::ENCODED_SIZE);
        let dec = SettlementStatementV1::decode(&enc).unwrap();
        assert_eq!(dec, stmt);

        // Trailing byte rejected
        let mut trailing = enc.clone();
        trailing.push(0x00);
        assert!(SettlementStatementV1::decode(&trailing).is_err());

        // Single-byte mutation of magic rejected
        let mut bad_magic = enc.clone();
        bad_magic[0] ^= 0x01;
        assert!(SettlementStatementV1::decode(&bad_magic).is_err());

        // Payout +1 sat breaks conservation and fails closed
        let mut bad_stmt = stmt.clone();
        bad_stmt.long_net_sats += 1;
        assert!(bad_stmt.encode().is_err());

        // Sub-dust non-zero payout rejected (PQ-C08 prevention)
        let mut dust_stmt = stmt.clone();
        dust_stmt.long_net_sats = 400;
        dust_stmt.short_net_sats =
            dust_stmt.funded_sats - 400 - dust_stmt.anchor_sats - dust_stmt.fee_sats;
        assert!(dust_stmt.encode().is_err());
    }

    #[test]
    fn test_all_four_nist_pq_suites_and_downgrade_rejection() {
        for suite in PqSuite::ALL {
            let (intent, stmt, auth, _, _, _) = build_valid_fixture(suite);
            let v = verify_participant_auth_predicate(
                &intent,
                &auth,
                &stmt.auth_commitment_digest,
                false,
            )
            .unwrap();
            assert!(v.passed);
            assert!(!v.verified_by_stock_bitcoin_script);

            // Classical-only downgrade (empty PQ sig) MUST fail closed (PQ-C02)
            let mut downgraded = auth.clone();
            downgraded.long_sig_bytes.clear();
            assert!(
                verify_participant_auth_predicate(
                    &intent,
                    &downgraded,
                    &stmt.auth_commitment_digest,
                    false
                )
                .is_err()
            );

            // Single-bit signature corruption MUST fail
            let mut corrupted = auth.clone();
            corrupted.short_sig_bytes[0] ^= 0x01;
            assert!(
                verify_participant_auth_predicate(
                    &intent,
                    &corrupted,
                    &stmt.auth_commitment_digest,
                    false
                )
                .is_err()
            );
        }
    }

    #[test]
    fn test_oracle_quorum_duplicate_rejection_and_equivocation_halt() {
        let (intent, stmt, _, quorum, att, _) = build_valid_fixture(PqSuite::MlDsa44);
        let v = verify_oracle_evidence_predicate(
            &quorum.policy,
            &att,
            &intent.event_id,
            intent.maturity_unix,
            stmt.settlement_price_usd,
            &stmt.oracle_evidence_digest,
            &[],
        )
        .unwrap();
        assert!(v.passed);
        assert!(v.external_oracle_trust_assumed);

        // Duplicate member IDs [1, 1, 1] MUST fail (PQ-H05)
        let mut dup = att.clone();
        let v0 = dup.votes[0].clone();
        dup.votes = vec![v0.clone(), v0.clone(), v0];
        assert!(
            verify_oracle_evidence_predicate(
                &quorum.policy,
                &dup,
                &intent.event_id,
                intent.maturity_unix,
                stmt.settlement_price_usd,
                &dup.evidence_digest(),
                &[],
            )
            .is_err()
        );

        // Equivocation: member 3 signs a conflicting price -> MUST halt fail-closed
        let (conflicting, _) = quorum
            .attest_price(
                &[2, 3, 4],
                &intent.event_id,
                intent.maturity_unix,
                intent.maturity_unix + 3,
                95_000,
                sha256(b"conflicting-feed"),
            )
            .unwrap();
        let eq = detect_oracle_equivocation(&quorum.policy, &[att.clone(), conflicting.clone()])
            .unwrap_err();
        assert_eq!(eq.member_id, 3);
        assert!(
            verify_oracle_evidence_predicate(
                &quorum.policy,
                &att,
                &intent.event_id,
                intent.maturity_unix,
                stmt.settlement_price_usd,
                &stmt.oracle_evidence_digest,
                &[conflicting],
            )
            .is_err()
        );

        // Insufficient quorum (2 < 3) MUST fail
        let mut under = att.clone();
        under.votes.pop();
        let _ = PqOracleVote {
            member_id: 99,
            sig_bytes: vec![],
        };
        assert!(
            verify_oracle_evidence_predicate(
                &quorum.policy,
                &under,
                &intent.event_id,
                intent.maturity_unix,
                stmt.settlement_price_usd,
                &under.evidence_digest(),
                &[],
            )
            .is_err()
        );
    }

    #[test]
    fn test_whir_r1cs_proof_roundtrip_soundness_gate_and_negative_controls() {
        let (intent, mut stmt, auth, quorum, att, mut btc_ev) = build_valid_fixture(PqSuite::MlDsa44);

        // Check R1CS satisfaction across all 5 fixed synthetic contracts
        for case in fixed_synthetic_contracts() {
            let spec = case.spec();
            let alloc = compute_net_payout_allocation(
                &spec,
                case.settlement_price_usd,
                case.fee_sats,
                case.anchor_sats,
            )
            .unwrap();
            let mut s = stmt.clone();
            s.funded_sats = spec.total_collateral_sats();
            s.usd_notional = spec.usd_notional;
            s.entry_price_usd = spec.entry_price_usd;
            s.long_margin_sats = spec.long_margin_sats;
            s.short_margin_sats = spec.short_margin_sats;
            s.settlement_price_usd = case.settlement_price_usd;
            s.long_payout_sats = alloc.gross_split.long_sats;
            s.short_payout_sats = alloc.gross_split.short_sats;
            s.long_net_sats = alloc.long_net_sats;
            s.short_net_sats = alloc.short_net_sats;
            s.anchor_sats = case.anchor_sats;
            s.fee_sats = case.fee_sats;
            s.max_fee_sats = case.max_fee_sats;
            build_settlement_batch_r1cs(std::slice::from_ref(&s))
                .expect("R1CS must satisfy every synthetic contract");
        }

        // Negative R1CS check: +1/-1 sat payout tamper fails R1CS satisfaction immediately
        let mut tampered_r1cs = stmt.clone();
        tampered_r1cs.long_payout_sats += 1;
        tampered_r1cs.short_payout_sats -= 1;
        assert!(build_settlement_batch_r1cs(std::slice::from_ref(&tampered_r1cs)).is_err());

        let p1 = verify_state_validity_predicate(&intent, &stmt).unwrap();
        assert!(p1.passed);
        assert_eq!(p1.conservation_delta_sats, 0);

        // Real Spartan-WHIR setup + prove + cold verify + 16 SHZW01 parser controls
        let keys = PreparedWhirKeys::setup_for_template(
            std::slice::from_ref(&stmt),
            CircuitProfile::R1F64P16,
            REL_PQ_PROOF_SETTLEMENT_K1_ID,
        )
        .unwrap();
        assert!(keys.soundness_report.gate_passed);
        assert!(
            keys.soundness_report
                .layer_1_interactive_rs_iop
                .interactive_union_bound_bits
                >= 100.0
        );
        assert!(
            !keys
                .soundness_report
                .layer_3_hash_commitments
                .meets_128bit_pq_collision_bound
        );

        stmt.verifier_config_id = sha256(keys.vk_sha256.as_bytes());
        // Refresh the mock assertion tx OP_RETURN anchor after pinning verifier_config_id
        let mut updated_assert = vec![0x02, 0x00, 0x00, 0x00];
        updated_assert.extend_from_slice(&op_return_anchor_spk(&stmt.op_return_payload().unwrap()));
        btc_ev.assertion_tx_hex = hex::encode(&updated_assert);
        let proved = prove_settlement_whir(&keys, std::slice::from_ref(&stmt)).unwrap();

        // All 16 malformed SHZW01 parser controls MUST pass (every mutation rejected with exit 2)
        let rejected_count = run_shzw01_parser_controls(&proved.envelope_bytes).unwrap();
        assert_eq!(rejected_count, 16);

        // Cold verification passes
        let verified = verify_settlement_whir_cold(
            &proved.envelope_bytes,
            &keys.vk_bytes,
            Some(&keys.vk_sha256),
            std::slice::from_ref(&stmt),
            true,
        )
        .unwrap();
        assert!(verified.receipt.honesty.offchain_whir_proof_verified);
        assert!(!verified.receipt.honesty.bitvm3_onchain_verified);
        assert!(!verified.receipt.honesty.custody_authorized);

        // Tampered proof byte fails with CryptoRejected (exit 3)
        let mut bad_env = proved.envelope_bytes.clone();
        let last = bad_env.len() - 1;
        bad_env[last] ^= 0x01;
        let (code, _) = verify_settlement_whir_cold(
            &bad_env,
            &keys.vk_bytes,
            Some(&keys.vk_sha256),
            std::slice::from_ref(&stmt),
            false,
        )
        .unwrap_err();
        assert!(matches!(
            code,
            VerifyExitCode::CryptoRejected | VerifyExitCode::ParserRejected
        ));

        // Full 4-predicate bundle verification + Data-Availability fail-closed check
        let mut bundle = ProofSettlementBundleV1 {
            schema: PROOF_SETTLEMENT_BUNDLE_SCHEMA.to_owned(),
            case_id: "C1_PERP_10X_LONG_WIN".to_owned(),
            intent,
            statement: stmt,
            auth_evidence: Some(auth),
            oracle_policy: quorum.policy,
            oracle_attestation: Some(att),
            conflicting_oracle_observations: vec![],
            bitcoin_evidence: btc_ev,
            whir_envelope_hex: Some(hex::encode(&proved.envelope_bytes)),
            expected_vk_sha256: keys.vk_sha256.clone(),
            require_hybrid_auth: false,
            strict_interactive_soundness: true,
        };
        let rep = verify_proof_settlement_bundle(&bundle, &keys.vk_bytes);
        assert!(rep.accepted, "expected acceptance: {:?}", rep.rejection_reason);
        assert!(!rep.boundary_flags.stock_consensus_verifies_whir_proof);
        assert!(!rep.boundary_flags.custody_authorized);

        // Withholding proof envelope -> fail-closed DATA_UNAVAILABLE
        bundle.whir_envelope_hex = None;
        let withheld = verify_proof_settlement_bundle(&bundle, &keys.vk_bytes);
        assert!(!withheld.accepted);
        assert!(
            withheld
                .rejection_reason
                .as_deref()
                .unwrap_or("")
                .contains("DATA_UNAVAILABLE")
        );
    }
}
