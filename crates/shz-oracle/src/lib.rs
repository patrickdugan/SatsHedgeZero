//! `shz-oracle` — Pluggable oracle feeds (`TradeLayer` L1 VWAP + `Pyth` et al. NEAR Borsh relay),
//! `t-of-n` FROST state oracle confederation, and NEAR-compatible bonded fraud proofs.

pub mod fraud_proofs;
pub mod chainlink_streams;
pub mod collator;
pub mod frost;
pub mod hft_packets;
pub mod live_relayer;
pub mod optimistic_near_verifier;
pub mod pyth_lazer;
pub mod pyth_near_relay;
pub mod tradelayer;

use shz_dlc::DlcError;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OracleError {
    #[error("DLC cryptographic error: {0}")]
    Dlc(#[from] DlcError),
    #[error("insufficient TradeLayer liquidity: got {fills} qualifying fills, need {required}")]
    InsufficientLiquidity { fills: usize, required: usize },
    #[error("insufficient oracle quorum: got {got}, required {required}")]
    InsufficientQuorum { got: usize, required: usize },
    #[error("untrusted or duplicate oracle feed signer")]
    UntrustedFeedSigner,
    #[error("stale oracle observation outside allowed window")]
    StaleObservation,
    #[error("feed confidence interval {conf_bps}bps exceeds max {max_bps}bps")]
    ConfidenceTooWide { conf_bps: u64, max_bps: u64 },
    #[error("invalid feed observation: {0}")]
    InvalidObservation(&'static str),
    #[error("invalid FROST signing set: {0}")]
    InvalidFrostSigningSet(&'static str),
    #[error("Byzantine partial signature detected from signer_id {signer_id}")]
    ByzantineFrostShare { signer_id: u16 },
    #[error("bonded oracle vault has already been slashed")]
    VaultAlreadySlashed,
    #[error("fraud proof rejected: {0}")]
    FraudProofRejected(&'static str),
}

#[cfg(test)]
mod tests {
    use super::{
        fraud_proofs::{
            CanonicalReferenceEvidence, DeviationFraudProof, EquivocationFraudProof,
            NearBondedOracleVault, VictimRestitutionClaim,
        },
        frost::FrostConfederation,
        pyth_near_relay::{
            PYTH_BTC_USD_FEED_ID, RelayProviderKind, RelayQuorumPolicy, SignedFeedObservation,
            assemble_near_relay_envelope,
        },
        tradelayer::{TradeLayerFill, TradeLayerVwapConfig, build_tradelayer_vwap_proof},
    };
    use shz_dlc::pubkey_x_from_secret;
    use shz_margin::InverseContractSpec;

    #[test]
    fn test_tradelayer_vwap_wash_filter_and_merkle_proofs() {
        let witness_1 = [0x21u8; 32];
        let witness_2 = [0x22u8; 32];
        let trusted = [
            pubkey_x_from_secret(&witness_1).unwrap(),
            pubkey_x_from_secret(&witness_2).unwrap(),
        ];

        let fills = vec![
            TradeLayerFill {
                txid: [1u8; 32],
                block_height: 880_001,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 100_000,
                volume_sats: 2_000_000,
                maker_id: [0x01; 20],
                taker_id: [0x02; 20],
            },
            TradeLayerFill {
                txid: [2u8; 32],
                block_height: 880_002,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 101_000,
                volume_sats: 6_000_000,
                maker_id: [0x03; 20],
                taker_id: [0x04; 20],
            },
            // Self-cross wash trade at fake $50,000 -> MUST be filtered out!
            TradeLayerFill {
                txid: [3u8; 32],
                block_height: 880_002,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 50_000,
                volume_sats: 99_000_000,
                maker_id: [0x09; 20],
                taker_id: [0x09; 20],
            },
            // Manipulation spike at $250,000 -> filtered by median outlier circuit breaker!
            TradeLayerFill {
                txid: [4u8; 32],
                block_height: 880_003,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 250_000,
                volume_sats: 500_000,
                maker_id: [0x05; 20],
                taker_id: [0x06; 20],
            },
            TradeLayerFill {
                txid: [5u8; 32],
                block_height: 880_003,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 100_500,
                volume_sats: 2_000_000,
                maker_id: [0x07; 20],
                taker_id: [0x08; 20],
            },
        ];

        let cfg = TradeLayerVwapConfig::default();
        let (proof, merkle_proofs) = build_tradelayer_vwap_proof(
            "TL-BTC/USD",
            880_000,
            880_005,
            1_795_000_000,
            &fills,
            &cfg,
            &[witness_1, witness_2],
        )
        .unwrap();

        // Qualifying fills: 2M @ 100k + 6M @ 101k + 2M @ 100.5k = 1,007,000M / 10M = $100,700!
        assert_eq!(proof.qualifying_fill_count, 3);
        assert_eq!(proof.vwap_price_usd, 100_700);
        proof.verify_witness_quorum(&trusted, 2).unwrap();
        for mp in &merkle_proofs {
            assert!(mp.verify(&proof.fills_merkle_root));
        }
    }

    #[test]
    fn test_frost_3_of_5_equivocation_extracts_secret_key_and_slashes_bond() {
        let frost = FrostConfederation::keygen_deterministic(3, 5, &[0x42u8; 32]).unwrap();
        let nonce_state = frost
            .announce_event("BTC-USD-2026-11-23", 1_795_000_000, 20, &[0x77u8; 32])
            .unwrap();

        // Signer subset {1, 3, 5} signs bit 0 on digit 4, while subset {2, 3, 4} signs bit 1 on digit 4!
        let sig_zero = frost
            .threshold_sign_digit(&nonce_state, &[1, 3, 5], 4, 0)
            .unwrap();
        let sig_one = frost
            .threshold_sign_digit(&nonce_state, &[2, 3, 4], 4, 1)
            .unwrap();

        let mut vault = NearBondedOracleVault::new(
            frost.group_pubkey_x,
            10_000_000_000_000_000_000_000_000_000u128, // 10,000 NEAR
            50_000_000,                                 // 0.5 BTC slash bond
            150,
            120,
            1_000_000_000_000_000_000u128,
        );

        let eq_proof = EquivocationFraudProof {
            announcement: nonce_state.announcement.clone(),
            digit_idx: 4,
            sig_bit_zero: sig_zero,
            sig_bit_one: sig_one,
            challenger_near_account: "watchdog.near".into(),
        };

        // Verify Borsh round-trip compatibility on the fraud proof!
        let borsh_bytes = borsh::to_vec(&eq_proof).unwrap();
        let decoded: EquivocationFraudProof = borsh::from_slice(&borsh_bytes).unwrap();

        let verdict = vault.submit_equivocation_fraud_proof(&decoded).unwrap();
        assert!(vault.is_slashed);
        let extracted_sk = verdict.extracted_btc_slash_secret_key.unwrap();
        assert_eq!(pubkey_x_from_secret(&extracted_sk).unwrap(), frost.group_pubkey_x);
    }

    #[test]
    fn test_deviation_fraud_proof_pyth_and_tradelayer_slashes_cheating_frost() {
        let frost = FrostConfederation::keygen_deterministic(3, 5, &[0x55u8; 32]).unwrap();
        let maturity = 1_795_000_000u64;
        let nonce_state = frost
            .announce_event("BTC-USD-PERP-EPOCH-99", maturity, 20, &[0x88u8; 32])
            .unwrap();

        // Colluding 3-of-5 FROST signers {2, 4, 5} attest a manipulated crash price of $88,000
        // (without double-signing any nonce!) when real market price is $100,400!
        let dishonest_attestation = frost
            .threshold_attest_price(&nonce_state, &[2, 4, 5], maturity, 88_000)
            .unwrap();

        // Canonical Pyth + Switchboard relay observations at $100,400:
        let pyth_sk = [0x61u8; 32];
        let swb_sk = [0x62u8; 32];
        let guardians = vec![
            (RelayProviderKind::Pyth, pubkey_x_from_secret(&pyth_sk).unwrap()),
            (
                RelayProviderKind::Switchboard,
                pubkey_x_from_secret(&swb_sk).unwrap(),
            ),
        ];
        let obs_pyth = SignedFeedObservation::new_signed(
            RelayProviderKind::Pyth,
            PYTH_BTC_USD_FEED_ID,
            10_040_000_000_000, // $100,400 * 10^8
            2_500_000_000,      // $25 confidence (~2.5 bps)
            -8,
            10_038_000_000_000,
            maturity - 2,
            &pyth_sk,
        )
        .unwrap();
        let obs_swb = SignedFeedObservation::new_signed(
            RelayProviderKind::Switchboard,
            PYTH_BTC_USD_FEED_ID,
            10_042_000_000_000, // $100,420 * 10^8
            3_000_000_000,
            -8,
            10_040_000_000_000,
            maturity - 1,
            &swb_sk,
        )
        .unwrap();

        let policy = RelayQuorumPolicy::default();
        let relay_env = assemble_near_relay_envelope(
            "shz-oracle-guard.near",
            maturity,
            vec![obs_pyth, obs_swb],
            &guardians,
            &policy,
        )
        .unwrap();

        // Borsh wire round-trip check
        let env_bytes = relay_env.to_borsh_bytes();
        let relay_decoded =
            super::pyth_near_relay::NearRelayEnvelope::from_borsh_bytes(&env_bytes).unwrap();
        assert_eq!(relay_decoded.median_price_usd, 100_410);

        // Victim Long had $1,000 10x contract entered at $100,000 (wiped out by fake $88,000!).
        let victim_spec =
            InverseContractSpec::from_leverages_v0(1_000, 100_000, 100_000, 100_000).unwrap();

        let dev_proof = DeviationFraudProof {
            announcement: nonce_state.announcement.clone(),
            dishonest_attestation,
            reference_evidence: CanonicalReferenceEvidence::NearPythRelay(relay_decoded),
            challenger_near_account: "watcher.near".into(),
            victim_claim: Some(VictimRestitutionClaim {
                victim_near_account: "alice-trader.near".into(),
                victim_is_long: true,
                contract_spec: victim_spec,
            }),
        };

        let mut vault = NearBondedOracleVault::new(
            frost.group_pubkey_x,
            5_000_000_000_000_000_000_000_000_000u128, // 5,000 NEAR bond
            25_000_000,
            150, // 1.50% max deviation
            120,
            10_000_000_000_000_000_000u128, // 0.01 NEAR per satoshi
        );

        let verdict = vault
            .submit_deviation_fraud_proof(&dev_proof, &guardians, &policy, &[], 0)
            .unwrap();
        assert!(vault.is_slashed);
        assert!(verdict.deviation_bps > 1_200); // >12% manipulation caught
        assert_eq!(verdict.victim_shortfall_sats, 104_083); // 100k margin + 4,083 sats honest profit!
        assert!(verdict.victim_restitution_yocto_near > 0);
    }

    #[test]
    fn test_native_pyth_pro_ed25519_and_tradelayer_dual_consensus_slashing() {
        use super::pyth_lazer::{
            PinnedPythSignerRegistry, PythProBtcUsdPolicy,
            build_signed_pyth_pro_btc_usd_envelope,
        };

        let frost = FrostConfederation::keygen_deterministic(3, 5, &[0x56u8; 32]).unwrap();
        let maturity = 1_795_000_010u64;
        let nonce_state = frost
            .announce_event("BTC-USD-NATIVE-PYTH-PRO-1", maturity, 20, &[0x89u8; 32])
            .unwrap();
        let dishonest_attestation = frost
            .threshold_attest_price(&nonce_state, &[1, 2, 3], maturity, 90_000)
            .unwrap();

        // Native Ed25519 Pyth Pro Solana envelope at $100,500 (feed_id = 1, channel = 3)
        let (raw_pyth, pyth_pk) = build_signed_pyth_pro_btc_usd_envelope(
            &[0x71u8; 32],
            maturity * 1_000_000,
            maturity * 1_000_000,
            3,
            1,
            10_050_000_000_000,
            -8,
            1_500_000_000,
        );
        let pyth_reg = PinnedPythSignerRegistry::new_static(vec![pyth_pk]).unwrap();

        // Independent TradeLayer L1 VWAP proof at $100,600
        let w1 = [0x31u8; 32];
        let w2 = [0x32u8; 32];
        let tl_trusted = [
            pubkey_x_from_secret(&w1).unwrap(),
            pubkey_x_from_secret(&w2).unwrap(),
        ];
        let fills = vec![
            TradeLayerFill {
                txid: [10u8; 32],
                block_height: 880_010,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 100_600,
                volume_sats: 4_000_000,
                maker_id: [1; 20],
                taker_id: [2; 20],
            },
            TradeLayerFill {
                txid: [11u8; 32],
                block_height: 880_011,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 100_600,
                volume_sats: 4_000_000,
                maker_id: [3; 20],
                taker_id: [4; 20],
            },
            TradeLayerFill {
                txid: [12u8; 32],
                block_height: 880_012,
                property_pair: "TL-BTC/USD".into(),
                price_usd: 100_600,
                volume_sats: 4_000_000,
                maker_id: [5; 20],
                taker_id: [6; 20],
            },
        ];
        let (tl_proof, _) = build_tradelayer_vwap_proof(
            "TL-BTC/USD",
            880_010,
            880_012,
            maturity,
            &fills,
            &TradeLayerVwapConfig::default(),
            &[w1, w2],
        )
        .unwrap();

        let dev_proof = DeviationFraudProof {
            announcement: nonce_state.announcement.clone(),
            dishonest_attestation,
            reference_evidence: CanonicalReferenceEvidence::NativePythProDualConsensus {
                raw_pyth_solana_envelope: raw_pyth,
                tradelayer: tl_proof,
            },
            challenger_near_account: "watchdog.near".into(),
            victim_claim: None,
        };

        let mut vault = NearBondedOracleVault::new(
            frost.group_pubkey_x,
            5_000_000_000_000_000_000_000_000_000u128,
            25_000_000,
            150,
            120,
            10_000_000_000_000_000u128,
        );
        let verdict = vault
            .submit_native_pyth_pro_deviation_fraud_proof(
                &dev_proof,
                &pyth_reg,
                &PythProBtcUsdPolicy::default(),
                &tl_trusted,
                2,
                100, // <= 1.00% max disagreement between Pyth Pro ($100,500) and TradeLayer ($100,600)
            )
            .unwrap();
        assert!(vault.is_slashed);
        assert_eq!(verdict.canonical_price_usd, 100_550);
        assert!(verdict.deviation_bps > 1_000);
    }

    #[test]
    fn test_optimistic_near_bisection_and_200ms_rolling_relayer() {
        use super::live_relayer::{OracleTickSourceMode, RollingOracleAggregator};
        use super::optimistic_near_verifier::{
            OptimisticCheckpointSession, OptimisticSessionStatus,
        };

        // 1. Happy-path single-tx finalize + 11-step interactive bisection over 1,129 chunks
        let mut happy = OptimisticCheckpointSession::propose(
            498_000,
            [0xaa; 32],
            [0xbb; 32],
            "relayer.near",
            100,
            100,
            1_129,
            [0xcc; 32],
            1_000,
            50,
        )
        .unwrap();
        assert!(happy.finalize_unchallenged(1_049).is_err());
        happy.finalize_unchallenged(1_050).unwrap();
        assert_eq!(happy.status, OptimisticSessionStatus::FinalizedCanonical);

        let mut disputed = OptimisticCheckpointSession::propose(
            498_008,
            [0x11; 32],
            [0x22; 32],
            "bad-proposer.near",
            100,
            100,
            1_129,
            [0x33; 32],
            2_000,
            50,
        )
        .unwrap();
        disputed
            .open_challenge("watchdog.near", 100, 2_010)
            .unwrap();
        let mut rounds = 0usize;
        loop {
            let (lo, hi) = disputed.bisect_midpoint(rounds.is_multiple_of(2)).unwrap();
            rounds += 1;
            if hi - lo == 1 {
                break;
            }
        }
        assert!(rounds <= 11);
        let outcome = disputed
            .resolve_single_step_chunk(&[0x99; 32], &[0x77; 32])
            .unwrap();
        assert!(matches!(
            outcome,
            OptimisticSessionStatus::SlashedProposer { .. }
        ));

        // 2. Rolling 200ms relayer sealing an 8-hour SHZIDX01 checkpoint
        let mut agg = RollingOracleAggregator::new([0x06; 32], 50);
        for h in 0..8u64 {
            let t = agg.ingest_tick(
                1_795_500_000_000 + h * 200,
                10_000_050_000_000,
                9_999_950_000_000,
                OracleTickSourceMode::DeterministicSignedSim,
            );
            assert!(t.status_valid);
            let ckpt = agg.seal_hour_from_latest(500_000 + h);
            if h < 7 {
                assert!(ckpt.is_none());
            } else {
                let c = ckpt.unwrap();
                assert_eq!(c.valid_hours, 8);
                assert_eq!(c.shzidx01_payload_hex.len(), 80); // 40 bytes = 80 hex chars
            }
        }
    }

    #[test]
    fn test_oracle_security_regressions() {
        use super::frost::lagrange_coeff_at_zero;
        use super::optimistic_near_verifier::OptimisticCheckpointSession;
        use super::pyth_lazer::{PinnedPythSignerEntry, PinnedPythSignerRegistry};
        use super::pyth_near_relay::{NearRelayEnvelope, RelayProviderKind, RelayQuorumPolicy, SignedFeedObservation};
        use super::tradelayer::{TradeLayerVwapConfig, build_tradelayer_vwap_proof};
        use ed25519_dalek::SigningKey;

        // 1. FROST rejects duplicate signer IDs, OOB digit_idx, and non-binary bit_value
        assert!(lagrange_coeff_at_zero(1, &[1, 1, 2]).is_err());
        assert!(lagrange_coeff_at_zero(1, &[1, 2, 2]).is_err());
        let frost = FrostConfederation::keygen_deterministic(3, 5, &[0x41; 32]).unwrap();
        let ns = frost.announce_event("EVT-SEC", 1_700_000_000, 16, &[0x42; 32]).unwrap();
        assert!(frost.threshold_sign_digit(&ns, &[1, 2, 2], 0, 0).is_err());
        assert!(frost.threshold_sign_digit(&ns, &[1, 2, 3], 16, 0).is_err());
        assert!(frost.threshold_sign_digit(&ns, &[1, 2, 3], 0, 2).is_err());

        // 2. Relay confidence bps saturates rather than wrapping mod 2^64, and i32::MIN expo does not panic
        let g_sk = [0x51; 32];
        let obs_wrap = SignedFeedObservation::new_signed(
            RelayProviderKind::Pyth,
            [0x01; 32],
            1,
            (1u64 << 61) + 100, // conf * 10_000 > u64::MAX
            0,
            1,
            1_700_000_000,
            &g_sk,
        )
        .unwrap();
        let (_, conf_bps) = obs_wrap.normalized_usd_and_conf_bps().unwrap();
        assert_eq!(conf_bps, u64::MAX);

        let obs_min_expo = SignedFeedObservation::new_signed(
            RelayProviderKind::Pyth,
            [0x01; 32],
            100_000,
            1,
            i32::MIN,
            100_000,
            1_700_000_000,
            &g_sk,
        )
        .unwrap();
        assert!(obs_min_expo.normalized_usd_and_conf_bps().is_err());

        let empty_env = NearRelayEnvelope {
            borsh_schema_version: 1,
            near_verifier_contract: "oracle.near".into(),
            reference_timestamp_unix: 1_700_000_000,
            median_price_usd: 0,
            aggregate_conf_bps: 0,
            observations: vec![],
        };
        let zero_policy = RelayQuorumPolicy {
            min_distinct_providers: 0,
            require_pyth_primary: false,
            max_conf_bps: 100,
            max_staleness_secs: 60,
        };
        assert!(empty_env.verify(&[], &zero_policy).is_err());

        // 3. Duplicate governance guardians rejected in PinnedPythSignerRegistry::new_governed
        let gk = SigningKey::from_bytes(&[0x61; 32]).verifying_key().to_bytes();
        let sk = SigningKey::from_bytes(&[0x62; 32]).verifying_key().to_bytes();
        assert!(PinnedPythSignerRegistry::new_governed(
            2,
            vec![gk, gk],
            vec![PinnedPythSignerEntry {
                pubkey: sk,
                valid_from_us: 0,
                valid_until_us: None,
                revoked: false,
            }],
        )
        .is_err());

        // 4. TradeLayer VWAP rejects zero fills even if min_qualifying_fills == 0
        let cfg = TradeLayerVwapConfig {
            min_qualifying_fills: 0,
            ..TradeLayerVwapConfig::default()
        };
        assert!(build_tradelayer_vwap_proof("TL-BTC/USD", 1, 10, 100, &[], &cfg, &[]).is_err());

        // 5. Optimistic NEAR checkpoint deadline addition checks overflow
        assert!(OptimisticCheckpointSession::propose(
            1,
            [0xaa; 32],
            [0xbb; 32],
            "p.near",
            100,
            10,
            4,
            [0xcc; 32],
            u64::MAX - 5,
            10,
        )
        .is_err());

        // 6. Extreme attested price cannot wrap deviation_bps mod 2^64 to evade slashing
        let oracle_sk = [0x71; 32];
        let oracle_pk = shz_dlc::pubkey_x_from_secret(&oracle_sk).unwrap();
        let maturity = 1_700_000_000u64;
        // 1 + ceil(2^64 / 10_000) -> (diff * 10_000) mod 2^64 would wrap near 0 without u128 check!
        let wrapped_price = 1_844_674_407_370_957u64;
        let bits = shz_margin::decompose_price_bits(wrapped_price, 52);
        let mut digit_nonces_x = Vec::with_capacity(52);
        let mut digit_signatures = Vec::with_capacity(52);
        for (j, &bit) in bits.iter().enumerate() {
            let msg = shz_dlc::oracle_digit_message("EVT-WRAP", j as u8, bit);
            let sig = shz_dlc::bip340_sign(&oracle_sk, &msg).unwrap();
            digit_nonces_x.push(sig.r_x);
            digit_signatures.push(sig);
        }
        let ann = shz_dlc::OracleAnnouncement {
            event_id: "EVT-WRAP".into(),
            maturity_unix: maturity,
            oracle_pubkey_x: oracle_pk,
            digit_nonces_x,
        };
        let att = shz_dlc::OracleAttestation {
            event_id: "EVT-WRAP".into(),
            attested_timestamp_unix: maturity,
            price_usd: wrapped_price,
            digit_bits: bits,
            digit_signatures,
        };
        let g1_sk = [0x72; 32];
        let g1_pk = shz_dlc::pubkey_x_from_secret(&g1_sk).unwrap();
        let obs1 = SignedFeedObservation::new_signed(
            RelayProviderKind::Pyth,
            [0x01; 32],
            1,
            0,
            0,
            1,
            maturity,
            &g1_sk,
        )
        .unwrap();
        let relay_policy = RelayQuorumPolicy {
            min_distinct_providers: 1,
            require_pyth_primary: true,
            max_conf_bps: 100,
            max_staleness_secs: 60,
        };
        let trusted = vec![(RelayProviderKind::Pyth, g1_pk)];
        let env = super::pyth_near_relay::assemble_near_relay_envelope(
            "oracle.near",
            maturity,
            vec![obs1],
            &trusted,
            &relay_policy,
        )
        .unwrap();
        let proof = DeviationFraudProof {
            announcement: ann,
            dishonest_attestation: att,
            reference_evidence: CanonicalReferenceEvidence::NearPythRelay(env),
            challenger_near_account: "watchdog.near".into(),
            victim_claim: None,
        };
        let mut vault = NearBondedOracleVault::new(oracle_pk, 1_000_000, 10_000, 150, 120, 1);
        let verdict = vault
            .submit_deviation_fraud_proof(&proof, &trusted, &relay_policy, &[], 0)
            .unwrap();
        assert!(vault.is_slashed);
        assert_eq!(verdict.deviation_bps, u64::MAX);
    }
}
