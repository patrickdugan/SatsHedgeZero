//! Public synthetic keys and an isolated-regtest adapter. The production router never calls it.

use fips205::{
    slh_dsa_shake_128f::KG,
    traits::{KeyGen, SerDes, Signer},
};
use k256::schnorr;
use rand_core::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use shz_dlc::{BtcOutPoint, tagged_hash};
use shz_margin::{CollateralAsset, InverseContractSpec, ZeroFeePolicy};
use shz_nova_bitvm::{
    BitcoinNetworkCode, UtxoRefL2SettlementStatementV0, pqsb_binding::PqsbProofBinding,
};
use shz_utxoref::{
    authorization::{Challenge, Evidence, Hybrid, Scheme, Schnorr, Verifier},
    pnl_batch::{
        AccountRecord, FundedVaultUtxo, NettingSetSpec, PermittedRoute, PnlBatchSnapshotV1,
        RealizedObligation, RouteTarget, VaultRecord,
    },
    pqsb_reserve::{
        self, ChainObservation, Configuration, Enrollment, Event, Frozen, Hash, LegacyVerifier,
        Parameters, Regtest, Rollover, ScriptVerifier, Terms,
        policy::{
            APPROVAL_CONTEXT, Approval, Contract, Member, Path, ProofVerifier, Roster, Route,
            VerifiedFacts,
        },
    },
};
use std::{
    error::Error,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    pqsb: Configuration,
    chain: String,
    network_active: bool,
    genesis: String,
    height: u32,
    funding_confirmations: u32,
    funding_txid: String,
    funding_vout: u32,
    funding_sats: u64,
    funding_script: String,
    pool: String,
    next_pool: String,
    next_script: String,
    payout_script: String,
    parent_fee_sats: u64,
    artifact: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRequest {
    #[serde(default)]
    pqsb: Configuration,
    chain: String,
    network_active: bool,
    genesis: String,
    funding_txid: String,
    funding_vout: u32,
    funding_sats: u64,
    funding_script: String,
    template: String,
    artifact: String,
}

fn hash(value: &str) -> Result<Hash> {
    hex::decode(value)?
        .try_into()
        .map_err(|_| "expected 32-byte hexadecimal value".into())
}

struct FixtureProof(Schnorr);

impl ProofVerifier for FixtureProof {
    fn verify(
        &self,
        statement: &Hash,
        proof: &[u8],
    ) -> std::result::Result<(), pqsb_reserve::Error> {
        self.0
            .verify(
                Challenge {
                    digest: statement,
                    artifact: None,
                },
                Evidence::Signature(proof),
            )
            .map_err(|_| pqsb_reserve::Error::Authorization)
    }
}

struct CoreScript(PathBuf);

impl ScriptVerifier for CoreScript {
    fn verify_input(&self, coin: &FundedVaultUtxo, raw: &[u8]) -> bool {
        (|| -> Result<bool> {
            let mut child = Command::new(&self.0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            writeln!(
                child.stdin.take().ok_or("verifier has no input")?,
                "{} {} {} 0",
                hex::encode(&coin.script_pubkey),
                coin.sats,
                hex::encode(raw)
            )?;
            let result = child.wait_with_output()?;
            Ok(result.status.success() && result.stdout == b"1\n")
        })()
        .unwrap_or(false)
    }
}

fn verify_legacy(req: LegacyRequest, verifier: PathBuf) -> Result<Value> {
    let chain = Regtest::checked(
        req.pqsb,
        &req.chain,
        req.network_active,
        &req.genesis,
        [1; 32],
    )?;
    let coin = FundedVaultUtxo {
        outpoint: BtcOutPoint {
            txid: hash(&req.funding_txid)?,
            vout: req.funding_vout,
        },
        sats: req.funding_sats,
        script_pubkey: hex::decode(req.funding_script)?,
    };
    let core = CoreScript(verifier);
    let legacy = LegacyVerifier::new(&chain, &coin, &hex::decode(req.template)?, &core)?;
    let raw = hex::decode(req.artifact)?;
    let challenge = Challenge {
        digest: legacy.digest(),
        artifact: Some(&raw),
    };
    let local = schnorr::SigningKey::from_bytes(&[52; 32])?;
    let classical = Schnorr(*local.verifying_key());
    let signature = local.sign_raw(challenge.digest, &[53; 32])?.to_bytes();
    let hybrid = Hybrid(&classical, &legacy);
    assert!(hybrid.verify(challenge, Evidence::Bitcoin).is_err());
    hybrid.verify(
        challenge,
        Evidence::And(&Evidence::Signature(&signature), &Evidence::Bitcoin),
    )?;
    Ok(
        json!({"verified": true, "scheme": legacy.scheme(), "nonstandard": true, "broadcast": false, "hybrid_policy_checked": true}),
    )
}

fn run(req: Request, verifier: Option<PathBuf>) -> Result<Value> {
    let deployment = tagged_hash(b"SHZ/PQSB02/regtest/v1", b"synthetic inverse clearing");
    let chain = Regtest::checked(
        req.pqsb,
        &req.chain,
        req.network_active,
        &req.genesis,
        deployment,
    )?;
    let coin = FundedVaultUtxo {
        outpoint: BtcOutPoint {
            txid: hash(&req.funding_txid)?,
            vout: req.funding_vout,
        },
        sats: req.funding_sats,
        script_pubkey: hex::decode(req.funding_script)?,
    };
    let enrollment = Enrollment {
        funding: coin.clone(),
        scheme: Scheme::PqsbSegwit,
        pool: hash(&req.pool)?,
        parameters: Parameters::REGTEST_64,
    };
    let rollover = Rollover {
        pool: hash(&req.next_pool)?,
        script: hex::decode(req.next_script)?,
    };
    let margin = coin
        .sats
        .checked_sub(req.parent_fee_sats)
        .ok_or("fee exceeds available balance")?;
    let inverse = InverseContractSpec {
        usd_notional: 10,
        entry_price_usd: 50_000,
        long_margin_sats: margin / 2,
        short_margin_sats: margin - margin / 2,
        collateral: CollateralAsset::VanillaBtc,
        fee_policy: ZeroFeePolicy::ZERO,
    };
    inverse.validate_v0()?;
    let previous = tagged_hash(
        b"SHZ/PQSB02/open-position/v1",
        &borsh::to_vec(&(
            &coin.outpoint,
            inverse.usd_notional,
            inverse.entry_price_usd,
            inverse.long_margin_sats,
            inverse.short_margin_sats,
        ))?,
    );
    let outcome_usd = 100_000;
    let event = Event {
        contract: previous,
        event: tagged_hash(b"SHZ/PQSB02/price-event/v1", &previous),
        outcome_e8: outcome_usd * 100_000_000,
    };
    let oracle_digest = tagged_hash(
        b"SHZ/PQSB02/fixture-oracle/v1",
        &borsh::to_vec(&(deployment, event.event, event.outcome_e8))?,
    );
    let oracle = schnorr::SigningKey::from_bytes(&[7; 32])?;
    let oracle_signature = oracle.sign_raw(&oracle_digest, &[8; 32])?;
    Schnorr(*oracle.verifying_key()).verify(
        Challenge {
            digest: &oracle_digest,
            artifact: None,
        },
        Evidence::Signature(&oracle_signature.to_bytes()),
    )?;
    let mut contract = Contract::open(1, 100, 300)?;
    if contract.resolve(
        1,
        req.height,
        Path::Cooperative,
        VerifiedFacts {
            bilateral_consent: true,
            oracle_final: true,
            ..VerifiedFacts::default()
        },
    )? != Route::OnDemandReserve
    {
        return Err("no cooperative reserve decision".into());
    }
    let payout = inverse.payout_at_price(outcome_usd).long_sats - inverse.long_margin_sats;
    let owner = |id: &str, equity, payout_sats, payout_script_pubkey| AccountRecord {
        id: id.into(),
        netting_set_id: "btc".into(),
        vault_id: "reserve".into(),
        equity_sats: equity,
        locked_sats: 0,
        payout_sats,
        payout_script_pubkey,
    };
    let snapshot = PnlBatchSnapshotV1 {
        network: "regtest".into(),
        epoch_id: 1,
        previous_state_root: previous,
        netting_sets: vec![NettingSetSpec {
            id: "btc".into(),
            collateral: CollateralAsset::VanillaBtc,
        }],
        vaults: vec![VaultRecord {
            id: "reserve".into(),
            netting_set_id: "btc".into(),
            change_script_pubkey: rollover.script.clone(),
            fee_sats: req.parent_fee_sats,
            protected_sats: 0,
            utxos: vec![coin],
        }],
        accounts: vec![
            owner(
                "long",
                inverse.long_margin_sats,
                payout,
                Some(hex::decode(req.payout_script)?),
            ),
            owner("short", inverse.short_margin_sats, 0, None),
        ],
        obligations: vec![RealizedObligation {
            id: hex::encode(event.event),
            netting_set_id: "btc".into(),
            from_account_id: "short".into(),
            to_account_id: "long".into(),
            sats: payout,
        }],
        consumed_obligation_ids: vec![],
        spent_outpoints: vec![],
        routes: vec![PermittedRoute {
            from_vault_id: "reserve".into(),
            to_target: RouteTarget::Payout("long".into()),
            capacity_sats: payout,
        }],
    };
    let accounting_pin = snapshot.snapshot_hash();
    let frozen = Frozen::prepare(
        &chain,
        enrollment,
        &rollover,
        &snapshot,
        &accounting_pin,
        event,
        Terms {
            maximum_fee_sats: 4_000,
            minimum_sat_per_vbyte: 1,
            lock_height: 0,
            admission_deadline: 250,
            minimum_confirmations: 1,
        },
        ChainObservation {
            tip_height: req.height,
            funding_confirmations: req.funding_confirmations,
        },
    )?;
    let fixture_prover = schnorr::SigningKey::from_bytes(&[9; 32])?;
    let digest = frozen.statement().digest();
    let proof = fixture_prover.sign_raw(&digest, &[10; 32])?;
    let proof_verifier = FixtureProof(Schnorr(*fixture_prover.verifying_key()));
    let keypairs = [11, 21, 31, 41, 51]
        .map(|seed| KG::keygen_from_seed::<16>(&[seed; 16], &[seed + 1; 16], &[seed + 2; 16]));
    let members = std::array::from_fn(|i| Member {
        operator: [i as u8 + 1; 32],
        public_key: keypairs[i].0.clone().into_bytes(),
    });
    let roster = Roster::pin(deployment, 1, [6; 32], members)?;
    let approvals = [0, 1, 3]
        .into_iter()
        .map(|member| {
            let msg = roster.approval_message(member, &digest);
            let signature = keypairs[usize::from(member)].1.try_sign_with_rng(
                &mut OsRng,
                &msg,
                APPROVAL_CONTEXT,
                true,
            )?;
            Ok::<_, Box<dyn Error>>(Approval {
                member,
                signature: signature.to_vec(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let authorization =
        frozen.authorize(&proof_verifier, &proof.to_bytes(), &roster, &approvals)?;
    let statement = frozen.statement();
    let (artifact, companion) = match req.artifact {
        Some(raw) => {
            let core = CoreScript(verifier.ok_or("a pinned consensus verifier is required")?);
            let artifact = authorization.verify_artifact(&hex::decode(raw)?, &core)?;
            // Fixture-only v0 context. The real claim graph must provide its own assertion,
            // program, commitment, policy and verification-key pins.
            let synthetic = |name| tagged_hash(b"SHZ/PQSB02/synthetic-bitvm3/v1", name);
            let mut bitvm = UtxoRefL2SettlementStatementV0 {
                network_code: BitcoinNetworkCode::Regtest,
                chain_genesis_hash: statement.genesis,
                contract_id: statement.contract,
                commitment_hash: synthetic(b"commitment"),
                assertion_txid: synthetic(b"assertion"),
                settlement_txid: hash(artifact.txid())?,
                program_hash: synthetic(b"program"),
                verifying_key_hash: synthetic(b"verification key"),
                policy_hash: synthetic(b"dispute policy"),
                epoch_id: statement.epoch,
                assertion_vout: 0,
            };
            let encoded = bitvm.encode();
            let decoded = UtxoRefL2SettlementStatementV0::decode(&encoded)?;
            let companion = PqsbProofBinding::try_bind(&decoded, statement, &artifact)?;
            bitvm.settlement_txid[0] ^= 1;
            assert!(PqsbProofBinding::try_bind(&bitvm, statement, &artifact).is_err());
            (
                Some(artifact),
                Some(json!({
                    "digest": hex::encode(companion.digest()),
                    "v0_digest": hex::encode(companion.v0_statement_digest),
                    "encoded_v0_bytes": encoded.len(),
                    "candidate_public_inputs_be": companion.proposed_public_inputs().map(|value| value.to_string()),
                    "changed_final_txid_rejected": true,
                    "bitvm3_proof_verified": false,
                })),
            )
        }
        None => (None, None),
    };
    Ok(json!({
        "template_hex": hex::encode(authorization.template()),
        "template_sha256": hex::encode(statement.template),
        "deployment": hex::encode(statement.deployment),
        "statement_sha256": hex::encode(digest),
        "accounting_snapshot": hex::encode(statement.snapshot),
        "accounting_before": hex::encode(statement.prior_state),
        "accounting_after": hex::encode(statement.next_state),
        "outcome_e8": event.outcome_e8,
        "payout_sats": statement.payout_sats,
        "rollover_sats": statement.remaining_sats,
        "fee_sats": statement.fee_sats,
        "independent_approval_members": [0, 1, 3],
        "independent_approval_bytes": approvals.iter().map(|a| a.signature.len() + 1).sum::<usize>(),
        "classical_oracle_fixture_verified": true,
        "synthetic_proof_signature_verified": true,
        "zk_proof_verified": false,
        "artifact": artifact,
        "bitvm3_companion": companion,
    }))
}

fn main() -> Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 {
        return Err("oversized fixture request".into());
    }
    let mut args = std::env::args_os().skip(1);
    let verifier = args.next().map(PathBuf::from);
    let output = match args.next().as_deref().and_then(|mode| mode.to_str()) {
        Some("--legacy") => verify_legacy(
            serde_json::from_slice(&bytes)?,
            verifier.ok_or("missing Script verifier")?,
        )?,
        None => run(serde_json::from_slice(&bytes)?, verifier)?,
        _ => return Err("unknown fixture mode".into()),
    };
    println!("{output}");
    Ok(())
}
