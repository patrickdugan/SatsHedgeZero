//! Local fixture server for research/pq_hdc/regtest.py.
//! All funding keys are public test values; every output uses a regtest-only plan.
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde_json::{Value, json};
use shz_dlc::BtcOutPoint;
use shz_hdc::*;
use shz_margin::InverseContractSpec;
use shz_pq::{
    HybridSigningKey,
    oracle::{OracleCertificate, OracleMember, OraclePolicy, OracleStatement, OracleVote},
};

struct Fixture {
    keys: Vec<HybridSigningKey>,
    policy: OraclePolicy,
    plan: HdcPlan,
    funding_keys: Option<[SigningKey; 2]>,
    saved_signatures: BTreeMap<Hash, [Vec<u8>; 2]>,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let keys: Vec<_> = (0..MEMBER_COUNT)
            .map(|_| HybridSigningKey::generate())
            .collect();
        let members = keys
            .iter()
            .enumerate()
            .map(|(i, key)| OracleMember {
                signer_id: [i as u8 + 1; 32],
                public_key: key.public_key(),
            })
            .collect();
        // Regtest genesis in its canonical display-byte representation.
        let chain_id: Hash =
            hex::decode("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")?
                .try_into()
                .unwrap();
        let policy = OraclePolicy::new(chain_id, [0x22; 32], 7, members)?;
        let mut funding_keys = [
            SigningKey::from_bytes((&[1u8; 32]).into())?,
            SigningKey::from_bytes((&[2u8; 32]).into())?,
        ];
        funding_keys.sort_by_key(|k| k.verifying_key().to_encoded_point(true).as_bytes().to_vec());
        let parameters = HdcParameters {
            chain_id,
            deployment_id: policy.deployment_id(),
            contract_id: [0x33; 32],
            event_id: [0x44; 32],
            oracle_epoch: policy.epoch(),
            policy_hash: policy.policy_hash(),
            member_ids: policy.signer_ids().try_into().unwrap(),
            funding_pubkeys: funding_keys.each_ref().map(|k| {
                k.verifying_key()
                    .to_encoded_point(true)
                    .as_bytes()
                    .try_into()
                    .unwrap()
            }),
            long_script_pubkey: [&[0, 20][..], &[0x55; 20]].concat(),
            short_script_pubkey: [&[0, 20][..], &[0x66; 20]].concat(),
            maturity_height: 130,
            refund_height: 140,
            miner_fee_sats: 10_000,
        };
        let spec = InverseContractSpec::from_leverages_v0(1, 8, 10_000, 10_000)?;
        let schedule = HdcSchedule::new(parameters, &spec, 4, 4_000_000, &policy)?;
        let mut commitments = Vec::new();
        for index in 0..schedule.ranges().len() {
            for (i, member_id) in schedule.parameters().member_ids.iter().enumerate() {
                let secret = derive_release_secret(
                    &[0xa0 + i as u8; 32],
                    &schedule.context_hash(),
                    member_id,
                    index as u32,
                );
                commitments.push(HashlockCommitment {
                    cet_index: index as u32,
                    member_id: *member_id,
                    digest: release_commitment(&secret),
                });
            }
        }
        let plan = HdcPlan::new(schedule, commitments)?;
        Ok(Self {
            keys,
            policy,
            plan,
            funding_keys: Some(funding_keys),
            saved_signatures: BTreeMap::new(),
        })
    }

    fn setup(&self) -> Value {
        json!({
            "schema": "shz-pq04-regtest-fixture/v1", "network": "regtest", "known_test_keys": true,
            "witness_script_hex": hex::encode(self.plan.witness_script().unwrap()),
            "script_pubkey_hex": hex::encode(self.plan.script_pubkey().unwrap()),
            "funding_sats": self.plan.schedule().funding_value_sats(),
            "plan_hash": hex::encode(self.plan.plan_hash()), "policy_hash": hex::encode(self.policy.policy_hash()),
            "maturity_height": self.plan.schedule().parameters().maturity_height,
            "refund_height": self.plan.schedule().parameters().refund_height,
            "range_prices": [1, 4, 6, 9], "cet_count": self.plan.schedule().ranges().len(),
            "funding_authorization": "classical-ecdsa-2-of-2", "pq_custody": false
        })
    }

    fn handle(&mut self, request: &Value) -> Result<Value, Box<dyn std::error::Error>> {
        if request["kind"] == "seal" {
            self.funding_keys.take();
            return Ok(
                json!({"funding_signers_offline": true, "presigned_templates": self.saved_signatures.len()}),
            );
        }
        let txid = request["txid"].as_str().ok_or("txid required")?;
        let mut txid: Hash = hex::decode(txid)?
            .try_into()
            .map_err(|_| "txid must have 32 bytes")?;
        txid.reverse();
        let vout = u32::try_from(request["vout"].as_u64().ok_or("vout required")?)?;
        if request["kind"] == "presign" {
            let keys = self
                .funding_keys
                .as_ref()
                .ok_or("funding signers are offline")?;
            let outpoint = BtcOutPoint { txid, vout };
            let mut templates = (0..self.plan.schedule().ranges().len())
                .map(|index| self.plan.presign_cet_template(outpoint.clone(), index))
                .collect::<Result<Vec<_>, _>>()?;
            templates.push(self.plan.presign_refund_template(outpoint)?);
            for template in templates {
                let signatures = keys.each_ref().map(|key| {
                    let signature: Signature =
                        key.sign_prehash(&template.signature_hash()).unwrap();
                    let signature = signature.normalize_s().unwrap_or(signature);
                    let mut bytes = signature.to_der().as_bytes().to_vec();
                    bytes.push(1);
                    bytes
                });
                template.verify_signatures(&signatures)?;
                self.saved_signatures
                    .insert(template.signature_hash(), signatures);
            }
            return Ok(
                json!({"presigned": true, "templates": self.plan.schedule().ranges().len() + 1}),
            );
        }
        if self.funding_keys.is_some() {
            return Err("seal the presigned ceremony before spending".into());
        }
        let mut session = HdcSession::open(
            self.plan.clone(),
            BtcOutPoint { txid, vout },
            self.plan.plan_hash(),
        )?;
        let spend = match request["kind"].as_str().ok_or("kind required")? {
            "refund" => session.prepare_refund(140)?,
            "cet" => {
                let price = request["price_usd"].as_u64().ok_or("price_usd required")?;
                let signer_values = request["signers"].as_array().ok_or("signers required")?;
                let signers: Vec<usize> = signer_values
                    .iter()
                    .map(|value| {
                        value
                            .as_u64()
                            .and_then(|i| usize::try_from(i).ok())
                            .filter(|i| *i < MEMBER_COUNT)
                            .ok_or("invalid member")
                    })
                    .collect::<Result<_, _>>()?;
                let event = self.plan.schedule().parameters().event_id;
                let statement = OracleStatement::new(
                    &self.policy,
                    event,
                    outcome_digest(&event, self.policy.epoch(), price),
                    1_000,
                    2_000,
                )?;
                let votes = signers
                    .iter()
                    .map(|i| {
                        OracleVote::sign(
                            statement.clone(),
                            self.policy.members()[*i].signer_id,
                            &self.keys[*i],
                        )
                    })
                    .collect::<Result<_, _>>()?;
                let certificate =
                    OracleCertificate::new(statement, votes).verify(&self.policy, 1_500)?;
                let index = self.plan.schedule().cet_index(price)? as u32;
                let releases: Vec<_> = signers
                    .iter()
                    .map(|i| {
                        let member_id = self.plan.schedule().parameters().member_ids[*i];
                        HashRelease {
                            member_id,
                            secret: derive_release_secret(
                                &[0xa0 + *i as u8; 32],
                                &self.plan.schedule().context_hash(),
                                &member_id,
                                index,
                            ),
                        }
                    })
                    .collect();
                session.prepare_cet(&certificate, price, &releases, 130, 1_500)?
            }
            _ => return Err("unknown request kind".into()),
        };
        let signatures = self
            .saved_signatures
            .get(&spend.signature_hash())
            .ok_or("template was not presigned")?;
        Ok(json!({ "rawtx": hex::encode(spend.finalize(signatures)?),
            "sighash": hex::encode(spend.signature_hash()),
            "plan_hash": hex::encode(spend.plan_hash()),
            "funding_signers_offline": true,
            "resolution": format!("{:?}", spend.resolution()) }))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = Fixture::new()?;
    println!("{}", fixture.setup());
    io::stdout().flush()?;
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.len() > 16_384 {
            return Err("fixture request exceeds size limit".into());
        }
        let result = serde_json::from_str::<Value>(&line)
            .map_err(|e| e.to_string())
            .and_then(|request| fixture.handle(&request).map_err(|e| e.to_string()));
        println!(
            "{}",
            result.unwrap_or_else(|error| json!({ "error": error }))
        );
        io::stdout().flush()?;
    }
    Ok(())
}
