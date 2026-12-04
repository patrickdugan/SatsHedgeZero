//! Presigned funding and close transactions for the isolated PQ channel test.

use std::{error::Error, io::Read};

use bitcoin::{Address, Network, Script};
use fips205::{
    slh_dsa_sha2_128s::{KG, PrivateKey},
    traits::{KeyGen, SerDes},
};
use rand_core::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use shz_utxoref::{
    mnr02::SegwitTx,
    pq_channel::{Channel, Claim, Funding, Plan, Side, State, Terms, revocation_hash},
    settlement::experimental::RegtestDeployment,
};

const FUNDS: u64 = 2_000_000;
const CLOSE_FEE: u64 = 30_000;
const SWEEP_FEE: u64 = 15_000;
const DELAY: u16 = 6;

#[derive(Deserialize)]
struct Request {
    chain: String,
    network_active: bool,
    p2mr: bool,
    pqsig: bool,
    genesis: String,
    prevouts: Option<[Prevout; 3]>,
    initial_signatures: Option<[[[String; 2]; 2]; 3]>,
}

#[derive(Deserialize)]
struct Prevout {
    txid: String,
    vout: u32,
    value_sats: u64,
    script_pubkey: String,
}

fn keys() -> ([[u8; 32]; 4], [PrivateKey; 4]) {
    let [(f0, sk0), (f1, sk1), (p0, sp0), (p1, sp1)] = [67, 77, 87, 97]
        .map(|seed| KG::keygen_from_seed::<16>(&[seed; 16], &[seed + 1; 16], &[seed + 2; 16]));
    (
        [
            f0.into_bytes(),
            f1.into_bytes(),
            p0.into_bytes(),
            p1.into_bytes(),
        ],
        [sk0, sk1, sp0, sp1],
    )
}

fn openings(channel: &Channel<'_>, revision: u64) -> [[u8; 32]; 2] {
    [
        channel.revocation_opening(&[123; 32], revision, Side::One),
        channel.revocation_opening(&[124; 32], revision, Side::Two),
    ]
}

fn plan<'a>(channel: &'a Channel<'a>, revision: u64) -> Result<Plan<'a>, Box<dyn Error>> {
    let one = if revision == 0 { 1_200_000 } else { 900_000 };
    Ok(channel.commit(State {
        revision,
        balances: [one, FUNDS - CLOSE_FEE - one],
        revocation_locks: openings(channel, revision).map(revocation_hash),
    })?)
}

fn presign(plan: &Plan<'_>, keys: &[PrivateKey; 4]) -> Result<[[Vec<u8>; 2]; 2], Box<dyn Error>> {
    Ok([
        [
            plan.sign(Side::One, &keys[0], &mut OsRng)?,
            plan.sign(Side::One, &keys[1], &mut OsRng)?,
        ],
        [
            plan.sign(Side::Two, &keys[0], &mut OsRng)?,
            plan.sign(Side::Two, &keys[1], &mut OsRng)?,
        ],
    ])
}

fn wire(tx: &SegwitTx) -> Value {
    json!({"hex": hex::encode(tx.serialize_segwit()), "txid": tx.txid_hex(), "vsize": tx.vsize()})
}

fn run(req: Request) -> Result<Value, Box<dyn Error>> {
    let gate = RegtestDeployment::checked(&req.chain, req.network_active, req.p2mr, req.pqsig)?;
    let genesis: [u8; 32] = hex::decode(req.genesis)?
        .try_into()
        .map_err(|_| "expected chain genesis hash")?;
    let ([f0, f1, p0, p1], keys) = keys();
    let funding = [1, 2, 3]
        .map(|nonce| {
            Funding::compile(Terms {
                genesis,
                nonce: [nonce; 32],
                funding_keys: [f0, f1],
                payout_keys: [p0, p1],
                funding_sats: FUNDS,
                commitment_fee_sats: CLOSE_FEE,
                sweep_fee_sats: SWEEP_FEE,
                delay_blocks: DELAY,
            })
        })
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let Some(prevouts) = req.prevouts else {
        let scripts = funding.iter().map(|funding| {
            let script = funding.script(&gate);
            let address = Address::from_script(Script::from_bytes(script), Network::Regtest)?;
            Ok::<_, bitcoin::address::FromScriptError>(json!({
                "address": address.to_string(), "script_pubkey": hex::encode(script), "value_sats": funding.amount(),
            }))
        }).collect::<Result<Vec<_>, _>>()?;
        return Ok(json!({ "outputs": scripts, "contest_delay": DELAY }));
    };
    let channels = funding
        .iter()
        .zip(&prevouts)
        .map(|(funding, output)| {
            Ok::<_, Box<dyn Error>>(funding.bind(
                &gate,
                &output.txid,
                output.vout,
                output.value_sats,
                &hex::decode(&output.script_pubkey)?,
            )?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let initial = channels
        .iter()
        .map(|channel| plan(channel, 0))
        .collect::<Result<Vec<_>, _>>()?;
    let Some(archives) = req.initial_signatures else {
        let signatures = initial
            .into_iter()
            .map(|plan| {
                let signatures = presign(&plan, &keys)?;
                plan.certify(signatures.clone())?;
                Ok::<_, Box<dyn Error>>(signatures.map(|pair| pair.map(hex::encode)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(json!({ "initial_signatures": signatures }));
    };

    let prior = initial
        .into_iter()
        .zip(archives)
        .map(|(plan, [[s00, s01], [s10, s11]])| {
            Ok::<_, Box<dyn Error>>(plan.certify([
                [hex::decode(s00)?, hex::decode(s01)?],
                [hex::decode(s10)?, hex::decode(s11)?],
            ])?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let updates = channels
        .iter()
        .map(|channel| {
            let plan = plan(channel, 1)?;
            let signatures = presign(&plan, &keys)?;
            Ok::<_, Box<dyn Error>>(plan.certify(signatures)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    for ((channel, old), next) in channels.iter().zip(&prior).zip(&updates) {
        assert!(old.revoke_for(next, [[42; 32]; 2]).is_err());
        assert!(next.revoke_for(old, openings(channel, 1)).is_err());
        old.revoke_for(next, openings(channel, 0))?;
    }

    let cooperative = channels[0].cooperative_close(
        [900_000, FUNDS - CLOSE_FEE - 900_000],
        [&keys[0], &keys[1]],
        &mut OsRng,
    )?;
    let unilateral = updates[1].close(Side::One);
    let delayed = updates[1].sweep(Side::One, Claim::Delayed, &keys[2], &mut OsRng)?;
    let remote = updates[1].sweep(Side::One, Claim::Remote, &keys[3], &mut OsRng)?;
    let stale = prior[2].close(Side::One);
    let penalty = prior[2].sweep(
        Side::One,
        Claim::Penalty(openings(&channels[2], 0)[0]),
        &keys[3],
        &mut OsRng,
    )?;
    let mut wrong_opening = penalty.clone();
    wrong_opening.inputs[0].witness[1] = openings(&channels[2], 1)[0].to_vec();
    let mut changed_balance = unilateral.clone();
    changed_balance.outputs[0].0 -= 1;
    Ok(json!({
        "updated_channels": updates.len(), "cooperative": wire(&cooperative), "unilateral": wire(unilateral),
        "delayed": wire(&delayed), "remote": wire(&remote), "stale": wire(stale), "penalty": wire(&penalty),
        "wrong_opening": wire(&wrong_opening), "changed_balance": wire(&changed_balance),
    }))
}

fn main() {
    let result = (|| {
        let mut bytes = Vec::new();
        std::io::stdin().take(524_289).read_to_end(&mut bytes)?;
        if bytes.len() > 524_288 {
            return Err("fixture request exceeds size limit".into());
        }
        run(serde_json::from_slice(&bytes)?)
    })();
    match result {
        Ok(report) => println!("{report}"),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
