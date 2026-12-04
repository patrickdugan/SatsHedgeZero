//! Synthetic keys and spends for the isolated Core regtest experiment.

use std::{error::Error, io::Read, time::Instant};

use bitcoin::{Address, Network, Script};
use fips205::{
    slh_dsa_sha2_128s::{KG, PrivateKey},
    traits::{KeyGen, SerDes},
};
use k256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use shz_utxoref::{
    mnr02::{SegwitTx, SegwitTxIn},
    settlement::{Compiled, Descriptor, Path, PolicyV1, experimental::RegtestDeployment},
};

const DELAY: u16 = 6;

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Profile {
    P2tr,
    P2wsh,
    P2mr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    chain: String,
    network_active: bool,
    p2mr: bool,
    pqsig: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "operation", rename_all = "snake_case")]
enum Request {
    Provision {
        profile: Profile,
        node: State,
    },
    Spend {
        profile: Profile,
        node: State,
        path: Path,
        txid: String,
        vout: u32,
        input_sats: u64,
        output_sats: u64,
        destination: String,
    },
}

enum Keys {
    P2tr([[u8; 32]; 2]),
    P2wsh([SigningKey; 3]),
    P2mr(Box<[PrivateKey; 2]>),
}

fn setup(profile: Profile) -> Result<(Compiled, Keys), Box<dyn Error>> {
    let (policy, keys) = match profile {
        Profile::P2tr => {
            let keys = [[11; 32], [12; 32]];
            let first = shz_dlc::pubkey_x_from_secret(&keys[0])?;
            let second = shz_dlc::pubkey_x_from_secret(&keys[1])?;
            (
                PolicyV1::P2trUtxoref {
                    party_keys: [first, second],
                    refund_csv_blocks: DELAY,
                },
                Keys::P2tr(keys),
            )
        }
        Profile::P2wsh => {
            let keys = [1, 2, 3].map(|value| SigningKey::from_slice(&[value; 32]).unwrap());
            let public = keys
                .each_ref()
                .map(|key| hex::encode(key.verifying_key().to_encoded_point(true)));
            let [one, two, recovery] = public;
            (
                PolicyV1::P2wshReserve {
                    party_keys: [one, two],
                    recovery_key: recovery,
                    recovery_csv_blocks: DELAY,
                },
                Keys::P2wsh(keys),
            )
        }
        Profile::P2mr => {
            let make = |value| {
                KG::keygen_from_seed::<16>(&[value; 16], &[value + 1; 16], &[value + 2; 16])
            };
            let (one, primary_key) = make(21);
            let (two, recovery_key) = make(31);
            (
                PolicyV1::P2mrSlhDsa {
                    primary_key: one.into_bytes(),
                    recovery_key: two.into_bytes(),
                    recovery_csv_blocks: DELAY,
                },
                Keys::P2mr(Box::new([primary_key, recovery_key])),
            )
        }
    };
    Ok((Descriptor::V1(policy).compile()?, keys))
}

fn spend(
    policy: &Compiled,
    lab: Option<&RegtestDeployment>,
    keys: Keys,
    mut tx: SegwitTx,
    path: Path,
) -> Result<Value, Box<dyn Error>> {
    let start = Instant::now();
    let witness = match &keys {
        Keys::P2tr(keys) => policy.sign_p2tr(&tx, 0, path, keys)?,
        Keys::P2wsh([one, two, recovery]) => {
            let keys: &[&SigningKey] = match path {
                Path::Primary => &[one, two],
                Path::Recovery => &[recovery],
            };
            policy.sign_p2wsh(&tx, 0, path, keys)?
        }
        Keys::P2mr(keys) => {
            let key = match path {
                Path::Primary => &keys[0],
                Path::Recovery => &keys[1],
            };
            lab.ok_or("experimental activation required")?
                .sign(policy, &tx, 0, path, key, &mut OsRng)?
        }
    };
    let sign_ns = start.elapsed().as_nanos() as u64;
    tx.inputs[0].witness = witness;
    let start = Instant::now();
    match &keys {
        Keys::P2tr(_) => policy.verify_p2tr(&tx, 0, path)?,
        Keys::P2wsh(_) => policy.verify_p2wsh(&tx, 0, path)?,
        Keys::P2mr(_) => lab
            .ok_or("experimental activation required")?
            .verify(policy, &tx, 0, path)?,
    }
    let verify_ns = start.elapsed().as_nanos() as u64;
    let raw = tx.serialize_segwit();
    let witness_bytes = raw.len() - tx.serialize_unsigned().len() - 2;
    assert!(witness_bytes <= policy.path(path).max_witness_bytes());
    let vsize = tx.vsize();
    let mut changed_output = tx.clone();
    changed_output.outputs[0].0 -= 1;

    let mut changed_signature = tx.clone();
    let sig_index = usize::from(matches!(keys, Keys::P2wsh(_)) && path == Path::Primary);
    changed_signature.inputs[0].witness[sig_index][10] ^= 1;
    let bad_control = policy.path(path).control_block.as_ref().map(|_| {
        let mut wrong_control = tx.clone();
        wrong_control.inputs[0].witness.last_mut().unwrap()[0] ^= 1;
        hex::encode(wrong_control.serialize_segwit())
    });

    Ok(json!({
        "txid": tx.txid_hex(),
        "hex": hex::encode(&raw),
        "vsize": vsize,
        "weight": tx.serialize_unsigned().len() * 4 + witness_bytes + 2,
        "witness_bytes": witness_bytes,
        "estimated_witness_upper_bound": policy.path(path).max_witness_bytes(),
        "sign_ns": sign_ns, "verify_ns": verify_ns,
        "signer_peak_rss_bytes": peak_resident_bytes(),
        "changed_output": hex::encode(changed_output.serialize_segwit()),
        "changed_signature": hex::encode(changed_signature.serialize_segwit()),
        "changed_control": bad_control,
    }))
}

fn peak_resident_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?;
    value
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

fn run(request: Request) -> Result<Value, Box<dyn Error>> {
    let (profile, state) = match &request {
        Request::Provision { profile, node } | Request::Spend { profile, node, .. } => {
            (*profile, node)
        }
    };
    if state.chain != "regtest" || state.network_active {
        return Err("fixture requires isolated regtest".into());
    }
    let lab = match profile {
        Profile::P2tr | Profile::P2wsh => None,
        Profile::P2mr => Some(RegtestDeployment::checked(
            &state.chain,
            state.network_active,
            state.p2mr,
            state.pqsig,
        )?),
    };
    let (policy, keys) = setup(profile)?;
    let script = match &lab {
        Some(lab) => lab.funding_script(&policy)?,
        None => policy.funding_script()?,
    };
    match request {
        Request::Provision { .. } => {
            let address = Address::from_script(Script::from_bytes(script), Network::Regtest)?;
            Ok(
                json!({"address": address.to_string(), "script_pubkey": hex::encode(script), "recovery_blocks": DELAY}),
            )
        }
        Request::Spend {
            txid,
            vout,
            input_sats,
            output_sats,
            destination,
            path,
            ..
        } => {
            if !(2..input_sats).contains(&output_sats) {
                return Err("fixture requires a positive output below its previous amount".into());
            }
            let input = SegwitTxIn::from_display_txid(
                &txid,
                vout,
                policy.path(path).sequence(),
                input_sats,
                script.to_vec(),
            )?;
            let destination = hex::decode(destination)?;
            let tx = SegwitTx {
                version: 2,
                inputs: vec![input],
                outputs: vec![(output_sats, destination)],
                locktime: 0,
            };
            spend(&policy, lab.as_ref(), keys, tx, path)
        }
    }
}

fn main() {
    let result = (|| {
        let mut bytes = Vec::new();
        std::io::stdin().take(8193).read_to_end(&mut bytes)?;
        if bytes.len() > 8192 {
            return Err("fixture request too large".into());
        }
        run(serde_json::from_slice(&bytes)?)
    })();
    match result {
        Ok(result) => println!("{result}"),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
