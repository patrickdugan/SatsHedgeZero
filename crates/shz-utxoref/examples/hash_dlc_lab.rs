//! Synthetic Hash DLC fixtures and reproducible CET workload measurements.

use std::{collections::VecDeque, error::Error, io::Read, time::Instant};

use bitcoin::{Address, Network, Script};
use fips205::{
    slh_dsa_sha2_128s::{KG, PrivateKey, SIG_LEN},
    traits::{KeyGen, SerDes},
};
use rand_core::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use shz_dlc::hash_contract::{
    Entry, Event, Hash, MEMBERS, Manifest, OpeningKey, Partition, Prefix,
};
use shz_margin::{
    CollateralAsset, CompressedCetRange, InverseContractSpec, PayoutSplit, ZeroFeePolicy,
};
use shz_utxoref::{
    hash_dlc::{Bound, Compiled, Spend, Terms, cooperative_net},
    mnr02::{SegwitTx, SegwitTxIn},
    settlement::experimental::RegtestDeployment,
};

const MATURITY: u32 = 438;
const REFUND: u32 = 444;
const PAYOUT_ERROR: u64 = 20_000_000;
const PRICE: u64 = 33_000;
const WRONG_PRICE: u64 = 1;
const FEE: u64 = 25_000;
const CHAIN_CETS: usize = 4;
const CASES: usize = 5;

struct Fixture {
    compiled: Compiled,
    oracle: [OpeningKey; MEMBERS],
    manifest_bytes: usize,
}

fn wallets() -> ([Hash; 2], [PrivateKey; 2]) {
    let make = |n| KG::keygen_from_seed::<16>(&[n; 16], &[n + 1; 16], &[n + 2; 16]);
    let (one, private_one) = make(41);
    let (two, private_two) = make(51);
    (
        [one.into_bytes(), two.into_bytes()],
        [private_one, private_two],
    )
}

fn event() -> Event {
    Event {
        deployment: [3; 32],
        id: [4; 32],
        roster_epoch: 1,
        price_bits: 16,
        maturity_height: MATURITY,
    }
}

fn spec() -> InverseContractSpec {
    InverseContractSpec {
        usd_notional: 20,
        entry_price_usd: 32_000,
        long_margin_sats: 20_000_000,
        short_margin_sats: 20_000_000,
        collateral: CollateralAsset::VanillaBtc,
        fee_policy: ZeroFeePolicy::ZERO,
    }
}

fn partition(
    desired: usize,
    spec: InverseContractSpec,
    event: Event,
) -> Result<Partition, Box<dyn Error>> {
    let base = Partition::compress(event, spec.clone(), PAYOUT_ERROR)?;
    if desired < base.ranges().len() || desired > 1usize << event.price_bits {
        return Err("requested fixture count is outside the refinement domain".into());
    }
    let mut queue: VecDeque<_> = base.ranges().iter().cloned().collect();
    let mut ranges = Vec::with_capacity(desired);
    while queue.len() + ranges.len() < desired {
        let parent = queue.pop_front().ok_or("no refinable interval")?;
        if parent.min_price_usd == parent.max_price_usd {
            ranges.push(parent);
            continue;
        }
        let build_child = |min, max, bit| {
            let mut prefix_bits = parent.prefix_bits.clone();
            prefix_bits.push(bit);
            let lo = spec.payout_at_price(min).long_sats;
            let hi = spec.payout_at_price(max).long_sats;
            let long = (lo + hi) / 2;
            CompressedCetRange {
                prefix_bits,
                min_price_usd: min,
                max_price_usd: max,
                payout: PayoutSplit {
                    long_sats: long,
                    short_sats: spec.total_collateral_sats() - long,
                    protocol_fee_sats: 0,
                },
            }
        };
        let mid = (parent.min_price_usd + parent.max_price_usd) / 2;
        queue.push_back(build_child(parent.min_price_usd, mid, 0));
        queue.push_back(build_child(mid + 1, parent.max_price_usd, 1));
    }
    ranges.extend(queue);
    ranges.sort_unstable_by_key(|range| range.min_price_usd);
    Ok(Partition::checked(event, spec, PAYOUT_ERROR, ranges)?)
}

fn fixture(
    payout_scripts: [Vec<u8>; 2],
    party_keys: [Hash; 2],
    nonce: u8,
    count: usize,
    next: bool,
) -> Result<Fixture, Box<dyn Error>> {
    let event = event();
    let mut spec = spec();
    if next {
        spec.long_margin_sats -= FEE;
    }
    let partition = partition(count, spec, event)?;
    let oracle = [1, 2, 3, 4, 5].map(|member| OpeningKey::new(member, [member + 8; 32]).unwrap());
    let entries = partition
        .ranges()
        .iter()
        .map(|range| {
            let prefix = Prefix::for_range(range, event.price_bits)?;
            let locks = oracle.each_ref().map(|key| {
                key.commitment(&event, prefix)
                    .expect("valid fixture prefix")
            });
            Ok::<_, shz_dlc::hash_contract::Error>(Entry { prefix, locks })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let manifest = Manifest::new(event, entries)?;
    let manifest_bytes = manifest.canonical_len();
    let compiled = Compiled::build(
        partition,
        &manifest,
        manifest.root(),
        Terms {
            nonce: [nonce; 32],
            party_keys,
            payout_scripts,
            fee_reserve_sats: FEE,
            refund_height: REFUND,
        },
    )?;
    Ok(Fixture {
        compiled,
        oracle,
        manifest_bytes,
    })
}

fn sign_package(
    bound: &Bound<'_>,
    keys: &[PrivateKey; 2],
    count: usize,
    jobs: usize,
) -> Result<Vec<[Vec<u8>; 2]>, shz_utxoref::hash_dlc::Error> {
    let chunk = (count + 1).div_ceil(jobs);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..=count)
            .step_by(chunk)
            .map(|start| {
                scope.spawn(move || {
                    (start..(start + chunk).min(count + 1))
                        .map(|i| {
                            let spend = if i == count {
                                Spend::Refund
                            } else {
                                Spend::Cet(i)
                            };
                            Ok([
                                bound.sign(spend, &keys[0], &mut OsRng)?,
                                bound.sign(spend, &keys[1], &mut OsRng)?,
                            ])
                        })
                        .collect::<Result<Vec<_>, shz_utxoref::hash_dlc::Error>>()
                })
            })
            .collect();
        let mut package = Vec::with_capacity(count + 1);
        for worker in workers {
            package.extend(
                worker
                    .join()
                    .map_err(|_| shz_utxoref::hash_dlc::Error::Package)??,
            );
        }
        Ok(package)
    })
}

#[derive(Deserialize)]
struct Node {
    chain: String,
    network_active: bool,
    p2mr: bool,
    pqsig: bool,
}

#[derive(Deserialize)]
struct Prevout {
    txid: String,
    vout: u32,
    value_sats: u64,
    script_pubkey: String,
}

#[derive(Deserialize)]
struct RegtestRequest {
    node: Node,
    payout_scripts: [String; 2],
    prevouts: Option<[Prevout; CASES]>,
}

fn raw(tx: &SegwitTx) -> Value {
    let encoded = tx.serialize_segwit();
    let witness = encoded.len() - tx.serialize_unsigned().len() - 2;
    json!({
        "hex": hex::encode(encoded), "txid": tx.txid_hex(), "vsize": tx.vsize(),
        "weight": tx.serialize_unsigned().len() * 4 + witness + 2, "witness_bytes": witness,
    })
}

fn regtest(req: RegtestRequest) -> Result<Value, Box<dyn Error>> {
    let node = req.node;
    let lab = RegtestDeployment::checked(&node.chain, node.network_active, node.p2mr, node.pqsig)?;
    let scripts = [
        hex::decode(&req.payout_scripts[0])?,
        hex::decode(&req.payout_scripts[1])?,
    ];
    let (party_keys, keys) = wallets();
    let cases = (1..=CASES)
        .map(|i| fixture(scripts.clone(), party_keys, i as u8, CHAIN_CETS, false))
        .collect::<Result<Vec<_>, _>>()?;
    let successor = fixture(scripts, party_keys, 10, CHAIN_CETS, true)?.compiled;
    let Some(prevouts) = req.prevouts else {
        let outputs: Vec<_> = cases
            .iter()
            .map(|case| coin(&case.compiled, &lab))
            .collect::<Result<_, _>>()?;
        return Ok(
            json!({"outputs": outputs, "successor": coin(&successor, &lab)?, "cet_height": MATURITY, "refund_height": REFUND}),
        );
    };
    let bound = cases
        .iter()
        .zip(&prevouts)
        .map(|(case, prevout)| {
            case.compiled.bind(
                &lab,
                &prevout.txid,
                prevout.vout,
                prevout.value_sats,
                &hex::decode(&prevout.script_pubkey)
                    .map_err(|_| shz_utxoref::hash_dlc::Error::Funding)?,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let packages = bound
        .iter()
        .enumerate()
        .map(|(index, one)| {
            let complete = sign_package(one, &keys, CHAIN_CETS, 4)?;
            if index == 0 {
                assert!(one.verify_package(Vec::new()).is_err());
                let mut other_cet = complete.clone();
                other_cet.swap(0, 1);
                assert!(one.verify_package(other_cet).is_err());
            }
            one.verify_package(complete)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let (_, prefix) = cases[0].compiled.cet_for_price(PRICE)?;
    let opens = |price, prefix| -> Result<[Option<Hash>; MEMBERS], Box<dyn Error>> {
        let mut openings = [None; MEMBERS];
        // Leave a gap in the middle to exercise positional threshold checks.
        for idx in [0, 1, 3, 4] {
            openings[idx] =
                Some(cases[0].oracle[idx].release(&event(), prefix, price, MATURITY)?);
        }
        Ok(openings)
    };
    let openings = opens(PRICE, prefix)?;
    let cet = packages[0].settle(PRICE, MATURITY + 1, &openings)?;
    let refund = packages[1].refund(REFUND + 1)?;
    let mut missing = cet.clone();
    missing.inputs[0].witness[2].clear();
    let mut shifted = cet.clone();
    shifted.outputs[0].0 -= 1;
    let mut other_prefix = cet.clone();
    let (_, wrong) = cases[0].compiled.cet_for_price(WRONG_PRICE)?;
    other_prefix.inputs[0].witness[2] = opens(WRONG_PRICE, wrong)?[4].unwrap().to_vec();
    let mut early_locktime = cet.clone();
    early_locktime.locktime -= 1;
    let mut replay = cet.clone();
    replay.inputs[0] = SegwitTxIn::from_display_txid(
        &prevouts[1].txid,
        prevouts[1].vout,
        cet.inputs[0].sequence,
        prevouts[1].value_sats,
        hex::decode(&prevouts[1].script_pubkey)?,
    )?;
    replay.inputs[0].witness = cet.inputs[0].witness.clone();

    let mut rollover = bound[2].rollover(&successor)?;
    let mut net = cooperative_net(&[(&bound[3], PRICE), (&bound[4], PRICE + 200)])?;
    for (tx, inputs) in [(&mut rollover, &bound[2..3]), (&mut net, &bound[3..5])] {
        for (index, input) in inputs.iter().enumerate() {
            let pair = [
                input.sign_cooperative(tx, index, &keys[0], &mut OsRng)?,
                input.sign_cooperative(tx, index, &keys[1], &mut OsRng)?,
            ];
            input.attach_cooperative(tx, index, &pair)?;
        }
    }
    Ok(json!({
        "verified_cet_pairs": CHAIN_CETS * CASES, "verified_refund_pairs": CASES,
        "invalid_packages_rejected": ["missing presignatures", "presignatures assigned to another CET"],
        "cet": raw(&cet), "refund": raw(&refund), "rollover": raw(&rollover), "net": raw(&net),
        "invalid": {"three_openings": raw(&missing), "wrong_prefix_opening": raw(&other_prefix),
                    "earlier_locktime": raw(&early_locktime), "changed_payout": raw(&shifted),
                    "other_contract": raw(&replay)},
    }))
}

fn coin(compiled: &Compiled, lab: &RegtestDeployment) -> Result<Value, Box<dyn Error>> {
    let script = compiled.funding_script(lab);
    let address = Address::from_script(Script::from_bytes(script), Network::Regtest)?;
    Ok(
        json!({"address": address.to_string(), "script_pubkey": hex::encode(script), "value_sats": compiled.funded_sats()}),
    )
}

fn bench(count: usize, sign_jobs: Option<usize>) -> Result<Value, Box<dyn Error>> {
    let scripts = [1, 2].map(|key| [&[0, 20], &[key; 20][..]].concat());
    let lab = RegtestDeployment::checked("regtest", false, true, true)?; // synthetic workload, no node connection
    let (party_keys, keys) = wallets();
    let start = Instant::now();
    let fixture = fixture(scripts, party_keys, 1, count, false)?;
    let compiled_ns = start.elapsed().as_nanos() as u64;
    let compiled = &fixture.compiled;
    let bound = compiled.bind(
        &lab,
        &"11".repeat(32),
        0,
        compiled.funded_sats(),
        compiled.funding_script(&lab),
    )?;
    let start = Instant::now();
    let mut unsigned_bytes = 0;
    let mut min_vsize = usize::MAX;
    let mut max_vsize = 0;
    let mut min_witness = usize::MAX;
    let mut max_witness = 0;
    for index in 0..count {
        let spend = Spend::Cet(index);
        let body = bound.unsigned(spend)?.serialize_unsigned().len();
        let witness = compiled.witness_size(spend)?;
        let vsize = (4 * body + 2 + witness).div_ceil(4);
        unsigned_bytes += body;
        min_vsize = min_vsize.min(vsize);
        max_vsize = max_vsize.max(vsize);
        min_witness = min_witness.min(witness);
        max_witness = max_witness.max(witness);
    }
    let unsigned_ns = start.elapsed().as_nanos() as u64;
    let presignature_bytes = 2 * SIG_LEN * (count + 1);
    let mut signed = Value::Null;
    if let Some(jobs) = sign_jobs {
        let start = Instant::now();
        let package = sign_package(&bound, &keys, count, jobs)?;
        let sign_ns = start.elapsed().as_nanos() as u64;
        let actual_bytes: usize = package.iter().flatten().map(Vec::len).sum();
        let start = Instant::now();
        bound.verify_package(package)?;
        signed = json!({"sign_ns": sign_ns, "verify_ns": start.elapsed().as_nanos() as u64,
                        "bytes": actual_bytes, "worker_count": jobs, "verified_pairs": count + 1});
    }
    Ok(json!({
        "cets": count, "compile_contract_and_oracle_ns": compiled_ns, "prepare_unsigned_cets_ns": unsigned_ns,
        "oracle_manifest_bytes": fixture.manifest_bytes, "unsigned_cets_bytes": unsigned_bytes,
        "complete_pair_bytes_with_refund": presignature_bytes, "signed_package_measurement": signed,
        "cet_vsize_range": [min_vsize, max_vsize], "cet_witness_bytes_range": [min_witness, max_witness],
        "cet_fee_sats_range_at_10_sat_per_vb": [10 * min_vsize, 10 * max_vsize],
        "funding_1in_1out_p2wpkh_estimated_vsize": 122, "funding_estimated_fee_sats_at_10_sat_per_vb": 1220,
    }))
}

fn main() {
    let result = (|| -> Result<Value, Box<dyn Error>> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        match args.as_slice() {
            [mode] if mode == "regtest" => {
                let mut input = Vec::new();
                std::io::stdin().take(65_537).read_to_end(&mut input)?;
                if input.len() > 65_536 {
                    return Err("fixture request too large".into());
                }
                regtest(serde_json::from_slice(&input)?)
            }
            [mode, count, rest @ ..] if mode == "bench" && rest.len() <= 1 => {
                let jobs: Option<usize> = rest.first().map(|value| value.parse()).transpose()?;
                if jobs.is_some_and(|jobs| !(1..=32).contains(&jobs)) {
                    return Err("invalid worker count".into());
                }
                bench(count.parse()?, jobs)
            }
            _ => Err("usage: hash_dlc_lab regtest | bench CET_COUNT [SIGNING_JOBS]".into()),
        }
    })();
    match result {
        Ok(body) => println!("{body}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
