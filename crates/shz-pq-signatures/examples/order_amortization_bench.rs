use std::{error::Error, time::Instant};

use rand_core::OsRng;
use serde_json::{Value, json};
use shz_pq_signatures::order_amortization::{Batch, BatchTree, Order, Session, Window};
use shz_pq_signatures::{Action, Algorithm, Envelope, Intent, Policy, SigningKey};

type BenchResult<T> = Result<T, Box<dyn Error>>;

fn keys(pq: Algorithm) -> BenchResult<([SigningKey; 2], Policy)> {
    let keys = [
        SigningKey::generate(Algorithm::Bip340, 1, &mut OsRng)?,
        SigningKey::generate(pq, 1, &mut OsRng)?,
    ];
    let policy = Policy::all(
        1,
        keys.each_ref().map(|key| key.public_key().clone()).into(),
    )?;
    Ok((keys, policy))
}

fn sign(keys: &[SigningKey; 2], policy: &Policy, intent: &Intent<'_>) -> BenchResult<Vec<u8>> {
    Ok(Envelope::assemble(
        1,
        vec![
            keys[0].sign(policy, intent, &mut OsRng)?,
            keys[1].sign(policy, intent, &mut OsRng)?,
        ],
    )?
    .encode())
}

fn direct(keys: &[SigningKey; 2], policy: &Policy, intent: &Intent<'_>) -> BenchResult<Value> {
    let started = Instant::now();
    let wire = sign(keys, policy, intent)?;
    let sign_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    policy.verify(intent, &Envelope::decode(&wire)?)?;
    Ok(json!({
        "per_order_bytes": wire.len(),
        "sign_and_encode_ns": sign_ns,
        "decode_and_verify_ns": started.elapsed().as_nanos(),
    }))
}

fn batch(
    keys: &[SigningKey; 2],
    policy: &Policy,
    window: Window,
    orders: &[Order<'_>],
) -> BenchResult<Value> {
    let started = Instant::now();
    let tree = BatchTree::new(window, orders)?;
    let wire = sign(keys, policy, &tree.batch().intent())?;
    let proofs: Vec<_> = (0..orders.len())
        .map(|i| tree.proof(i))
        .collect::<Result<_, _>>()?;
    let sign_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    let payload = tree.batch().intent().payload;
    let batch = Batch::decode(window.deployment, window.principal, payload)?;
    let verified = batch.verify(policy, &Envelope::decode(&wire)?)?;
    let cold_verify_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    let mut next = window.first_sequence;
    for (proof, order) in proofs.iter().zip(orders) {
        verified.verify_order(policy, order, window.opens_us, next, proof)?;
        next += 1;
    }
    Ok(json!({
        "orders": orders.len(),
        "certificate_bytes": wire.len() + payload.len(),
        "per_order_proof_bytes": proofs[0].len(),
        "total_authorization_bytes": wire.len() + payload.len() + proofs.iter().map(Vec::len).sum::<usize>(),
        "build_sign_encode_ns": sign_ns,
        "decode_verify_certificate_ns": cold_verify_ns,
        "verify_all_proofs_ns": started.elapsed().as_nanos(),
    }))
}

fn session(
    owners: &[SigningKey; 2],
    policy: &Policy,
    pq: Algorithm,
    window: Window,
    order: &Order<'_>,
) -> BenchResult<Value> {
    let started = Instant::now();
    let (delegates, _) = keys(pq)?;
    let keygen_ns = started.elapsed().as_nanos();
    let [classical, post_quantum] = delegates.each_ref().map(|key| key.public_key().clone());
    let started = Instant::now();
    let grant = Session::new(window, classical, post_quantum)?;
    let certificate = sign(owners, policy, &grant.intent())?;
    let certificate_sign_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    let payload = grant.intent().payload;
    let decoded = Session::decode(window.deployment, window.principal, payload)?;
    let verified = decoded.verify(policy, &Envelope::decode(&certificate)?)?;
    let cold_verify_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    let bound = verified.order(policy, order, window.opens_us, window.first_sequence)?;
    let wire = sign(&delegates, verified.key_policy(), &bound.intent())?;
    let sign_ns = started.elapsed().as_nanos();
    let started = Instant::now();
    verified.verify_order(
        policy,
        order,
        window.opens_us,
        window.first_sequence,
        &Envelope::decode(&wire)?,
    )?;
    Ok(json!({
        "profile": format!("{pq:?}"),
        "ephemeral_keygen_ns": keygen_ns,
        "certificate_bytes": certificate.len() + payload.len(),
        "sign_certificate_ns": certificate_sign_ns,
        "decode_verify_certificate_ns": cold_verify_ns,
        "per_order_bytes": wire.len(),
        "sign_and_encode_ns": sign_ns,
        "decode_and_verify_ns": started.elapsed().as_nanos(),
    }))
}

fn main() -> BenchResult<()> {
    let count = std::env::args()
        .nth(1)
        .map_or(Ok(3), |value| value.parse::<usize>())?;
    if count == 0 {
        return Err("sample count must be positive".into());
    }
    let mut samples = Vec::new();
    for _ in 0..count {
        let (owners, policy) = keys(Algorithm::SlhDsaShake128f)?;
        let window = Window {
            deployment: [1; 32],
            principal: [2; 32],
            lane: [3; 32],
            first_sequence: 1,
            count: 256,
            opens_us: 1,
            expires_us: 300_000_001,
        };
        let orders: Vec<_> = (1..=u64::from(window.count))
            .map(|sequence| {
                let mut request_id = [0; 32];
                request_id[..8].copy_from_slice(&sequence.to_be_bytes());
                Order {
                    lane: window.lane,
                    sequence,
                    intent: Intent {
                        deployment: window.deployment,
                        principal: window.principal,
                        request_id,
                        action: Action::TradeIntent,
                        payload: b"synthetic BTC/USD bid quantity 7 limit 90000",
                    },
                }
            })
            .collect();
        let mut batches = Vec::new();
        for count in [1, 8, 32, 256] {
            batches.push(batch(
                &owners,
                &policy,
                Window { count, ..window },
                &orders[..usize::from(count)],
            )?);
        }
        samples.push(json!({
            "direct": direct(&owners, &policy, &orders[0].intent)?,
            "merkle_batches": batches,
            "sessions": [
                session(&owners, &policy, Algorithm::SlhDsaShake128f, window, &orders[0])?,
                session(&owners, &policy, Algorithm::SlhDsaShake128s, window, &orders[0])?,
            ],
        }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "backend": "native CPU",
            "platform": std::env::consts::OS,
            "architecture": std::env::consts::ARCH,
            "logical_cpus": std::thread::available_parallelism()?.get(),
            "scope": "in-memory synthetic authorization, excluding storage, HTTP, and matching",
            "samples": samples,
        }))?
    );
    Ok(())
}
