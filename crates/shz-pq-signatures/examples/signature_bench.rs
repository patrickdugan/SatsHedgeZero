use rand_core::OsRng;
use serde_json::json;
use shz_pq_signatures::{Action, Algorithm, Envelope, Intent, Policy, SigningKey};
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let name = args.next().ok_or("expected ALGORITHM SAMPLE_COUNT")?;
    let repeats = args
        .next()
        .ok_or("missing sample count")?
        .parse::<usize>()?;
    if repeats == 0 || args.next().is_some() {
        return Err("expected an algorithm and a positive sample count".into());
    }
    let algorithm = match name.as_str() {
        "bip340" => Algorithm::Bip340,
        "slh-dsa-shake-128s" => Algorithm::SlhDsaShake128s,
        "slh-dsa-shake-128f" => Algorithm::SlhDsaShake128f,
        "slh-dsa-shake-192s" => Algorithm::SlhDsaShake192s,
        "slh-dsa-shake-256s" => Algorithm::SlhDsaShake256s,
        "ml-dsa-44" => Algorithm::MlDsa44,
        "ml-dsa-65" => Algorithm::MlDsa65,
        _ => return Err("unknown algorithm".into()),
    };
    let mut keygen = Vec::new();
    let mut sign = Vec::new();
    let mut verify = Vec::new();
    let mut wire_bytes = 0;
    let mut rng = OsRng;
    for request in 0..repeats {
        let mut request_id = [0; 32];
        request_id[..8].copy_from_slice(&(request as u64).to_be_bytes());
        let intent = Intent {
            deployment: [1; 32],
            principal: [2; 32],
            request_id,
            action: Action::TradeIntent,
            payload: b"bid lot=7 limit=90000",
        };
        let started = Instant::now();
        let key = SigningKey::generate(algorithm, 1, &mut rng)?;
        keygen.push(started.elapsed().as_nanos());

        let policy = Policy::all(1, vec![key.public_key().clone()])?;
        let started = Instant::now();
        let signature = key.sign(&policy, &intent, &mut rng)?;
        let envelope = Envelope::assemble(1, vec![signature])?.encode();
        sign.push(started.elapsed().as_nanos());

        let started = Instant::now();
        let received = Envelope::decode(&envelope)?;
        policy.verify(&intent, &received)?;
        verify.push(started.elapsed().as_nanos());
        wire_bytes = envelope.len();
    }
    println!(
        "{}",
        json!({
            "algorithm": name, "samples": repeats,
            "public_key_bytes": algorithm.public_key_bytes(), "signature_bytes": algorithm.signature_bytes(),
            "envelope_bytes": wire_bytes, "keygen_ns": keygen, "sign_and_encode_ns": sign,
            "decode_and_verify_ns": verify
        })
    );
    Ok(())
}
