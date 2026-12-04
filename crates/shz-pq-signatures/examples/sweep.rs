//! Public deterministic workloads with synthetic signing keys.
use std::{env, time::Instant};

use fips205::{
    slh_dsa_sha2_128s,
    traits::{KeyGen, SerDes, Signer, Verifier},
};
use rand_core::{CryptoRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use shz_pq_signatures::{
    ChainParameters, Hash, Work,
    few_time::{ForestParameters, ForestSigner},
    stateful::{ChannelContext, ChannelSigner, Party, RootSigner},
};

const SEED: Hash = [1; 32];
const DOMAIN: Hash = [2; 32];
const UPDATES: u32 = 8;

fn message(slot: u32) -> Hash {
    Sha256::digest(slot.to_be_bytes()).into()
}

fn measured<T>(body: impl FnOnce(&mut Work) -> T) -> (T, Value) {
    let mut work = Work::default();
    let start = Instant::now();
    let value = body(&mut work);
    let stats = json!({
        "elapsed_ns": start.elapsed().as_nanos() as u64,
        "sha256_calls": work.sha256_calls,
        "hmac_calls": work.hmac_calls,
    });
    (value, stats)
}

fn compact_size(value: usize) -> usize {
    match value {
        0..=252 => 1,
        253..=65_535 => 3,
        _ => 5,
    }
}

fn witness(signature: usize) -> Value {
    let items = signature.div_ceil(80);
    json!({
        "one_item_weight_without_stack_count": signature + compact_size(signature),
        "one_item_fits_bitcoin_520_byte_limit": signature <= 520,
        "eighty_byte_items": items,
        "eighty_byte_items_weight_without_stack_count": signature + items,
        "hypothetical_pair_p2mr_weight_100_byte_base_71_byte_leaf_33_byte_control":
            4 * 100 + 2 + 1 + 2 * (signature + compact_size(signature)) + 1 + 71 + 1 + 33,
    })
}

fn root(parameters: ChainParameters, depth: u8) -> Value {
    let temporary = tempfile::tempdir().unwrap();
    let (mut signer, keygen) = measured(|work| {
        RootSigner::create(
            &temporary.path().join("key.wal"),
            SEED,
            parameters,
            depth,
            work,
        )
        .unwrap()
    });
    let public = signer.public().clone();
    let mut samples = Vec::new();
    for slot in 0..UPDATES.min(public.budget()) {
        let payload = message(slot);
        let (pin, reserve) =
            measured(|work| signer.reserve(slot, &DOMAIN, &payload, work).unwrap());
        let (sig, sign) = measured(|work| {
            signer
                .sign_reserved(slot, &DOMAIN, &payload, pin, work)
                .unwrap()
        });
        let (_, verify) = measured(|work| public.verify(&DOMAIN, &payload, &sig, work).unwrap());
        samples.push(json!({"reserve": reserve, "sign": sign, "verify": verify}));
    }
    json!({
        "mode": "fixed-root",
        "node_bytes": parameters.width(),
        "radix_bits": parameters.digit_bits(),
        "chains": parameters.chains(),
        "tree_depth": depth,
        "budget": public.budget(),
        "signature_bytes": public.signature_bytes(),
        "public_key_bytes": public.to_bytes().len(),
        "persistent_bytes_after_samples": signer.persistent_bytes(),
        "journal_bytes_per_new_reservation": 64,
        "keygen": keygen,
        "samples": samples,
        "witness": witness(public.signature_bytes()),
    })
}

fn channel(parameters: ChainParameters) -> Value {
    let temporary = tempfile::tempdir().unwrap();
    let context = ChannelContext {
        genesis: [4; 32],
        deployment: [5; 32],
        channel: [6; 32],
        epoch: 0,
        party: Party::First,
    };
    let (mut signer, keygen) = measured(|work| {
        ChannelSigner::create(
            &temporary.path().join("key.wal"),
            SEED,
            parameters,
            context,
            4096,
            [0; 32],
            work,
        )
        .unwrap()
    });
    let mut head = signer.genesis().clone();
    let mut samples = Vec::new();
    for slot in 0..UPDATES {
        let payload = message(slot);
        let (reservation, reserve) =
            measured(|work| signer.reserve(&head, &payload, work).unwrap());
        let (sig, sign) = measured(|work| {
            signer
                .sign_reserved(&reservation, reservation.checkpoint, work)
                .unwrap()
        });
        let (next, verify) = measured(|work| head.advance(context, payload, &sig, work).unwrap());
        head = next;
        let total_one_party_ns = [&reserve, &sign, &verify]
            .iter()
            .map(|value| value["elapsed_ns"].as_u64().unwrap())
            .sum::<u64>();
        samples.push(json!({
            "reserve": reserve, "sign": sign, "verify": verify,
            "total_one_party_ns": total_one_party_ns,
        }));
    }
    json!({
        "mode": "rolling-channel",
        "node_bytes": parameters.width(),
        "radix_bits": parameters.digit_bits(),
        "chains": parameters.chains(),
        "budget": 4096,
        "signature_bytes": head.signature_bytes(),
        "two_party_signature_bytes_per_update": 2 * head.signature_bytes(),
        "public_key_bytes": parameters.width(),
        "trusted_head_bytes_per_party": head.to_bytes().len(),
        "persistent_signer_bytes_after_samples": signer.persistent_bytes(),
        "journal_bytes_per_new_reservation": 64,
        "keygen": keygen,
        "samples": samples,
    })
}

fn forest(width: u8, height: u8, trees: u8) -> Value {
    let parameters = ForestParameters::new(width, height, trees).unwrap();
    let (signer, keygen) =
        measured(|work| ForestSigner::from_synthetic_seed(SEED, parameters, work));
    let mut samples = Vec::new();
    for slot in 0..UPDATES {
        let payload = message(slot);
        let (sig, sign) = measured(|work| signer.sign(&DOMAIN, &payload, work));
        let (_, verify) = measured(|work| {
            signer
                .public()
                .verify(&DOMAIN, &payload, &sig, work)
                .unwrap()
        });
        samples.push(json!({"sign": sign, "verify": verify}));
    }
    let coverage = [1, 16, 256, 4096].map(|queries| {
        json!({"prior_signatures": queries, "exponent": parameters.coverage_exponent(queries)})
    });
    json!({
        "mode": "stateless-forest",
        "node_bytes": width, "height": height, "trees": trees,
        "signature_bytes": parameters.signature_bytes(),
        "public_key_bytes": signer.public().to_bytes().len(),
        "persistent_bytes": 32,
        "rebuildable_node_cache_bytes": signer.cache_bytes(),
        "coverage_exponent_by_prior_signature_count": coverage,
        "keygen": keygen,
        "samples": samples,
        "witness": witness(parameters.signature_bytes()),
    })
}

struct NoRandomness;
impl CryptoRng for NoRandomness {}
impl RngCore for NoRandomness {
    fn next_u32(&mut self) -> u32 {
        panic!("deterministic signing")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("deterministic signing")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("deterministic signing")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
        panic!("deterministic signing")
    }
}

fn slh_dsa() -> Value {
    let context = b"SHZ-PQ07 baseline v1";
    let time = Instant::now();
    let (public, key) = slh_dsa_sha2_128s::KG::keygen_from_seed(&[1; 16], &[2; 16], &[3; 16]);
    let keygen = time.elapsed().as_nanos() as u64;
    let mut samples = Vec::new();
    for slot in 0..3 {
        let payload = message(slot);
        let time = Instant::now();
        let signature = key
            .try_sign_with_rng(&mut NoRandomness, &payload, context, false)
            .unwrap();
        let sign = time.elapsed().as_nanos() as u64;
        let time = Instant::now();
        assert!(public.verify(&payload, &signature, context));
        let verify = time.elapsed().as_nanos() as u64;
        samples.push(json!({"sign":{"elapsed_ns":sign}, "verify":{"elapsed_ns":verify}}));
    }
    json!({
        "mode": "SLH-DSA-SHA2-128s",
        "implementation": "fips205 0.5.0",
        "signature_bytes": slh_dsa_sha2_128s::SIG_LEN,
        "public_key_bytes": public.into_bytes().len(),
        "keygen": {"elapsed_ns":keygen},
        "samples": samples,
        "witness": witness(slh_dsa_sha2_128s::SIG_LEN),
    })
}

fn main() {
    let mut profiles = Vec::new();
    for width in [16, 24, 32] {
        for bits in [4, 8, 12] {
            let p = ChainParameters::new(width, bits).unwrap();
            profiles.push(root(p, 4));
            profiles.push(channel(p));
        }
    }
    for depth in [0, 6] {
        profiles.push(root(ChainParameters::new(24, 12).unwrap(), depth));
    }
    for (width, height, trees) in [
        (16, 6, 8),
        (16, 8, 10),
        (16, 12, 14),
        (24, 7, 14),
        (24, 12, 14),
        (32, 12, 14),
    ] {
        profiles.push(forest(width, height, trees));
    }
    profiles.push(slh_dsa());
    println!("{}", serde_json::to_string_pretty(&json!({
        "schema": "shz-pq07-sweep/v1",
        "cpu": env::args().nth(1).unwrap_or_else(|| "unspecified".into()),
        "os": env::consts::OS,
        "arch": env::consts::ARCH,
        "hash_count_scope": "instrumented scheme SHA-256 and HMAC calls, excluding journal, context preprocessing and SLH-DSA internals",
        "pin_storage": "synthetic in-memory checkpoint publication",
        "production_authorization": false,
        "profiles": profiles,
    })).unwrap());
}
