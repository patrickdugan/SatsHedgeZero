//! Public deterministic fixtures; these seeds must never hold funds.
use fips205::{
    slh_dsa_sha2_128s,
    traits::{KeyGen, SerDes, Signer},
};
use sha2::{Digest, Sha256};
use shz_pq_channel::{
    ChannelDomain, ChannelState, LabChannel, Operation, SIGNATURE_BYTES, SUITE_SLH_DSA_SHA2_128S,
    SignedState, SigningFence, witness_cost,
};
use std::{error::Error, time::Instant};

fn main() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let keys = [
        slh_dsa_sha2_128s::KG::keygen_from_seed(&[1; 16], &[2; 16], &[3; 16]).1,
        slh_dsa_sha2_128s::KG::keygen_from_seed(&[4; 16], &[5; 16], &[6; 16]).1,
    ];
    let keygen_seconds = started.elapsed().as_secs_f64();
    let domain = ChannelDomain {
        chain_genesis: [1; 32],
        deployment: [2; 32],
        channel_id: [3; 32],
        peer_keys: [
            keys[0].get_public_key().into_bytes(),
            keys[1].get_public_key().into_bytes(),
        ],
    };
    let tmp = tempfile::tempdir()?;
    let fence = SigningFence::create_new(tmp.path().join("signing-fence"))?;
    let mut channel = LabChannel::new(domain.clone(), fence.clone())?;
    let mut state = ChannelState {
        schema: 1,
        suite: SUITE_SLH_DSA_SHA2_128S,
        domain,
        operation: Operation::Fund,
        predecessor: [0; 32],
        sequence: 0,
        funding_epoch: 0,
        funding_txid: [4; 32],
        funding_vout: 0,
        capacity_sats: 100_000,
        balances_sats: [60_000, 39_000],
        exit_fee_sats: 1000,
        exit_delay_blocks: 144,
        settlement_journal_sha256: [5; 32],
    };
    let mut records = Vec::new();
    for operation in [Operation::Fund, Operation::Update, Operation::Splice] {
        if let Some(prior) = channel.latest() {
            state.sequence += 1;
            state.predecessor = prior.state.digest();
            state.balances_sats[0] -= 10_000;
            state.balances_sats[1] += 10_000;
        }
        state.operation = operation;
        if operation == Operation::Splice {
            state.funding_epoch += 1;
            state.funding_txid = [9; 32];
            state.capacity_sats += 20_000;
            state.balances_sats[0] += 20_000;
        }
        let started = Instant::now();
        let sigs = [
            channel.sign_next(&state, 0, &keys[0], 1)?,
            channel.sign_next(&state, 1, &keys[1], 1)?,
        ];
        let sign_seconds = started.elapsed().as_secs_f64();
        let signature_hashes: Vec<String> = sigs
            .iter()
            .map(|s| hex::encode(Sha256::digest(s)))
            .collect();
        let signed = SignedState {
            state: state.clone(),
            signatures: sigs,
        };
        let started = Instant::now();
        channel.apply(signed, 1)?;
        records.push(serde_json::json!({"operation":operation,"sequence":state.sequence,
            "two_signature_sign_seconds":sign_seconds,"verify_and_apply_seconds":started.elapsed().as_secs_f64(),
            "signature_bytes_each":SIGNATURE_BYTES,"state_sha256":hex::encode(state.digest()),
            "signature_sha256":signature_hashes}));
    }
    let pin = channel.pin()?;
    let snapshot = channel.latest().ok_or("missing snapshot")?.clone();
    let started = Instant::now();
    let mut recovered = LabChannel::recover(snapshot.state.domain.clone(), snapshot, pin, fence)?;
    let recovery_seconds = started.elapsed().as_secs_f64();
    let exit = recovered.force_close(pin, 500)?;
    recovered.complete_lab_exit(exit.earliest_height)?;
    let gates_closed = recovered.authorize_production().is_err();
    let report = serde_json::json!({"schema":"shz-pq-06-slh-channel/v1",
        "primitive":"FIPS-205 SLH-DSA-SHA2-128s","implementation":"fips205=0.5.0",
        "public_fixture_seed_only":true,"keygen_two_keys_seconds":keygen_seconds,"records":records,
        "recovery_verify_seconds":recovery_seconds,"exit_plan":exit,"closed_pin":recovered.pin()?,
        "hypothetical_two_signature_witness_at_2sat_vb":witness_cost(100,&[vec![7856,7856,71]],2)?,
        "bitcoin_pq_consensus_verified":false,"lightning_interop_verified":false,
        "durable_signing_fence":true,"production_gate_closed":gates_closed,"network_connections":0});
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
