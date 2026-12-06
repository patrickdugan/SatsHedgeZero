//! Private regtest only. The original custody roles verify the exact Nova
//! statement before signing. Bitcoin checks the boundary and their signatures.
#[path = "char_stage6/fixture.rs"]
mod fixture;
#[path = "char_stage6/relation.rs"]
mod relation;

use bincode::Options;
use ff::PrimeField;
use fixture::{Fixture, Lab, CAP};
use lightninger_bitvm3_clearing::{
    fold::{prove, E1, E2, S1, S2},
    gadgets::sha256_native,
};
use nova_snark::{
    nova::{CompressedSNARK, PublicParams},
    traits::snark::RelaxedR1CSSNARKTrait,
};
use relation::{context_hash, Lane, SpendStep, CSV, FEE, RELATION, TX_LEN};
use serde_json::{json, Value};
use shz_char::{
    native::{amount_sats, parse_hash, UPSTREAM_REVISION},
    Proposal,
};
use shz_dex::routing::char::{
    AuthenticatedCommand, EffectRecord, NativeEvidence, RouterEvent, SequencedBatch,
    SettlementReservation,
};
use shz_dlc::{bip340_sign, pubkey_x_from_secret, tagged_hash};
use shz_mnr05_bitvm3_ln_dlc::{
    bitvm3_taproot::{derive_wire_connector_pair, encode_boundary_preimage, BitVm3AssertionTree},
    core_regtest::IsolatedCoreNode,
};
use shz_nova_bitvm::bitvm3::{
    BitcoinNetworkCode, UtxoRefL2SettlementStatementV0, BITCOIN_REGTEST_GENESIS_HASH_HEX,
};
use shz_utxoref::mnr02::{SegwitTx, SegwitTxIn, SIGHASH_DEFAULT};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    process::Command,
};

const BOND: u64 = 1_000_000;
const OPERATOR: [u8; 32] = [41; 32];
const CHALLENGER: [u8; 32] = [42; 32];
type Proof = CompressedSNARK<E1, E2, SpendStep, S1, S2>;

fn ensure(test: bool, message: &str) -> Lab<()> {
    if test {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn write(path: &Path, bytes: &[u8]) -> Lab<()> {
    let mut f = File::options().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    #[cfg(unix)]
    File::open(path.parent().ok_or("output path has no parent")?)?.sync_all()?;
    Ok(())
}

fn record(p: &Path, value: &Value) -> Lab<()> {
    write(p, &serde_json::to_vec_pretty(value)?)
}

fn reservation_metadata(
    proposal: &Proposal,
    reservations: &[SettlementReservation; 2],
) -> Lab<[u8; 32]> {
    let canonical = proposal.canonical_bytes()?;
    let mut bytes = Vec::new();
    bytes.extend((canonical.len() as u32).to_le_bytes());
    bytes.extend(canonical);
    bytes.extend(b"BTC\0");
    for r in reservations {
        let e = &r.effect;
        ensure(e.receipt.is_none(), "already settled effect")?;
        bytes.extend(e.id);
        bytes.extend(e.batch_sequence.to_le_bytes());
        bytes.extend(e.batch);
        bytes.extend(e.channel.txid);
        bytes.extend(e.channel.vout.to_le_bytes());
        bytes.extend(e.authorization);
        bytes.extend(e.amount_sats.to_le_bytes());
        bytes.extend(r.owner);
        bytes.extend(r.peer);
        bytes.extend(r.monitor);
        bytes.extend(r.head.revision.to_le_bytes());
        bytes.extend(r.head.commitment.to_le_bytes());
        bytes.extend(r.head.state);
        for n in [
            r.collateral_sats,
            r.pending_sats,
            r.batch_margin_sats,
            r.batch_fee_sats,
            r.collected_sats,
            r.paid_sats,
        ] {
            bytes.extend(n.to_le_bytes());
        }
    }
    Ok(tagged_hash(b"SHZ/CHAR/BITVM/RESERVATION/V1", &bytes))
}

fn tree(boundary: &[u8; 72], claimed: &[u8; 72]) -> Lab<BitVm3AssertionTree> {
    let (_, _, wire_0, wire_1) = derive_wire_connector_pair(&[43; 32], 0);
    Ok(BitVm3AssertionTree::build_settlement(
        pubkey_x_from_secret(&OPERATOR)?,
        pubkey_x_from_secret(&CHALLENGER)?,
        CSV as u16,
        sha256_native(boundary),
        sha256_native(claimed),
        wire_0,
        wire_1,
    )?)
}

fn payout(key: &[u8; 32]) -> Lab<Vec<u8>> {
    let mut result = vec![0x51, 0x20];
    result.extend(pubkey_x_from_secret(key)?);
    Ok(result)
}

fn test_accept(node: &IsolatedCoreNode, tx_hex: &str) -> Lab<Value> {
    Ok(node.cli_json(&["testmempoolaccept", &serde_json::to_string(&[tx_hex])?])?[0].clone())
}

fn mine(node: &IsolatedCoreNode, blocks: u32, address: &str, stage: &str) -> Lab<Value> {
    let mined = node
        .cli_json(&["generatetoaddress", &blocks.to_string(), address])
        .map_err(|e| format!("{stage} at height {}: {e}", node.height()))?;
    eprintln!("{stage}: reached height {}", node.height());
    Ok(mined)
}

fn allowed(receipt: &Value) -> bool {
    receipt["allowed"] == true
}

fn prevouts(node: &IsolatedCoreNode, tx: &SegwitTx) -> Lab<Vec<Value>> {
    tx.inputs
        .iter()
        .map(|i| {
            let mut txid: Vec<_> = i.outpoint[..32].to_vec();
            txid.reverse();
            let vout = u32::from_le_bytes(i.outpoint[32..].try_into()?);
            let r = node.cli_json(&["gettxout", &hex::encode(&txid), &vout.to_string(), "true"])?;
            ensure(
                r["scriptPubKey"]["hex"] == hex::encode(&i.prevout_script_pubkey)
                    && amount_sats(&r["value"])? == i.prevout_value_sats,
                "live input script or value changed",
            )?;
            Ok(r)
        })
        .collect()
}

// The only dispatch available after a successful claim is of the exact persisted bytes.
fn reconcile(node: &IsolatedCoreNode, txid: &str, raw: &str) -> Lab<&'static str> {
    match node.cli_json(&["getrawtransaction", txid, "true"]) {
        Ok(found) => {
            ensure(found["hex"] == raw, "known txid has different bytes")?;
            if found["confirmations"].as_i64().unwrap_or(0) > 0 {
                return Ok("already-known");
            }
            match node.cli_json(&["getmempoolentry", txid]) {
                Ok(_) => return Ok("already-known"),
                Err(e) if e.contains("error code: -5") => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(e) if e.contains("error code: -5") => {}
        Err(e) => return Err(e.into()),
    }
    ensure(
        node.cli_raw(&["sendrawtransaction", raw])? == txid,
        "broadcast returned wrong txid",
    )?;
    Ok("broadcast-exact-bytes")
}

fn check_pin(source: &Path) -> Lab<()> {
    let git = |args: &[&str]| -> Lab<String> {
        let run = Command::new("git")
            .current_dir(source)
            .args(args)
            .output()?;
        ensure(run.status.success(), "could not check pinned Char tree")?;
        Ok(String::from_utf8(run.stdout)?.trim().to_owned())
    };
    ensure(
        git(&["rev-parse", "HEAD"])? == UPSTREAM_REVISION,
        "unexpected Char revision",
    )?;
    ensure(
        git(&["status", "--porcelain", "--untracked-files=no"])?.is_empty(),
        "Char tracked files changed",
    )
}

fn options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

fn check_instance_binding(
    step: &SpendStep,
    envelope: &SequencedBatch,
    reservations: &[SettlementReservation; 2],
) -> Lab<()> {
    let NativeEvidence::Node { observation } = &envelope.evidence else {
        return Err("native acceptance evidence required".into());
    };
    observation.verify_binding(&envelope.proposal)?;
    envelope.proposal.validate_payload(&envelope.commands)?;
    let metadata = reservation_metadata(&envelope.proposal, reservations)?;
    let outpoints = [
        step.stripped_tx[5..41].try_into()?,
        step.stripped_tx[46..82].try_into()?,
    ];
    ensure(
        metadata == step.metadata
            && context_hash(&metadata, &outpoints, &step.lanes) == step.context,
        "proposal or reservation differs from the public instance",
    )?;
    for (i, r) in reservations.iter().enumerate() {
        let explicitly_authorized = envelope.commands.commands.iter().any(|command| {
            matches!(AuthenticatedCommand::decode(command), Ok(authorization)
                if matches!(authorization.event, RouterEvent::AuthorizeSettlement { ref effect }
                    if effect == &r.effect))
        });
        ensure(
            explicitly_authorized,
            "proposal did not authorize the recorded effect",
        )?;
        let start = 5 + i * 41;
        let txid: Vec<_> = step.stripped_tx[start..start + 32]
            .iter()
            .copied()
            .rev()
            .collect();
        let vout = u32::from_le_bytes(step.stripped_tx[start + 32..start + 36].try_into()?);
        ensure(
            txid == r.effect.channel.txid
                && vout == r.effect.channel.vout
                && step.lanes[i]
                    == (Lane {
                        cap: r.collateral_sats,
                        paid: r.paid_sats,
                        collected: r.collected_sats,
                        pending: r.pending_sats,
                        margin: r.batch_margin_sats,
                    }),
            "funded outpoint or reserve arithmetic differs from the accepted reservation",
        )?;
    }
    Ok(())
}

fn verify_bundle(dir: &Path, wrapper_inputs: Option<&Path>) -> Lab<Value> {
    let step: SpendStep = serde_json::from_slice(&fs::read(dir.join("public-instance.json"))?)?;
    ensure(
        step.stripped_tx.len() == TX_LEN,
        "wrong stripped transaction length",
    )?;
    let journal: Vec<Value> = serde_json::from_slice(&fs::read(dir.join("native-journal.json"))?)?;
    let envelope: SequencedBatch = serde_json::from_value(
        journal.last().ok_or("no native accepted proposal")?["envelope"].clone(),
    )?;
    let reservations: [SettlementReservation; 2] =
        serde_json::from_slice(&fs::read(dir.join("reservations.json"))?)?;
    check_instance_binding(&step, &envelope, &reservations)?;
    let nova: Value = serde_json::from_slice(&fs::read(dir.join("nova.json"))?)?;
    let bytes = fs::read(dir.join("settlement.proof.bin"))?;
    let proof_digest = hex::encode(sha256_native(&bytes));
    let params =
        PublicParams::<E1, E2, SpendStep>::setup(&step, &*S1::ck_floor(), &*S2::ck_floor())?;
    let (_, vk) = Proof::setup(&params)?;
    let key_bytes = options().serialize(&vk)?;
    let key_digest = hex::encode(sha256_native(&key_bytes));
    let proof: Proof = options().with_limit(128 * 1024).deserialize(&bytes)?;
    ensure(
        nova["relation"] == RELATION
            && nova["proof_sha256"] == proof_digest
            && nova["vk_sha256"] == key_digest,
        "proof or verifier key hash mismatch",
    )?;
    let z = step.public();
    ensure(proof.verify(&vk, 1, &z)? == z, "wrong verified output")?;
    let mut rejected = Vec::new();
    for (name, index) in [
        ("proposal/reservations", 0),
        ("boundary", 2),
        ("settlement txid", 4),
        ("collateral prevout", 6),
        ("assertion prevout", 12),
        ("settlement amount", 16),
        ("payout script", 26),
    ] {
        let mut wrong = z.clone();
        wrong[index] += halo2curves::bn256::Fr::from(1);
        ensure(
            proof.verify(&vk, 1, &wrong).is_err(),
            "proof accepted substituted public claim",
        )?;
        rejected.push(name);
    }
    let mut result = json!({"relation": RELATION, "proof_sha256": proof_digest, "vk_sha256": key_digest,
        "proposal_digest":hex::encode(envelope.proposal.digest()?),
        "contract_id":hex::encode(envelope.proposal.context.venue),
        "policy_hash":hex::encode(envelope.proposal.context.config),
        "epoch_id":envelope.proposal.context.ballot + 1,
        "key_reconstructed":true, "proof_verified":true, "journal_binding_recomputed":true,
        "rejected_public_substitutions":rejected});
    if let Some(output) = wrapper_inputs {
        verify_spend_receipt(dir, &mut result)?;
        let bitcoin: Value = serde_json::from_slice(&fs::read(dir.join("regtest.json"))?)?;
        let statement = hex::decode(bitcoin["statement_hex"].as_str().ok_or("no statement")?)?;
        let z0: Vec<u8> = z
            .iter()
            .flat_map(|v| v.to_repr().as_ref().to_vec())
            .collect();
        fs::create_dir(output)?;
        for (name, data) in [
            ("nova_vk.bin", key_bytes.as_slice()),
            ("settlement.proof.bin", bytes.as_slice()),
            ("z0.bin", z0.as_slice()),
            ("expected_statement.bin", statement.as_slice()),
        ] {
            write(&output.join(name), data)?;
        }
        result["wrapper_inputs"] = json!({
            "nova_steps": 1, "z0_field_elements": z.len(), "z0_encoding": "BN254 Fr canonical little-endian",
            "z0_sha256": hex::encode(sha256_native(&z0)), "vk_bytes": key_bytes.len(),
            "statement_sha256": hex::encode(sha256_native(&statement)),
            "settlement_txid": hex::encode(step.txid()),
        });
        record(&output.join("inputs.json"), &result)?;
    }
    Ok(result)
}

fn verify_spend_receipt(dir: &Path, result: &mut Value) -> Lab<()> {
    let bitcoin: Value = serde_json::from_slice(&fs::read(dir.join("regtest.json"))?)?;
    let delivery: Value = serde_json::from_slice(&fs::read(dir.join("delivery.json"))?)?;
    let step: SpendStep = serde_json::from_slice(&fs::read(dir.join("public-instance.json"))?)?;
    let statement = UtxoRefL2SettlementStatementV0::decode(&hex::decode(
        bitcoin["statement_hex"]
            .as_str()
            .ok_or("no canonical statement")?,
    )?)?;
    let broadcast = hex::decode(
        delivery["raw_hex"]
            .as_str()
            .ok_or("no signed transaction")?,
    )?;
    ensure(
        broadcast.len() >= TX_LEN + 2 && broadcast[4..6] == [0, 1],
        "missing SegWit encoding",
    )?;
    let stripped = [
        &broadcast[..4],
        &broadcast[6..TX_LEN - 2],
        &broadcast[broadcast.len() - 4..],
    ]
    .concat();
    let mut wtxid = sha256_native(&sha256_native(&broadcast));
    wtxid.reverse();
    let assertion_txid: Vec<_> = step.stripped_tx[87..119].iter().copied().rev().collect();
    let assertion_vout = u32::from_le_bytes(step.stripped_tx[119..123].try_into()?);
    let txid = hex::encode(step.txid());
    ensure(
        stripped == step.stripped_tx
            && statement.settlement_txid == step.txid()
            && statement.assertion_txid == assertion_txid.as_slice()
            && statement.assertion_vout == assertion_vout
            && statement.commitment_hash == sha256_native(&step.boundary())
            && statement.network_code == BitcoinNetworkCode::Regtest
            && hex::encode(statement.chain_genesis_hash) == BITCOIN_REGTEST_GENESIS_HASH_HEX
            && hex::encode(statement.contract_id) == result["contract_id"]
            && hex::encode(statement.policy_hash) == result["policy_hash"]
            && statement.epoch_id == result["epoch_id"]
            && statement.program_hash == sha256_native(RELATION.as_bytes())
            && hex::encode(statement.verifying_key_hash) == result["vk_sha256"]
            && hex::encode(statement.statement_digest()) == bitcoin["statement_sha256"]
            && result["proof_sha256"] == bitcoin["proof_sha256"]
            && result["proposal_digest"] == bitcoin["proposal_digest"]
            && delivery["txid"] == txid
            && delivery["wtxid"] == hex::encode(wtxid)
            && bitcoin["confirmed"]["vin"][2]["txinwitness"][1] == hex::encode(step.boundary())
            && bitcoin["confirmed"]["hex"] == delivery["raw_hex"]
            && bitcoin["reconfirmed"]["hex"] == delivery["raw_hex"]
            && bitcoin["confirmed"]["blockhash"] != bitcoin["reconfirmed"]["blockhash"],
        "settlement envelope or confirmation differs from the exact proven spend",
    )?;
    result["raw_spend_statement_binding_verified"] = json!(true);
    Ok(())
}

fn run(source: &Path, bitcoind: &Path, dir: &Path) -> Lab<()> {
    check_pin(source)?;
    fs::create_dir(dir)?;
    let node = IsolatedCoreNode::spawn_with_args(
        bitcoind,
        &[
            "-connect=0",
            "-networkactive=0",
            "-txindex=1",
            "-charenable=1",
            "-charpeertarget=0",
            "-charbatchverifyminconnseconds=0",
            "-charattestintervalms=86400000",
            "-charprocessintervalms=50",
            "-charstakeepochlength=18",
            "-charstakeactivationlag=2",
        ],
    )?;
    node.cli_raw(&["createwallet", "char_stage6"])?;
    let address = node.cli_raw(&["getnewaddress", "", "bech32m"])?;
    node.mine_blocks(105, &address);
    let wal = dir.join("router.wal");
    let mut fixture = Fixture::new(&node, &address, &wal)?;
    let effects = fixture.prepare_close()?;
    let envelope = fixture.router.char_current_envelope()?;
    let proposal = &envelope.proposal;
    let get_reservation = |e: &EffectRecord| fixture.router.char_settlement_reservation(e);
    let reservations = [get_reservation(&effects[0])?, get_reservation(&effects[1])?];
    let metadata = reservation_metadata(proposal, &reservations)?;
    let mut stale = reservations.clone();
    stale[0].head.revision += 1;
    let mut unauthorized = effects[0].clone();
    unauthorized.amount_sats += 1;
    ensure(
        reservation_metadata(proposal, &stale)? != metadata
            && get_reservation(&unauthorized).is_err(),
        "accepted stale reservation or unapproved effect",
    )?;
    eprintln!(
        "native accepted exact proposal {} at ballot {}",
        hex::encode(proposal.digest()?),
        proposal.context.ballot
    );
    write(
        &dir.join("native-journal.json"),
        &serde_json::to_vec(&fixture.events)?,
    )?;
    record(&dir.join("reservations.json"), &json!(reservations))?;

    let mut tx = SegwitTx {
        version: 2,
        inputs: Vec::new(),
        outputs: Vec::new(),
        locktime: 0,
    };
    for r in &reservations {
        let seat = fixture
            .seats
            .iter()
            .find(|s| s.channel == r.effect.channel)
            .ok_or("unknown lane")?;
        let derived = seat
            .keys
            .map(|k| pubkey_x_from_secret(&k))
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        ensure(
            derived == [r.owner, r.peer, r.monitor]
                && r.collateral_sats == CAP
                && r.batch_fee_sats == 0
                && i128::from(r.paid_sats) - i128::from(r.collected_sats) == r.effect.amount_sats,
            "custody, collateral, fees or clearing mismatch",
        )?;
        tx.inputs.push(SegwitTxIn::from_display_txid(
            &hex::encode(seat.channel.txid),
            seat.channel.vout,
            0xffff_fffe,
            r.collateral_sats,
            seat.tree.script_pubkey.clone(),
        )?);
        tx.outputs.push((
            u64::try_from(i128::from(r.collateral_sats) + r.effect.amount_sats)?,
            seat.tree.script_pubkey.clone(),
        ));
    }
    tx.outputs.push((BOND - FEE, payout(&OPERATOR)?));
    let lanes = reservations.clone().map(|r| Lane {
        cap: r.collateral_sats,
        paid: r.paid_sats,
        collected: r.collected_sats,
        pending: r.pending_sats,
        margin: r.batch_margin_sats,
    });
    let context = context_hash(
        &metadata,
        &[tx.inputs[0].outpoint, tx.inputs[1].outpoint],
        &lanes,
    );
    // The boundary excludes inputs, so the assertion script can be funded
    // before the final proof binds its actual outpoint and the txid.
    let mut outputs = Vec::new();
    for (value, script) in &tx.outputs {
        outputs.extend(value.to_le_bytes());
        outputs.push(34);
        outputs.extend(script);
    }
    let boundary = encode_boundary_preimage(&context, &sha256_native(&outputs));
    let assertion = tree(&boundary, &boundary)?;
    let (assertion_txid, assertion_vout) = node.fund_p2tr_script(&assertion.script_pubkey, BOND);
    let mut false_claim = boundary;
    false_claim[8] ^= 1;
    let bad_assertion = tree(&boundary, &false_claim)?;
    let (bad_txid, bad_vout) = node.fund_p2tr_script(&bad_assertion.script_pubkey, BOND);
    tx.inputs.push(SegwitTxIn::from_display_txid(
        &assertion_txid,
        assertion_vout,
        CSV,
        BOND,
        assertion.script_pubkey.clone(),
    )?);
    let proposed_prevouts = prevouts(&node, &tx)?;
    let step = SpendStep {
        context,
        metadata,
        stripped_tx: tx.serialize_unsigned(),
        lanes,
        bond: BOND,
    };
    ensure(
        step.boundary() == boundary && hex::encode(step.txid()) == tx.txid_hex(),
        "wrong boundary or txid",
    )?;
    record(&dir.join("public-instance.json"), &json!(step))?;
    let z = step.public();
    let (proof_receipt, proof_bytes) = prove(
        RELATION,
        &step,
        std::slice::from_ref(&step),
        &z,
        &z,
        &mut |line| eprintln!("{line}"),
    )?;
    write(&dir.join("settlement.proof.bin"), &proof_bytes)?;
    record(&dir.join("nova.json"), &json!(proof_receipt))?;
    let independent = verify_bundle(dir, None)?;
    record(&dir.join("independent-verification.json"), &independent)?;
    let statement = UtxoRefL2SettlementStatementV0 {
        network_code: BitcoinNetworkCode::Regtest,
        chain_genesis_hash: parse_hash(&node.cli_raw(&["getblockhash", "0"])?)?,
        contract_id: proposal.context.venue,
        commitment_hash: sha256_native(&boundary),
        assertion_txid: parse_hash(&assertion_txid)?,
        settlement_txid: step.txid(),
        program_hash: sha256_native(RELATION.as_bytes()),
        verifying_key_hash: parse_hash(&proof_receipt.vk_sha256)?,
        policy_hash: proposal.context.config,
        epoch_id: proposal.context.ballot + 1,
        assertion_vout,
    };
    statement.validate_nonzero()?;
    ensure(
        UtxoRefL2SettlementStatementV0::decode(&statement.encode())? == statement,
        "statement round trip failed",
    )?;
    let current = fixture.router.char_current_envelope()?;
    let live = [get_reservation(&effects[0])?, get_reservation(&effects[1])?];
    ensure(
        current.proposal == envelope.proposal
            && live == reservations
            && reservation_metadata(&current.proposal, &live)? == metadata,
        "reservation changed before signing",
    )?;
    prevouts(&node, &tx)?;
    for (i, r) in reservations.iter().enumerate() {
        let seat = fixture
            .seats
            .iter()
            .find(|s| s.channel == r.effect.channel)
            .ok_or("unknown lane")?;
        let msg = tx.bip341_sighash(i, SIGHASH_DEFAULT, Some(&seat.tree.route_leaf_hash))?;
        let mut witness = [1, 2, 0]
            .into_iter()
            .map(|k| bip340_sign(&seat.keys[k], &msg).map(|s| s.to_bytes().to_vec()))
            .collect::<Result<Vec<_>, _>>()?;
        witness.extend([
            seat.tree.route_cet_script.clone(),
            seat.tree.route_control_block.clone(),
        ]);
        tx.inputs[i].witness = witness;
    }
    let msg = tx.bip341_sighash(2, SIGHASH_DEFAULT, Some(&assertion.optimistic_leaf_hash))?;
    tx.inputs[2].witness = vec![
        bip340_sign(&OPERATOR, &msg)?.to_bytes().to_vec(),
        boundary.to_vec(),
        assertion.optimistic_payout_script.clone(),
        assertion.optimistic_control_block.clone(),
    ];
    let txid = tx.txid_hex();
    let raw = hex::encode(tx.serialize_segwit());
    let delivery = json!({"txid":txid,"wtxid":tx.wtxid_hex(),"raw_hex":raw,"effects":effects});
    record(&dir.join("delivery.json"), &delivery)?;
    for e in &effects {
        ensure(
            fixture
                .router
                .char_claim_effect_native(&mut fixture.backend, e.clone())?,
            "new exact spend claim deduplicated",
        )?;
    }
    let claim_tip = fixture.router.tip()?;
    let (mut router, mut backend) = fixture.recover(&wal, claim_tip)?;
    for e in &effects {
        ensure(
            !router.char_claim_effect_native(&mut backend, e.clone())?,
            "journal recovery reclaimed a delivery",
        )?;
    }
    let recovered: Value = serde_json::from_slice(&fs::read(dir.join("delivery.json"))?)?;
    ensure(recovered == delivery, "durable delivery bytes changed")?;
    let exact_raw = recovered["raw_hex"].as_str().ok_or("no recovered bytes")?;
    let assertion_blocks = mine(&node, 1, &address, "confirmed the assertion bonds")?;
    let funded_prevouts = prevouts(&node, &tx)?;
    ensure(
        funded_prevouts[2]["confirmations"].as_u64() == Some(1),
        "assertion did not confirm",
    )?;
    let historical_lookup = match backend.observe_decision(proposal, 1) {
        Ok(observation) => json!({"found":observation.is_some()}),
        Err(error) => json!({"error":error.to_string()}),
    };
    eprintln!("signed delivery and both claims survived journal reopen");
    let early = test_accept(&node, &raw)?;
    ensure(
        !allowed(&early) && early["reject-reason"] == "non-BIP68-final",
        "premature payout did not fail CSV",
    )?;

    let honest_challenge = assertion.sign_disprove_boundary_tx(
        &assertion_txid,
        assertion_vout,
        BOND,
        FEE,
        &CHALLENGER,
        payout(&CHALLENGER)?,
        &boundary,
    )?;
    let honest_hex = hex::encode(honest_challenge.serialize_segwit());
    let honest_probe = test_accept(&node, &honest_hex)?;
    ensure(!allowed(&honest_probe), "honest assertion could be slashed")?;
    let bad_challenge = bad_assertion.sign_disprove_boundary_tx(
        &bad_txid,
        bad_vout,
        BOND,
        FEE,
        &CHALLENGER,
        payout(&CHALLENGER)?,
        &false_claim,
    )?;
    let bad_hex = hex::encode(bad_challenge.serialize_segwit());
    let challenge_probe = test_accept(&node, &bad_hex)?;
    ensure(allowed(&challenge_probe), "false boundary challenge failed")?;
    let challenge_txid = node.cli_raw(&["sendrawtransaction", &bad_hex])?;
    let challenge_blocks = mine(
        &node,
        CSV - 1,
        &address,
        "confirmed the disprove and waited for CSV",
    )?;
    let slash = node.cli_json(&["getrawtransaction", &challenge_txid, "true"])?;
    ensure(
        slash["confirmations"].as_u64().unwrap_or(0) > 0,
        "slash did not confirm",
    )?;

    let mut wrong_out = tx.clone();
    wrong_out.outputs[0].0 += 1;
    wrong_out.outputs[1].0 -= 1;
    let wrong_out_hex = hex::encode(wrong_out.serialize_segwit());
    let wrong_out_probe = test_accept(&node, &wrong_out_hex)?;
    let mut wrong_boundary = tx.clone();
    wrong_boundary.inputs[2].witness[1][8] ^= 1;
    let wrong_boundary_hex = hex::encode(wrong_boundary.serialize_segwit());
    let wrong_boundary_probe = test_accept(&node, &wrong_boundary_hex)?;
    let valid = test_accept(&node, &raw)?;
    ensure(
        !allowed(&wrong_out_probe) && !allowed(&wrong_boundary_probe) && allowed(&valid),
        &format!(
            "settlement differential failed: {wrong_out_probe} {wrong_boundary_probe} {valid}"
        ),
    )?;

    // The journal has already replayed the original native roll and two
    // claims. No new authorizations are requested after the chain advances.
    backend.check_anchors(&[proposal.context.anchor])?;
    let initial_delivery = reconcile(&node, &txid, exact_raw)?;
    let repeat_delivery = reconcile(&node, &txid, exact_raw)?;
    ensure(
        initial_delivery == "broadcast-exact-bytes" && repeat_delivery == "already-known",
        "duplicate dispatch",
    )?;
    let settlement_blocks = mine(&node, 1, &address, "confirmed exact settlement")?;
    let confirmed = node.cli_json(&["getrawtransaction", &txid, "true"])?;
    ensure(
        confirmed["confirmations"].as_u64() == Some(1),
        "exact spend did not confirm",
    )?;
    for e in &effects {
        router.char_complete_effect(e.id, step.txid())?;
    }
    let block = confirmed["blockhash"]
        .as_str()
        .ok_or("no settlement block")?;
    node.cli_raw(&["invalidateblock", block])?;
    let detach_tip = node.cli_raw(&["getbestblockhash"])?;
    ensure(detach_tip != block, "settlement block stayed active")?;
    backend.check_anchors(&[proposal.context.anchor])?;
    let replay = reconcile(&node, &txid, exact_raw)?;
    let alternate_miner = node.cli_raw(&["getnewaddress", "", "bech32m"])?;
    let reorg_blocks = mine(
        &node,
        2,
        &alternate_miner,
        "reconfirmed settlement on alternate branch",
    )?;
    let reconfirmed = node.cli_json(&["getrawtransaction", &txid, "true"])?;
    ensure(
        reconfirmed["hex"] == exact_raw
            && reconfirmed["blockhash"] != block
            && reconfirmed["confirmations"].as_u64().unwrap_or(0) > 0,
        "reorg recovery differs from exact spend",
    )?;
    let persisted_effects = router.char_effects()?;
    for e in &effects {
        let mut completed = e.clone();
        completed.receipt = Some(step.txid());
        ensure(
            persisted_effects.contains(&completed),
            "reorg lost the original completion",
        )?;
        let wrong_receipt = [7; 32];
        ensure(
            router.char_complete_effect(e.id, wrong_receipt).is_err(),
            "settlement receipt could be replaced",
        )?;
    }
    let status = router.char_status()?.ok_or("no Char status after reorg")?;
    ensure(
        status.completed_effects == 2 && status.pending_effects == 0,
        "wrong completed effect count",
    )?;
    record(
        &dir.join("regtest.json"),
        &json!({
            "schema":RELATION, "source_revision":UPSTREAM_REVISION,
            "bitcoind_sha256":hex::encode(sha256_native(&fs::read(bitcoind)?)),
            "version":node.cli_json(&["getnetworkinfo"])?["subversion"], "frozen":status.frozen,
            "chain":node.cli_json(&["getblockchaininfo"])?, "proposal_digest":hex::encode(proposal.digest()?),
            "reservations":reservations,"boundary_hex":hex::encode(boundary),
            "preclaim_prevouts":proposed_prevouts,"funded_prevouts":funded_prevouts,"historical_native_lookup":historical_lookup,
            "statement_hex":hex::encode(statement.encode()),"statement_sha256":hex::encode(statement.statement_digest()),
            "proof_sha256":proof_receipt.proof_sha256,"sig_checks":7,"settlement_vsize":tx.vsize(),
            "core_probes":{"early":early,"honest_challenge":honest_probe,"bad_challenge":challenge_probe,
                "wrong_outputs":wrong_out_probe,"wrong_boundary":wrong_boundary_probe,"right_spend":valid},
            "wrong_outputs_hex":wrong_out_hex,"wrong_boundary_hex":wrong_boundary_hex,
            "honest_challenge_hex":honest_hex,"false_assertion_disprove_hex":bad_hex,"confirmed_disprove":slash,
            "confirmed":confirmed,"detached_tip":detach_tip,"reconfirmed":reconfirmed,
            "mined_blocks":{"assertion":assertion_blocks,"challenge":challenge_blocks,
                "initial_settlement":settlement_blocks,"alternate":reorg_blocks},
            "initial_delivery":initial_delivery,"repeat_delivery":repeat_delivery,"reorg_delivery":replay,
            "stale_reservation_binding_changed":true,"unauthorized_effect_rejected":true,
            "journal_claim_tip":claim_tip,"journal_final_tip":router.tip()?, "char_status":status,
            "receipt_replacement_rejected":true,"duplicate_claim_after_journal_reopen_rejected":true,
            "reorg_retained_effects":persisted_effects,
            "nova_exact_spend_verified":true,"bitvm_boundary_consensus_enforced":true,
            "permissionless_full_nova_verifier":false
        }),
    )?;
    Ok(())
}

fn main() -> Lab<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, dir] if mode == "verify" => {
            let dir = Path::new(dir);
            let mut result = verify_bundle(dir, None)?;
            verify_spend_receipt(dir, &mut result)?;
            println!("{result}");
        }
        [mode, dir, output] if mode == "export-wrap-inputs" => {
            println!("{}", verify_bundle(Path::new(dir), Some(Path::new(output)))?);
        }
        [source, bitcoind, dir] => run(Path::new(source), Path::new(bitcoind), Path::new(dir))?,
        _ => return Err("usage: char_bitvm_stage6 <pinned-char-source> <bitcoind> <new-output-dir> | verify <bundle> | export-wrap-inputs <bundle> <new-output-dir>".into()),
    }
    Ok(())
}
