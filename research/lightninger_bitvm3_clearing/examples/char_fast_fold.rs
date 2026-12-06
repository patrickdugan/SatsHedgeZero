//! Fold exact BIP340 application votes emitted by the certified router
//! fixture. Reuses the existing MNR05 Secq relation without shape changes.
//! Outside the circuit: trusted checkpoint pin, proposal and command
//! commitments, membership, weights, prefix shape. The proof does not
//! establish deterministic execution, availability, or native acceptance.
use bincode::Options;
use halo2curves::secq256k1::Fq as F;
use nova_snark::{
    nova::{CompressedSNARK, PublicParams},
    provider::ipa_pc::EvaluationEngine,
    spartan::snark::RelaxedR1CSSNARK,
    traits::snark::RelaxedR1CSSNARKTrait,
};
use serde::Deserialize;
use serde_json::json;
use shz_char::{CommandBatch, Electorate, Hash, Proposal};
use shz_char::quorum::{application_vote_message, has_strict_quorum};
use shz_dex::routing::char::{
    advance_log, execution_root, AuthenticatedCommand, RouterEvent,
    fast::FastStep,
};
use shz_dlc::tagged_hash;
use shz_mnr05_bitvm3_ln_dlc::secq_schnorr_circuit::{
    Bip340StepSlot, Mnr05SecqBip340Step, E1, E2, MAX_AUTH_STEPS,
    compute_bounded_auth_accumulator_chain, prove_and_verify_secq_slots,
    secq_from_u128, u128_halves_le_from_digest,
};
use std::{collections::BTreeSet, fs, path::Path, time::Instant};

type S1 = RelaxedR1CSSNARK<E1, EvaluationEngine<E1>>;
type S2 = RelaxedR1CSSNARK<E2, EvaluationEngine<E2>>;
type Proof = CompressedSNARK<E1,E2,Mnr05SecqBip340Step,S1,S2>;
const MAX_FIXTURE: u64 = 16*1024*1024;
const MAX_PROOF: u64 = 512*1024;
const RELATION: &str = "shz-char-03/fast-vote-fold/v1";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema: String,
    electorate: Electorate,
    native_prefixes: Vec<Proposal>,
    steps: Vec<FastStep>,
}

fn need(ok: bool, why: &str) -> Result<(),String> {
    if ok { Ok(()) } else { Err(why.into()) }
}

fn bounded(path: &Path, max: u64) -> Result<Vec<u8>,String> {
    let f=fs::File::open(path).map_err(|e|e.to_string())?;
    use std::io::Read;
    let mut bytes=Vec::new();
    f.take(max+1).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    need(bytes.len() as u64<=max,"artifact too large")?;
    Ok(bytes)
}

fn digest(p: &Proposal) -> Result<Hash,String> {
    p.digest().map_err(|e|e.to_string())
}

// No BIP340 verification here. The circuit must verify every signature
// in the exact ordered slots that this checker reconstructs from the fixture.
fn slots(f: &Fixture, expected_native: Hash) -> Result<Vec<Bip340StepSlot>,String> {
    need(f.schema=="shz-char-fast-fold-fixture/v1","fixture schema")?;
    need(!f.steps.is_empty() && f.steps.len()<=32 &&
        f.native_prefixes.len()==f.steps.len(),"fixture window count")?;
    let final_p=f.native_prefixes.last().ok_or("missing native prefix")?;
    need(digest(final_p)?==expected_native,"independent native pin mismatch")?;
    let ctx=&final_p.context;
    let native_electorate=Electorate::new(ctx.network,ctx.venue,ctx.domain,ctx.anchor,
        f.electorate.members().to_vec()).map_err(|e|e.to_string())?;
    native_electorate.validate_context(final_p).map_err(|e|e.to_string())?;
    let mut pre=Vec::new();
    pre.extend(ctx.network); pre.extend(ctx.venue); pre.extend(ctx.domain); pre.extend(ctx.config);
    let fast_domain=tagged_hash(b"SHZ/CHAR/FAST-DOMAIN/V1",&pre);
    let e=Electorate::new(ctx.network,ctx.venue,fast_domain,ctx.anchor,
        native_electorate.members().to_vec()).map_err(|e|e.to_string())?;
    need(e==f.electorate,"fast electorate mismatch")?;
    let total=e.total_weight().map_err(|e|e.to_string())?;
    let mut previous=ctx.parent;
    let mut commands=Vec::new();
    let mut result=Vec::new();
    for (i,step) in f.steps.iter().enumerate() {
        let native=&f.native_prefixes[i];
        need(native.context==*ctx && native.journal_before==final_p.journal_before,
             "native prefix context mismatch")?;
        step.window.validate().map_err(|e|e.to_string())?;
        for (j,cmd) in step.window.commands.iter().enumerate() {
            let event=AuthenticatedCommand::decode(cmd)?.event;
            if j==0 {
                need(matches!(event,RouterEvent::AdmitIngressCut{..}),"missing cut")?;
            } else {
                need(matches!(event,RouterEvent::Submit{..}|RouterEvent::SubmitAgent{..}|RouterEvent::Process{..}),
                     "non-perpetual or interleaved command")?;
            }
        }
        commands.extend(step.window.commands.iter().cloned());
        let prefix=CommandBatch::new(commands.clone()).map_err(|e|e.to_string())?;
        native.validate_payload(&prefix).map_err(|e|e.to_string())?;
        need(native.window_start_us==prefix.commands[0].logical_time_us &&
            Some(native.window_end_us)==prefix.commands.last().unwrap().logical_time_us.checked_add(1),
            "noncanonical prefix interval")?;
        need(native.journal_after==advance_log(native.journal_before,&prefix)? &&
             native.pre_state==execution_root(&ctx.config,native.journal_before) &&
             native.post_state==execution_root(&ctx.config,native.journal_after),
             "execution prefix commitment mismatch")?;
        let mut fast=native.clone();
        fast.context.domain=fast_domain;
        fast.context.snapshot=e.id();
        fast.context.ballot=ctx.ballot.checked_mul(32).and_then(|n|n.checked_add(i as u64))
            .ok_or("slot overflow")?;
        fast.context.parent=previous;
        need(fast==step.proposal,"fast proposal mismatch")?;
        let p=digest(&fast)?;
        need(step.certificate.proposal==p && step.certificate.votes.len()==4,"certificate context or vote count")?;
        let mut votes=step.certificate.votes.clone();
        votes.sort_by_key(|v|v.anchor);
        let mut seen=BTreeSet::new();
        let mut weight=0u128;
        for v in votes {
            need(seen.insert(v.anchor),"duplicate voter")?;
            let m=e.member(&v.anchor).ok_or("unknown voter")?;
            weight=weight.checked_add(u128::from(m.weight)).ok_or("weight overflow")?;
            result.push(Bip340StepSlot {
                step_idx:u8::try_from(result.len()).map_err(|e|e.to_string())?,
                sighash_flag:0, // unused metadata; no Bitcoin spend authorization
                pubkey_x:m.operator,
                sighash32:application_vote_message(&v.anchor,&p),
                sig_rx:v.signature.r_x,
                sig_s:v.signature.s,
            });
        }
        need(has_strict_quorum(weight,total).map_err(|e|e.to_string())?,"underweight certificate")?;
        previous=p;
    }
    need(result.len()==4*f.steps.len() && result.len()<=MAX_AUTH_STEPS,"wrong slot count")?;
    Ok(result)
}

fn verify_bytes(bytes:&[u8], slots:&[Bip340StepSlot]) -> Result<serde_json::Value,String> {
    let (acc,_)=compute_bounded_auth_accumulator_chain(slots)?;
    let count=slots.len();
    need(count>=4,"requires at least one four-vote certificate")?;
    let opts=||bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes();
    let pp=PublicParams::<E1,E2,Mnr05SecqBip340Step>::setup(
        &Mnr05SecqBip340Step::blank(),&*S1::ck_floor(),&*S2::ck_floor()
    ).map_err(|e|format!("params: {e:?}"))?;
    let (_,vk)=Proof::setup(&pp).map_err(|e|format!("keys: {e:?}"))?;
    let proof:Proof=opts().with_limit(MAX_PROOF).deserialize(bytes).map_err(|e|e.to_string())?;
    let z0=vec![F::from(0u64);3];
    let (lo,hi)=u128_halves_le_from_digest(&acc);
    let expected=vec![F::from(count as u64),secq_from_u128(lo),secq_from_u128(hi)];
    let started=Instant::now();
    let actual=proof.verify(&vk,count,&z0).map_err(|e|format!("verify: {e:?}"))?;
    let proof_verify_seconds=started.elapsed().as_secs_f64();
    need(actual==expected,"proof output does not bind exact signature slots")?;
    need(proof.verify(&vk,count-1,&z0).is_err(),"wrong step count accepted")?;
    // Changing a vote message changes the expected terminal accumulator; the
    // same proof must never be accepted as proof of that altered transcript.
    let mut bad=slots.to_vec();
    bad[0].sighash32[0]^=1;
    let (other,_)=compute_bounded_auth_accumulator_chain(&bad)?;
    let (lo,hi)=u128_halves_le_from_digest(&other);
    need(actual!=vec![F::from(count as u64),secq_from_u128(lo),secq_from_u128(hi)],
         "changed vote transcript accepted")?;
    let mut flipped=bytes.to_vec();
    let mid=flipped.len()/2; flipped[mid]^=1;
    if let Ok(p)=opts().with_limit(MAX_PROOF).deserialize::<Proof>(&flipped) {
        need(p.verify(&vk,count,&z0).map_or(true,|out|out!=expected),
             "mutated proof accepted")?;
    }
    Ok(json!({
        "relation":RELATION,"verified":true,"signature_steps":count,
        "proof_verify_seconds_excluding_key_setup_and_controls":proof_verify_seconds,
        "auth_accumulator":hex::encode(acc),
        "vk_sha256":hex::encode(lightninger_bitvm3_clearing::gadgets::sha256_native(&opts().serialize(&vk).map_err(|e|e.to_string())?)),
        "proof_sha256":hex::encode(lightninger_bitvm3_clearing::gadgets::sha256_native(bytes)),
        "wrong_step_count_rejected":true,"changed_vote_transcript_rejected":true,"flipped_proof_rejected":true,
    }))
}

// Compare with the actual native BIP340 implementation on the same slots.
// This intentionally measures signature checks only, excluding replay and I/O.
fn direct(slots:&[Bip340StepSlot])->Result<serde_json::Value,String>{
    let mut samples=Vec::new();
    for _ in 0..7 {
        let started=Instant::now();
        for s in slots {
            shz_dlc::bip340_verify(&s.pubkey_x,&s.sighash32,
                &shz_dlc::Bip340Signature{r_x:s.sig_rx,s:s.sig_s})
                .map_err(|_|"native BIP340 failed")?;
        }
        samples.push(started.elapsed().as_secs_f64());
    }
    samples.sort_by(f64::total_cmp);
    let median=samples[samples.len()/2];
    Ok(json!({"signature_steps":slots.len(),"median_seconds":median,
        "samples_seconds":samples,"scope":"native signature checks only"}))
}

// Negative controls for the external context/quorum checker. This layer
// never treats a digest or a valid signature as native execution authority.
fn checker_controls(f:&Fixture,pin:Hash)->Result<serde_json::Value,String>{
    let original=slots(f,pin)?;
    let mut changed=f.clone();
    changed.steps[0].certificate.votes[1]=changed.steps[0].certificate.votes[0].clone();
    need(slots(&changed,pin).is_err(),"duplicate member accepted")?;
    changed=f.clone();
    changed.steps[0].certificate.votes.truncate(3);
    need(slots(&changed,pin).is_err(),"underweight certificate accepted")?;
    changed=f.clone();
    changed.steps[0].certificate.votes[0].anchor=[0;32];
    need(slots(&changed,pin).is_err(),"unknown member accepted")?;
    changed=f.clone();
    changed.steps[0].proposal.context.parent=[0x55;32];
    need(slots(&changed,pin).is_err(),"wrong parent accepted")?;
    let mut wrong=pin; wrong[0]^=1;
    need(slots(f,wrong).is_err(),"wrong independent pin accepted")?;
    changed=f.clone();
    changed.steps[0].certificate.votes.reverse();
    let reordered=slots(&changed,pin)?;
    need(original==reordered,"vote permutation changed canonical slots")?;
    changed=f.clone();
    changed.steps[0].certificate.votes[0].signature.s[0]^=1;
    let altered=slots(&changed,pin)?;
    need(compute_bounded_auth_accumulator_chain(&original)?.0 !=
         compute_bounded_auth_accumulator_chain(&altered)?.0,
         "signature alteration did not change accumulator")?;
    Ok(json!({"duplicate_rejected":true,"underweight_rejected":true,
        "unknown_rejected":true,"wrong_parent_rejected":true,"wrong_pin_rejected":true,
        "vote_permutation_canonical":true,"signature_alteration_changes_accumulator":true}))
}

fn main()->Result<(),String>{
    let args:Vec<_>=std::env::args().skip(1).collect();
    let [mode,fixture,pin,dest]=args.as_slice() else {
        return Err("usage: char_fast_fold prove|verify FIXTURE CHECKPOINT_PIN OUTPUT_DIR".into());
    };
    let f:Fixture=serde_json::from_slice(&bounded(Path::new(fixture),MAX_FIXTURE)?).map_err(|e|e.to_string())?;
    let pin_bytes=bounded(Path::new(pin),256)?;
    let expected_native:Hash=hex::decode(std::str::from_utf8(&pin_bytes).map_err(|e|e.to_string())?.trim())
        .map_err(|e|e.to_string())?.try_into().map_err(|_|"pin length")?;
    let controls=checker_controls(&f,expected_native)?;
    let slots=slots(&f,expected_native)?;
    let dest=Path::new(dest);
    if mode=="prove" {
        fs::create_dir_all(dest).map_err(|e|e.to_string())?;
        let direct_receipt=direct(&slots)?;
        let (proof,_,receipt)=prove_and_verify_secq_slots(&slots)?;
        fs::write(dest.join("votes.proof.bin"),&proof).map_err(|e|e.to_string())?;
        fs::write(dest.join("prove.json"),serde_json::to_vec_pretty(&json!({
            "relation":RELATION,"native_pin":hex::encode(expected_native),"proof":receipt,
            "windows":f.steps.len(),"direct":direct_receipt,"checker_controls":controls,
            "raw_signature_bytes":64*slots.len(),
            "slot_transcript_bytes":130*slots.len(),
            "fixture_bytes":fs::metadata(fixture).map_err(|e|e.to_string())?.len(),
            "scope":"application BIP340 signatures; semantic replay and native authority outside relation"
        })).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    } else if mode=="verify" {
        let proof=bounded(&dest.join("votes.proof.bin"),MAX_PROOF)?;
        let result=verify_bytes(&proof,&slots)?;
        println!("{}",serde_json::to_string_pretty(&json!({
            "verification":result,"native_pin":hex::encode(expected_native),
            "windows":f.steps.len(),"checker_controls":controls
        })).map_err(|e|e.to_string())?);
    } else {return Err("unknown mode".into())}
    Ok(())
}
