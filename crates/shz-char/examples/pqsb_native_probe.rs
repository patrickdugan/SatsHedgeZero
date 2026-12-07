//! PQSB-06K: exercise the dedicated registry through a throwaway native
//! regtest node created by qualify_native.py. Synthetic data only.
#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;
    use shz_char::{
        ApplicationVote, Certificate, Electorate, StakeMember,
        native::{CookieRpcTransport, NativeCharBackend, RpcTransport, parse_hash},
        pqsb_native::{NativeJournal, Policy, provision, verify_native_extension},
        pqsb_registry::{Command, Head, pool_id},
    };
    use shz_dlc::pubkey_x_from_secret;
    use std::{env, fs, net::SocketAddr, path::Path, thread, time::{Duration, Instant}};
    let args: Vec<_> = env::args().collect();
    if args.len() != 5 { return Err("usage: pqsb_native_probe LOOPBACK_RPC COOKIE DOMAIN_HEX ANCHORS_JSON".into()); }
    let preimage = hex::decode(&args[3])?;
    let verifier_preimage = preimage.clone();
    if preimage != b"SHZ/PQSB-06K/private-regtest/v1" { return Err("dedicated qualification domain required".into()); }
    let address: SocketAddr = args[1].parse()?;
    let rpc = CookieRpcTransport::new(address, &args[2], Duration::from_secs(15))?;
    let mut backend = NativeCharBackend::new(rpc, preimage)?;
    let network = backend.check_regtest()?;
    let anchor = backend.current_anchor()?;
    let anchors: Vec<String> = serde_json::from_slice(&fs::read(&args[4])?)?;
    if anchors.len() != 5 { return Err("requires five synthetic anchors".into()); }
    let members = anchors.iter().enumerate().map(|(i,a)| {
        Ok(StakeMember {
            anchor: parse_hash(a)?,
            operator: pubkey_x_from_secret(&[i as u8+1;32]).map_err(|_| "fixture key")?,
            weight:10_000_000,
        })
    }).collect::<Result<Vec<_>,Box<dyn std::error::Error>>>()?;
    let electorate = Electorate::new(network,[8;32],backend.domain().hash,anchor,members)?;
    backend.verify_electorate(&electorate)?;
    let info = backend.get_domain_info()?;
    let ballot=info["next_ballot"].as_u64().ok_or("missing next ballot")?;
    if ballot!=0 {return Err("fresh dedicated domain required".into());}
    let policy=Policy::new(electorate.clone(),ballot,1,[9;32],[10;32],[11;32])?;
    let path=Path::new(&args[4]).with_file_name("pqsb06k-evidence.journal");
    provision(&path,&policy)?;
    let genesis=fs::read(&path)?;
    let mut journal=NativeJournal::open(&path,policy.clone(),Head::GENESIS)?;
    let commitments=vec![[21;20],[22;20],[23;20]];
    let scope=[31;32];let witness=[41;32];let pool=pool_id(policy.domain(),scope,&commitments)?;
    let commands=vec![Command::Register{scope,commitments},Command::Reserve{pool,witness}];
    let (proposal,batch)=journal.candidate(&commands,(100,200),110)?;
    if journal.reservation(&pool).is_some() {return Err("preview changed state".into());}
    let sign=|p:&shz_char::Proposal| -> Result<Certificate,Box<dyn std::error::Error>> {
        let votes=anchors.iter().enumerate().map(|(i,a)| {
            Ok(ApplicationVote::sign(parse_hash(a)?,p,&[i as u8+1;32])?)
        }).collect::<Result<Vec<_>,Box<dyn std::error::Error>>>()?;
        Ok(Certificate::new(p.digest()?,votes))
    };
    let certificate=sign(&proposal)?;
    let started=Instant::now();
    if !backend.publish_expected(ballot,proposal.digest()?)? {return Err("publish failed".into());}
    backend.request_attestation()?;
    let deadline=Instant::now()+Duration::from_secs(120);
    let observation=loop {
        if let Some(o)=backend.observe_decision(&proposal,1)? {break o;}
        if Instant::now()>=deadline {return Err("native decision timeout".into());}
        thread::sleep(Duration::from_millis(100));
    };
    let decision_ms=started.elapsed().as_millis();
    let head=journal.append_native_metadata(&mut backend,Head::GENESIS,proposal.clone(),batch.clone(),certificate.clone())?;
    let append_ms=started.elapsed().as_millis();
    if head.sequence!=1 || journal.reservation(&pool)!=Some((Some(witness),false)) {return Err("append state".into());}
    drop(journal);
    if NativeJournal::open(&path,policy.clone(),Head::GENESIS).is_ok() {return Err("stale pin accepted".into());}
    let mut journal=NativeJournal::open(&path,policy.clone(),head)?;
    if journal.reservation(&pool)!=Some((Some(witness),false)) {return Err("replay state".into());}
    let saved=fs::read(&path)?;
    let rpc=CookieRpcTransport::new(address,&args[2],Duration::from_secs(15))?;
    let mut verifier=NativeCharBackend::new(rpc,verifier_preimage)?;
    let verified=verify_native_extension(&policy,&mut verifier,&genesis,&saved,Head::GENESIS)?;
    if verified!=head {return Err("independent verifier head mismatch".into());}
    if verify_native_extension(&policy,&mut verifier,&saved,&saved,head).is_ok() {return Err("non-extension accepted".into());}
    let mut mutated=saved.clone();mutated[0]^=1;
    if verify_native_extension(&policy,&mut verifier,&genesis,&mutated,Head::GENESIS).is_ok() {return Err("changed prefix accepted".into());}
    let (next,next_batch)=journal.candidate(&[Command::Reserve{pool,witness:[42;32]}],(200,300),210)?;
    let next_cert=sign(&next)?;
    // The qualifier owns a throwaway regtest chain. Invalidate the pinned tip
    // and exercise the actual native ancestry gate, without publishing a spend.
    backend.transport_mut().call("invalidateblock",json!([hex::encode(anchor.block_hash)]))?;
    if verify_native_extension(&policy,&mut verifier,&genesis,&saved,Head::GENESIS).is_ok() {return Err("orphan evidence independently accepted".into());}
    let err=journal.append_native_metadata(&mut backend,head,next,next_batch,next_cert);
    if err.is_ok() || !journal.is_frozen() || journal.head()!=head ||
        journal.reservation(&pool)!=Some((Some(witness),false)) || fs::read(&path)?!=saved {
        return Err("reorg did not preserve exposure history".into());
    }
    println!("{}",serde_json::to_string_pretty(&json!({
        "qualified":true,"scope":"one isolated private-regtest node, five local anchors, no funds or witness egress",
        "electorate":electorate,"proposal":proposal,"commands":batch,"certificate":certificate,
        "observation":observation,"policy_id":hex::encode(policy.id()),"head_sequence":head.sequence,
        "head_digest":hex::encode(head.digest),"journal_hex":hex::encode(saved),
        "checks":{"preview_isolated":true,"native_append":true,"nonempty_replay":true,
                  "stale_pin_refused":true,"reorg_frozen":true,"reorg_journal_unchanged":true,
                  "independent_extension_verified":true,"prefix_mutation_refused":true,"orphan_extension_refused":true},
        "publish_to_decision_ms":decision_ms,"publish_to_append_ms":append_ms
    }))?);
    Ok(())
}
#[cfg(not(unix))]
fn main() { panic!("Unix-only private regtest qualifier"); }
