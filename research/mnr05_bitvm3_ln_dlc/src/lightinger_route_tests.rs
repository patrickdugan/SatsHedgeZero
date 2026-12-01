//! Fixed-profile relation, adversarial controls and live isolated Core drills.
//! Only disposable keys. This is a boundary-commitment connector, not a complete BitVM verifier.
use super::{IsolatedCoreNode,p2tr_spk_from_seed};
use crate::{
    bitvm3_taproot::{BitVm3AssertionTree,derive_wire_connector_pair},
    lightinger_route::{hash,Policy,RouteStep,CSV,BOND,TX_LEN,prove_fixture},
};
use ed25519_dalek::{Signer,SigningKey};
use ff::Field;
use halo2curves::bn256::Fr as F;
use nova_snark::{
    frontend::{gadgets::num::AllocatedNum,test_cs::TestConstraintSystem,ConstraintSystem},
    traits::circuit::StepCircuit,
};
use shz_dlc::{bip340_sign,pubkey_x_from_secret};
use shz_utxoref::mnr02::{SegwitTx,SegwitTxIn,encode_taproot_witness_sig,SIGHASH_DEFAULT};
use std::path::Path;

const X: [u32;8] = [20_000,0,0,0,0,0,0,25_000];
const VAULT_SK: [[u8;32];2] = [[0x41;32],[0x42;32]];
const OP: [u8;32] = [0x51;32];
const CH: [u8;32] = [0x52;32];
const GENESIS: &str="0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

fn policy(outpoints:[[u8;36];2])->Policy{
    Policy{
        genesis:hex::decode(GENESIS).unwrap().try_into().unwrap(),
        deployment:hash(b"LGTR-01 disposable regtest deployment"),
        parent:hash(b"LGTR-01 fixed fixture parent"),
        epoch:1,outpoints,
        prev_scripts:[p2tr_spk_from_seed(VAULT_SK[0][0]).try_into().unwrap(),
                      p2tr_spk_from_seed(VAULT_SK[1][0]).try_into().unwrap()],
        funding:[100_000,120_000],protected:[30_000,40_000],fees:[500,500],
        grants:[30_000,30_000],caps:X,demand:[20_000,25_000],
        out_scripts:std::array::from_fn(|i|p2tr_spk_from_seed(0x60+i as u8).try_into().unwrap()),
    }
}
fn route_boundary(policy:&[u8;32],plan:&[u8;32])->[u8;72]{
    let mut out=[0u8;72];
    out[..8].copy_from_slice(b"LGRBND01");
    out[8..40].copy_from_slice(policy);
    out[40..].copy_from_slice(plan);
    out
}
fn assert_tree(p:&Policy,claimed_plan:[u8;32])->BitVm3AssertionTree{
    let canonical=route_boundary(&p.digest(),&p.plan_digest(&X));
    let claimed=route_boundary(&p.digest(),&claimed_plan);
    let (_,_,w0,w1)=derive_wire_connector_pair(&p.digest(),0);
    BitVm3AssertionTree::build(pubkey_x_from_secret(&OP).unwrap(),pubkey_x_from_secret(&CH).unwrap(),
        CSV,hash(&canonical),hash(&claimed),w0,w1).unwrap()
}
fn check_assertion_pin(p:&Policy,tree:&BitVm3AssertionTree,connector:&SegwitTxIn){
    let expected=assert_tree(p,p.plan_digest(&X));
    assert_eq!(tree.script_pubkey,expected.script_pubkey);
    assert_eq!(connector.prevout_script_pubkey,expected.script_pubkey);
    assert_eq!(connector.prevout_value_sats,BOND);
}
fn sign(mut tx:SegwitTx,tree:&BitVm3AssertionTree)->SegwitTx{
    for (i,sk) in VAULT_SK.iter().enumerate(){
        let sh=tx.bip341_sighash(i,SIGHASH_DEFAULT,None).unwrap();
        tx.inputs[i].witness=vec![encode_taproot_witness_sig(&bip340_sign(sk,&sh).unwrap(),SIGHASH_DEFAULT)];
    }
    let sh=tx.bip341_sighash(2,SIGHASH_DEFAULT,Some(&tree.optimistic_leaf_hash)).unwrap();
    tx.inputs[2].witness=vec![encode_taproot_witness_sig(&bip340_sign(&OP,&sh).unwrap(),SIGHASH_DEFAULT),
        tree.optimistic_payout_script.clone(),tree.optimistic_control_block.clone()];
    tx
}
fn static_step()->RouteStep{
    let p=policy([[1;36],[2;36]]);
    let tree=assert_tree(&p,p.plan_digest(&X));
    let conn=SegwitTxIn::from_display_txid(&"03".repeat(32),0,u32::from(CSV),BOND,tree.script_pubkey).unwrap();
    let tx=p.tx(&X,conn).unwrap();
    RouteStep{policy:p,x:X,stripped:tx.serialize_unsigned()}
}
fn satisfied(step:&RouteStep,z:&[F])->bool{
    let mut cs=TestConstraintSystem::<F>::new();
    let state:Vec<_>=z.iter().enumerate().map(|(i,&v)|
        AllocatedNum::alloc_infallible(cs.namespace(||format!("state{i}")),||v)).collect();
    let out=step.synthesize(&mut cs,&state).unwrap();
    assert_eq!(out.len(),7);
    if !cs.is_satisfied(){return false;}
    let mut expected=z.to_vec();expected[6]=F::ONE;
    out.iter().map(|n|n.get_value().unwrap()).collect::<Vec<_>>()==expected
}
#[test]
fn lightinger_route_native_and_r1cs(){
    let good=static_step();
    assert_eq!(good.stripped.len(),TX_LEN);
    let golden:serde_json::Value=serde_json::from_str(include_str!("../artifacts/lightinger_reference.json")).unwrap();
    assert_eq!(hex::encode(good.policy.digest()),golden["policy_digest"].as_str().unwrap());
    assert_eq!(hex::encode(good.policy.plan_digest(&X)),golden["plan_digest"].as_str().unwrap());
    assert_eq!(hex::encode(hash(&hash(&good.stripped))),golden["tx_sha256d_wire"].as_str().unwrap());
    let signer=SigningKey::from_bytes(&[0x71;32]);
    let pin=good.policy.digest();let sig=signer.sign(&pin);
    good.policy.verify_pin(&pin,&signer.verifying_key(),&sig).unwrap();
    assert_eq!(good.policy.residuals(&X).unwrap(),[79_500,94_500]);
    assert!(satisfied(&good,&good.z0()));
    let mut bad=good.clone();bad.policy.epoch+=1;
    assert!(bad.policy.verify_pin(&pin,&signer.verifying_key(),&sig).is_err());
    assert!(!satisfied(&bad,&good.z0()));
    // Identical vault/recipient totals, but swap the grant on each allocation.
    // Only triple-specific authorization changes.
    let mut bad=good.clone();bad.x=[0,0,0,25_000,20_000,0,0,0];
    assert!(bad.policy.residuals(&bad.x).is_err());
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.policy.grants[0]=19_999;
    assert!(bad.policy.residuals(&bad.x).is_err());
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.policy.protected[0]=79_501;
    assert!(bad.policy.residuals(&bad.x).is_err());
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.policy.demand[1]+=1;
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.policy.fees[0]+=1;
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.stripped[138+2]^=1; // beneficiary
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.stripped[129]^=1; // amount
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.stripped[5]^=1; // funding outpoint
    assert!(!satisfied(&bad,&bad.z0()));
    let mut bad=good.clone();bad.stripped[124]^=1; // connector sequence
    assert!(!satisfied(&bad,&bad.z0()));
    let mut z=good.z0();z[4]+=F::ONE;
    assert!(!satisfied(&good,&z));
    let mut z=good.z0();z[6]=F::ONE;
    assert!(!satisfied(&good,&z));
    println!("LGTR native/R1CS fixture and 12 adverse controls passed");
}

fn sats(v:&serde_json::Value)->u64{
    let s=v.to_string();
    let (whole,frac)=s.split_once('.').unwrap_or((&s,""));
    assert!(frac.len()<=8&&frac.bytes().all(|c|c.is_ascii_digit()));
    let decimals=format!("{frac:0<8}");
    whole.parse::<u64>().unwrap()*100_000_000+decimals.parse::<u64>().unwrap()
}
fn check_prevout(node:&IsolatedCoreNode,input:&SegwitTxIn){
    let mut txid=input.outpoint[..32].to_vec();txid.reverse();
    let v=u32::from_le_bytes(input.outpoint[32..].try_into().unwrap());
    let o=node.cli_json(&["gettxout",&hex::encode(txid),&v.to_string(),"true"]).unwrap();
    assert!(!o.is_null());
    assert_eq!(sats(&o["value"]),input.prevout_value_sats);
    assert_eq!(o["scriptPubKey"]["hex"].as_str().unwrap(),hex::encode(&input.prevout_script_pubkey));
    assert!(o["confirmations"].as_u64().unwrap()>=1);
}
fn funded_policy(node:&IsolatedCoreNode,addr:&str)->Policy{
    let mut outpoints=[[0;36];2];
    for (i,sk) in VAULT_SK.iter().enumerate(){
        let spk=p2tr_spk_from_seed(sk[0]);let amount=[100_000,120_000][i];
        let (id,v)=node.fund_p2tr_script(&spk,amount);
        outpoints[i]=SegwitTxIn::from_display_txid(&id,v,0xffff_fffe,amount,spk).unwrap().outpoint;
    }
    node.mine_blocks(1,addr);
    policy(outpoints)
}
fn funded_connector(node:&IsolatedCoreNode,addr:&str,tree:&BitVm3AssertionTree)->(String,u32,SegwitTxIn){
    let (id,v)=node.fund_p2tr_script(&tree.script_pubkey,BOND);
    node.mine_blocks(1,addr);
    let input=SegwitTxIn::from_display_txid(&id,v,u32::from(CSV),BOND,tree.script_pubkey.clone()).unwrap();
    (id,v,input)
}

#[test]
#[ignore="requires pinned Bitcoin Core 31.1 and Nova proving; isolated regtest only"]
fn lightinger_route_funded_nova_connector(){
    let bin=std::env::var("SHZ_BITCOIND").expect("SHZ_BITCOIND");
    let node=IsolatedCoreNode::spawn(Path::new(&bin)).unwrap();
    assert_eq!(node.cli_raw(&["getblockhash","0"]).unwrap(),GENESIS);
    let net=node.cli_json(&["getnetworkinfo"]).unwrap();
    assert_eq!(net["version"].as_u64(),Some(310100));
    assert_eq!(net["connections"].as_u64(),Some(0));
    node.cli_raw(&["createwallet","lgtr_miner"]).unwrap();
    let addr=node.cli_raw(&["getnewaddress","miner","bech32m"]).unwrap();
    node.mine_blocks(110,&addr);

    let p=funded_policy(&node,&addr);
    let snapshot_signer=SigningKey::from_bytes(&[0x71;32]);
    let ppin=p.digest();let plan=p.plan_digest(&X);
    p.verify_pin(&ppin,&snapshot_signer.verifying_key(),&snapshot_signer.sign(&ppin)).unwrap();
    let tree=assert_tree(&p,plan);
    let (id,v,connector)=funded_connector(&node,&addr,&tree);
    check_assertion_pin(&p,&tree,&connector);
    let tx=sign(p.tx(&X,connector.clone()).unwrap(),&tree);
    p.verify_stripped(&X,&connector,&tx.serialize_unsigned(),&plan).unwrap();
    for i in &tx.inputs{check_prevout(&node,i);}
    let raw=hex::encode(tx.serialize_segwit());
    let (early,reason)=node.test_mempool_accept(&raw);
    assert!(!early&&reason.contains("non-BIP68-final"),"{reason}");
    let pre=route_boundary(&ppin,&plan);
    let grief=tree.sign_disprove_boundary_tx(&id,v,BOND,500,&CH,p2tr_spk_from_seed(0x75),&pre).unwrap();
    assert!(!node.test_mempool_accept(&hex::encode(grief.serialize_segwit())).0);
    let d=node.cli_json(&["decoderawtransaction",&raw]).unwrap();
    let txid=d["txid"].as_str().unwrap();
    assert_eq!(txid,tx.txid_hex());
    let mut tx_wire=hex::decode(txid).unwrap();tx_wire.reverse();
    let step=RouteStep{policy:p.clone(),x:X,stripped:tx.serialize_unsigned()};
    // Independent external input: Core's decoded txid and the funding-time pins.
    let proof=prove_fixture(&step,ppin,plan,tx_wire.try_into().unwrap()).unwrap();
    node.mine_blocks(u64::from(CSV-1),&addr);
    assert!(node.test_mempool_accept(&raw).0);

    // Demonstrate the remaining security gap: a signer that ignores the proof
    // can still authorize arbitrary outputs with the same keys and connector.
    // Never broadcast this counterfactual.
    let mut wrong=tx.clone();wrong.outputs[0].0-=1_000;wrong.outputs[2].0+=1_000;
    let wrong_signed=sign(wrong,&tree);
    let core_accepts_without_proof=node.test_mempool_accept(&hex::encode(wrong_signed.serialize_segwit())).0;
    assert!(core_accepts_without_proof,"control requires explicit consensus boundary");
    assert!(p.verify_stripped(&X,&connector,&wrong_signed.serialize_unsigned(),&plan).is_err());
    let wrong_step=RouteStep{policy:p.clone(),x:X,stripped:wrong_signed.serialize_unsigned()};
    assert!(!satisfied(&wrong_step,&wrong_step.z0()));

    let confirmed=node.cli_raw(&["sendrawtransaction",&raw]).unwrap();
    assert_eq!(confirmed,tx.txid_hex());
    node.mine_blocks(1,&addr);
    for (i,(value,script)) in tx.outputs.iter().enumerate(){
        let o=node.cli_json(&["gettxout",&confirmed,&i.to_string(),"true"]).unwrap();
        assert_eq!(sats(&o["value"]),*value);
        assert_eq!(o["scriptPubKey"]["hex"].as_str().unwrap(),hex::encode(script));
    }

    // Fresh funded graph: an incorrect boundary commitment is slashable.
    // The dispute consumes the very same outpoint required by the optimistic
    // settlement. This is genuine conflict, not an unrelated bond penalty.
    let p2=funded_policy(&node,&addr);
    let canonical=p2.plan_digest(&X);let mut bad=canonical;bad[0]^=1;
    let badtree=assert_tree(&p2,bad);
    let (badid,badv,badconn)=funded_connector(&node,&addr,&badtree);
    assert_ne!(badtree.script_pubkey,assert_tree(&p2,canonical).script_pubkey);
    let pending=sign(p2.tx(&X,badconn).unwrap(),&badtree);
    let badpre=route_boundary(&p2.digest(),&bad);
    let wrongpre=route_boundary(&p2.digest(),&canonical);
    let slash=|pre:&[u8]|badtree.sign_disprove_boundary_tx(&badid,badv,BOND,500,&CH,p2tr_spk_from_seed(0x75),pre).unwrap();
    assert!(!node.test_mempool_accept(&hex::encode(slash(&wrongpre).serialize_segwit())).0);
    let slash_hex=hex::encode(slash(&badpre).serialize_segwit());
    assert!(node.test_mempool_accept(&slash_hex).0);
    let slash_id=node.cli_raw(&["sendrawtransaction",&slash_hex]).unwrap();
    node.mine_blocks(u64::from(CSV),&addr);
    assert!(!node.test_mempool_accept(&hex::encode(pending.serialize_segwit())).0);
    for i in &pending.inputs[..2]{check_prevout(&node,i);}
    let spent=node.cli_raw(&["gettxout",&badid,&badv.to_string(),"true"]).unwrap();
    assert!(spent.is_empty()||spent=="null");
    assert_eq!(node.cli_json(&["getnetworkinfo"]).unwrap()["connections"].as_u64(),Some(0));
    let receipt=serde_json::json!({
        "profile":"LGTR-01","production_ready":false,"full_bitvm_verifier":false,
        "proof":proof,"confirmed_settlement_txid":confirmed,"settlement_vsize":tx.vsize(),
        "assertion_outpoint":format!("{id}:{v}"),"bond_sats":BOND,"csv_blocks":CSV,
        "boundary_slash_txid":slash_id,"boundary_dispute_blocks_same_connector":true,
        "vaults_preserved_after_dispute":true,"premature_settlement_rejected":true,
        "honest_boundary_slash_rejected":true,"wrong_preimage_rejected":true,
        "core_accepts_fully_signed_bad_payout_without_proof":core_accepts_without_proof,
        "bad_payout_broadcast":false,"independent_challenger":false,"network":"regtest"});
    println!("LGTR_RECEIPT {}",receipt);
    if let Ok(path)=std::env::var("LGTR_RECEIPT_PATH"){
        std::fs::write(path,serde_json::to_string_pretty(&receipt).unwrap()+"\n").unwrap();
    }
}
