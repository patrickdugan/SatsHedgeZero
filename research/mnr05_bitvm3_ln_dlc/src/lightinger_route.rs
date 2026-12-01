//! LGTR-01: bounded route-plan commitment and Nova relation.
//! Snapshot authentication, UTXO checks, exclusive parent fencing, and the
//! funded connector are external to the circuit. No production use.
#![forbid(unsafe_code)]
#![allow(clippy::needless_range_loop)] // fixed-profile circuit offsets
use ed25519_dalek::{Signature, VerifyingKey};
use ff::{Field, PrimeField};
use halo2curves::bn256::Fr as F;
use nova_snark::{
    frontend::{gadgets::{boolean::{AllocatedBit, Boolean}, num::AllocatedNum, sha256::sha256},
        ConstraintSystem, LinearCombination, SynthesisError},
    nova::{CompressedSNARK, PublicParams, RecursiveSNARK},
    provider::{ipa_pc::EvaluationEngine, Bn256EngineIPA, GrumpkinEngine},
    spartan::snark::RelaxedR1CSSNARK,
    traits::{circuit::StepCircuit, snark::RelaxedR1CSSNARKTrait},
};
use sha2::{Digest, Sha256};
use shz_utxoref::mnr02::{SegwitTx, SegwitTxIn};

pub const CSV: u16 = 6;
pub const BOND: u64 = 10_000;
pub const POLICY_LEN: usize = 494;
pub const TX_LEN: usize = 348;
pub const DOMAIN: &[u8; 8] = b"LGRPOL01";
pub const PLAN_DOMAIN: &[u8; 8] = b"LGRPLAN1";
const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
pub type E1 = Bn256EngineIPA;
pub type E2 = GrumpkinEngine;
type S1 = RelaxedR1CSSNARK<E1, EvaluationEngine<E1>>;
type S2 = RelaxedR1CSSNARK<E2, EvaluationEngine<E2>>;
pub fn hash(b: &[u8]) -> [u8; 32] { Sha256::digest(b).into() }

/// Fixed profile: two grants, two physical vaults, two destination claims.
/// Grant, vault and recipient slot identities are authenticated by the
/// externally pinned policy digest. No generic UTXORef schema equivalence.
#[derive(Clone, Debug)]
pub struct Policy {
    pub genesis: [u8; 32],
    pub deployment: [u8; 32],
    pub parent: [u8; 32],
    pub epoch: u64,
    pub outpoints: [[u8; 36]; 2], // Bitcoin wire order (LE tx hash, LE vout)
    pub prev_scripts: [[u8; 34]; 2],
    pub funding: [u32; 2],
    pub protected: [u32; 2],
    pub fees: [u32; 2],
    pub grants: [u32; 2],
    pub caps: [u32; 8], // index 4*g + 2*v + j
    pub demand: [u32; 2],
    pub out_scripts: [[u8; 34]; 5], // creditor0, creditor1, residual0, residual1, bond refund
}

impl Policy {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = DOMAIN.to_vec();
        b.extend(self.genesis); b.extend(self.deployment); b.extend(self.parent);
        b.extend(self.epoch.to_le_bytes());
        for a in &self.outpoints { b.extend(a); }
        for a in &self.prev_scripts { b.extend(a); }
        for a in [&self.funding[..], &self.protected, &self.fees,
                  &self.grants, &self.caps, &self.demand] {
            for n in a { b.extend(n.to_le_bytes()); }
        }
        for a in &self.out_scripts { b.extend(a); }
        assert_eq!(b.len(), POLICY_LEN);
        b
    }
    pub fn digest(&self) -> [u8; 32] { hash(&self.encode()) }
    pub fn verify_pin(&self, pin: &[u8; 32], authority: &VerifyingKey,
                      sig: &Signature) -> Result<(), String> {
        if &self.digest() != pin || hex::encode(self.genesis) != GENESIS
            || self.outpoints[0] == self.outpoints[1]
            || self.deployment == [0;32] || self.parent == [0;32]
            || self.prev_scripts.iter().chain(self.out_scripts.iter()).any(|s| s[..2] != [0x51,0x20])
        { return Err("policy pin/shape".into()); }
        authority.verify_strict(pin, sig).map_err(|_| "snapshot signature".into())
    }
    pub fn plan_digest(&self, x: &[u32; 8]) -> [u8; 32] {
        let mut b = PLAN_DOMAIN.to_vec(); b.extend(self.digest());
        for a in x { b.extend(a.to_le_bytes()); }
        hash(&b)
    }
    pub fn residuals(&self, x: &[u32; 8]) -> Result<[u64; 2], String> {
        let mut vg = [0u64;2]; let mut gg = [0u64;2]; let mut dj = [0u64;2];
        for (i, &a) in x.iter().enumerate() {
            if a > self.caps[i] { return Err("route capacity".into()); }
            let a = u64::from(a);
            vg[(i>>1)&1] += a; gg[i>>2] += a; dj[i&1] += a;
        }
        let mut res = [0u64;2];
        for k in 0..2 {
            if gg[k] > u64::from(self.grants[k]) || dj[k] != u64::from(self.demand[k]) {
                return Err("grant/demand".into());
            }
            res[k] = u64::from(self.funding[k]).checked_sub(vg[k]+u64::from(self.fees[k]))
                .ok_or("vault overspend")?;
            if res[k] < u64::from(self.protected[k]) { return Err("protected claim".into()); }
        }
        Ok(res)
    }
    pub fn verify_stripped(&self,x:&[u32;8],connector:&SegwitTxIn,raw:&[u8],
                           plan_pin:&[u8;32])->Result<(),String>{
        if &self.plan_digest(x)!=plan_pin || self.tx(x,connector.clone())?.serialize_unsigned().as_slice()!=raw{
            return Err("exact route/transaction mismatch".into());
        }
        Ok(())
    }
    pub fn tx(&self, x: &[u32;8], connector: SegwitTxIn) -> Result<SegwitTx,String> {
        let r = self.residuals(x)?;
        if connector.sequence != u32::from(CSV) || connector.prevout_value_sats != BOND
            || self.outpoints.contains(&connector.outpoint)
            || connector.prevout_script_pubkey.len() != 34
            || connector.prevout_script_pubkey[..2] != [0x51,0x20] {
            return Err("connector shape".into());
        }
        let mut ins = Vec::new();
        for k in 0..2 {
            let mut t = self.outpoints[k][..32].to_vec(); t.reverse();
            let v = u32::from_le_bytes(self.outpoints[k][32..].try_into().unwrap());
            ins.push(SegwitTxIn::from_display_txid(&hex::encode(t),v,0xffff_fffe,
                u64::from(self.funding[k]),self.prev_scripts[k].to_vec()).map_err(|e| format!("{e:?}"))?);
        }
        ins.push(connector);
        let amounts = [u64::from(self.demand[0]),u64::from(self.demand[1]),r[0],r[1],BOND];
        Ok(SegwitTx {version:2,inputs:ins,
            outputs:amounts.iter().zip(&self.out_scripts).map(|(&a,s)|(a,s.to_vec())).collect(),
            locktime:0})
    }
}

#[derive(Clone, Debug)]
pub struct RouteStep { pub policy: Policy, pub x: [u32;8], pub stripped: Vec<u8> }

fn limb(b: &[u8]) -> F {
    let mut le = [0u8;32];
    for (i,v) in b.iter().rev().enumerate() { le[i] = *v; }
    F::from_repr(le.into()).unwrap()
}

impl RouteStep {
    pub fn z0(&self) -> Vec<F> {
        let p=self.policy.digest(); let a=self.policy.plan_digest(&self.x);
        let t=hash(&hash(&self.stripped)); // raw SHA256d, reverse for Core display txid
        Self::z_from_pins(&p,&a,&t)
    }
    pub fn z_from_pins(p:&[u8;32],a:&[u8;32],t:&[u8;32])->Vec<F>{
        vec![limb(&p[..16]),limb(&p[16..]),limb(&a[..16]),limb(&a[16..]),
             limb(&t[..16]),limb(&t[16..]),F::ZERO]
    }
}
fn bits<CS: ConstraintSystem<F>>(mut cs: CS, b: &[u8]) -> Result<Vec<Boolean>,SynthesisError> {
    let mut out=Vec::new();
    for (i,v) in b.iter().enumerate() {
        for j in (0..8).rev() {
            out.push(Boolean::from(AllocatedBit::alloc(cs.namespace(|| format!("b{i}_{j}")),Some(v>>j&1!=0))?));
        }
    }
    Ok(out)
}
fn constants(b: &[u8]) -> Vec<Boolean> {
    b.iter().flat_map(|v|(0..8).rev().map(move |j|Boolean::constant(v>>j&1!=0))).collect()
}
fn part(bits: &[Boolean], off: usize, len: usize) -> &[Boolean] { &bits[off*8..(off+len)*8] }
fn lc_le<CS: ConstraintSystem<F>>(bits: &[Boolean]) -> LinearCombination<F> {
    let mut l=LinearCombination::zero(); let mut w=F::ONE;
    for byte in bits.as_chunks::<8>().0 {
        for b in byte.iter().rev() { l=l+&b.lc(CS::one(),w); w=w.double(); }
    } l
}
fn lc_be<CS: ConstraintSystem<F>>(bits: &[Boolean]) -> LinearCombination<F> {
    let mut l=LinearCombination::zero(); let mut w=F::ONE;
    for b in bits.iter().rev() {l=l+&b.lc(CS::one(),w); w=w.double();} l
}
fn eq<CS:ConstraintSystem<F>>(mut cs:CS,a:LinearCombination<F>,b:LinearCombination<F>){
    cs.enforce(||"equal",|_|a-&b,|l|l+CS::one(),|l|l);
}
fn equal_bytes<CS:ConstraintSystem<F>>(mut cs:CS,a:&[Boolean],b:&[Boolean]){
    assert_eq!(a.len(),b.len());
    for (i,(x,y)) in a.as_chunks::<8>().0.iter().zip(b.as_chunks::<8>().0.iter()).enumerate(){
        eq(cs.namespace(||format!("byte{i}")),lc_le::<CS>(x),lc_le::<CS>(y));
    }
}
fn nonnegative<CS:ConstraintSystem<F>>(mut cs:CS,expr:LinearCombination<F>,value:i128,width:usize)->Result<(),SynthesisError>{
    let value=value.max(0) as u128;
    let mut rhs=LinearCombination::zero();let mut w=F::ONE;
    for i in 0..width{
        let b=Boolean::from(AllocatedBit::alloc(cs.namespace(||format!("slack{i}")),Some(value>>i&1!=0))?);
        rhs=rhs+&b.lc(CS::one(),w);w=w.double();
    }
    eq(cs.namespace(||"range"),expr,rhs);Ok(())
}
fn bind_hash<CS:ConstraintSystem<F>>(mut cs:CS,d:&[Boolean],z:&[AllocatedNum<F>]){
    for i in 0..2{
        eq(cs.namespace(||format!("limb{i}")),lc_be::<CS>(&d[i*128..(i+1)*128]),
           LinearCombination::zero()+z[i].get_variable());
    }
}

impl StepCircuit<F> for RouteStep {
    fn arity(&self)->usize{7}
    fn synthesize<CS:ConstraintSystem<F>>(&self,cs:&mut CS,z:&[AllocatedNum<F>])->Result<Vec<AllocatedNum<F>>,SynthesisError>{
        assert_eq!(self.stripped.len(),TX_LEN);
        let p=bits(cs.namespace(||"policy"),&self.policy.encode())?;
        let xb:Vec<u8>=self.x.iter().flat_map(|a|a.to_le_bytes()).collect();
        let x=bits(cs.namespace(||"allocation"),&xb)?;
        let t=bits(cs.namespace(||"transaction"),&self.stripped)?;
        equal_bytes(cs.namespace(||"policy_domain"),part(&p,0,8),&constants(DOMAIN));
        equal_bytes(cs.namespace(||"regtest"),part(&p,8,32),&constants(&hex::decode(GENESIS).unwrap()));
        let pd=sha256(cs.namespace(||"policy_sha"),&p)?;
        bind_hash(cs.namespace(||"policy_pin"),&pd,&z[0..2]);
        let mut plan=constants(PLAN_DOMAIN);plan.extend(pd);plan.extend(x.clone());
        let ad=sha256(cs.namespace(||"plan_sha"),&plan)?;
        bind_hash(cs.namespace(||"plan_pin"),&ad,&z[2..4]);
        let h=sha256(cs.namespace(||"tx_sha1"),&t)?;
        let h=sha256(cs.namespace(||"tx_sha2"),&h)?;
        bind_hash(cs.namespace(||"tx_pin"),&h,&z[4..6]);
        let num=|off:usize|lc_le::<CS>(part(&p,off,4));
        let alloc=|i:usize|lc_le::<CS>(part(&x,4*i,4));
        for i in 0..8{
            nonnegative(cs.namespace(||format!("route_{i}")),num(284+4*i)-&alloc(i),
                i128::from(self.policy.caps[i])-i128::from(self.x[i]),32)?;
        }
        for k in 0..2{
            let mut g=LinearCombination::zero();let mut v=LinearCombination::zero();let mut d=LinearCombination::zero();
            let (mut gv,mut vv)=(0i128,0i128);
            for i in 0..8{
                if i>>2==k {g=g+&alloc(i);gv+=i128::from(self.x[i]);}
                if (i>>1)&1==k {v=v+&alloc(i);vv+=i128::from(self.x[i]);}
                if i&1==k {d=d+&alloc(i);}
            }
            nonnegative(cs.namespace(||format!("grant_{k}")),num(276+4*k)-&g,
                i128::from(self.policy.grants[k])-gv,32)?;
            eq(cs.namespace(||format!("demand_{k}")),d,num(316+4*k));
            let off=129+43*k;
            eq(cs.namespace(||format!("payout_{k}")),lc_le::<CS>(part(&t,off,8)),num(316+4*k));
            let roff=129+43*(2+k);
            let r=lc_le::<CS>(part(&t,roff,8));
            eq(cs.namespace(||format!("vault_conservation_{k}")),num(252+4*k)-&num(268+4*k)-&v,r.clone());
            let actual=u64::from_le_bytes(self.stripped[roff..roff+8].try_into().unwrap());
            nonnegative(cs.namespace(||format!("protected_{k}")),r-&num(260+4*k),
                i128::from(actual)-i128::from(self.policy.protected[k]),64)?;
            // Also range-check the computed remaining principal before its equality to vout.
            nonnegative(cs.namespace(||format!("vault_bound_{k}")),num(252+4*k)-&num(268+4*k)-&v,
                i128::from(self.policy.funding[k])-i128::from(self.policy.fees[k])-vv,32)?;
            equal_bytes(cs.namespace(||format!("outpoint_{k}")),part(&t,5+41*k,36),part(&p,112+36*k,36));
        }
        equal_bytes(cs.namespace(||"tx_header"),part(&t,0,5),&constants(&[2,0,0,0,3]));
        for k in 0..3{
            let mut tail=vec![0];
            tail.extend(if k==2 {u32::from(CSV)} else {0xffff_fffe}.to_le_bytes());
            equal_bytes(cs.namespace(||format!("input_tail_{k}")),part(&t,41+41*k,5),&constants(&tail));
        }
        equal_bytes(cs.namespace(||"output_count"),part(&t,128,1),&constants(&[5]));
        for k in 0..5{
            let off=129+43*k;
            equal_bytes(cs.namespace(||format!("script_len_{k}")),part(&t,off+8,1),&constants(&[34]));
            equal_bytes(cs.namespace(||format!("output_script_{k}")),part(&t,off+9,34),part(&p,324+34*k,34));
        }
        eq(cs.namespace(||"bond_refund"),lc_le::<CS>(part(&t,129+43*4,8)),
            LinearCombination::zero()+(F::from(BOND),CS::one()));
        equal_bytes(cs.namespace(||"locktime"),part(&t,344,4),&constants(&[0;4]));
        eq(cs.namespace(||"one_step_only"),LinearCombination::zero()+z[6].get_variable(),LinearCombination::zero());
        let one=AllocatedNum::alloc_infallible(cs.namespace(||"terminal"),||F::ONE);
        eq(cs.namespace(||"terminal_one"),LinearCombination::zero()+one.get_variable(),LinearCombination::zero()+CS::one());
        let mut out=z[..6].to_vec();out.push(one);Ok(out)
    }
}

/// One actual recursive fold and compressed proof, with independent public-pin mutations.
/// The caller must reconstruct z0 from independently authenticated public pins in deployment.
pub fn prove_fixture(step:&RouteStep,policy_pin:[u8;32],plan_pin:[u8;32],
                     tx_wire_pin:[u8;32])->Result<serde_json::Value,String>{
    let z=RouteStep::z_from_pins(&policy_pin,&plan_pin,&tx_wire_pin);
    if z!=step.z0(){return Err("external public pins mismatch".into());}
    let start=std::time::Instant::now();
    let pp=PublicParams::<E1,E2,RouteStep>::setup(step,&*S1::ck_floor(),&*S2::ck_floor()).map_err(|e|format!("{e:?}"))?;
    let (pk,vk)=CompressedSNARK::<E1,E2,RouteStep,S1,S2>::setup(&pp).map_err(|e|format!("{e:?}"))?;
    let mut expected=z.clone();expected[6]=F::ONE;
    let mut rec=RecursiveSNARK::new(&pp,step,&z).map_err(|e|format!("{e:?}"))?;
    rec.prove_step(&pp,step).map_err(|e|format!("{e:?}"))?;
    if rec.verify(&pp,1,&z).map_err(|e|format!("{e:?}"))?!=expected{return Err("recursive output".into());}
    let proof=CompressedSNARK::<E1,E2,RouteStep,S1,S2>::prove(&pp,&pk,&rec).map_err(|e|format!("{e:?}"))?;
    let proof_bytes=bincode::serialize(&proof).map_err(|e|e.to_string())?;
    let decoded:CompressedSNARK<E1,E2,RouteStep,S1,S2>=bincode::deserialize(&proof_bytes).map_err(|e|e.to_string())?;
    let vk_bytes=bincode::serialize(&vk).map_err(|e|e.to_string())?;
    if let Ok(dir)=std::env::var("LGTR_ARTIFACT_DIR"){
        let p=std::path::Path::new(&dir);
        std::fs::create_dir_all(p).map_err(|e|e.to_string())?;
        std::fs::write(p.join("proof.bin"),&proof_bytes).map_err(|e|e.to_string())?;
        std::fs::write(p.join("vk.bin"),&vk_bytes).map_err(|e|e.to_string())?;
        std::fs::write(p.join("policy.bin"),step.policy.encode()).map_err(|e|e.to_string())?;
        std::fs::write(p.join("stripped_tx.bin"),&step.stripped).map_err(|e|e.to_string())?;
    }
    if decoded.verify(&vk,1,&z).map_err(|e|format!("{e:?}"))?!=expected{return Err("compressed output".into());}
    for i in [0usize,2,4,6] {
        let mut bad=z.clone();bad[i]+=F::ONE;
        if decoded.verify(&vk,1,&bad).is_ok(){return Err(format!("accepted mutated public limb {i}"));}
    }
    Ok(serde_json::json!({"constraints":pp.num_constraints(),"proof_bytes":proof_bytes.len(),
        "proof_sha256":hex::encode(hash(&proof_bytes)),"vk_sha256":hex::encode(hash(&vk_bytes)),
        "seconds":start.elapsed().as_secs_f64(),
        "policy_digest":hex::encode(step.policy.digest()),"plan_digest":hex::encode(step.policy.plan_digest(&step.x)),
        "tx_sha256d_wire":hex::encode(hash(&hash(&step.stripped))),"public_mutations_rejected":4,
        "proof_verified":true,"full_bitvm_verifier":false,"production_ready":false}))
}
