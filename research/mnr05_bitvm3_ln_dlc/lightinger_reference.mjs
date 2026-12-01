// Independent Node wire encoder for LGTR-01 static fixture; no proving or network.
import { createECDH, createHash } from 'node:crypto';
import assert from 'node:assert/strict';
const H = (b) => createHash('sha256').update(b).digest();
const u32 = (n) => { const b=Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b=Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const spk = (seed) => { const e=createECDH('secp256k1'); e.setPrivateKey(Buffer.alloc(32,seed)); return Buffer.concat([Buffer.from([0x51,0x20]),e.getPublicKey(null,'compressed').subarray(1)]); };
const x=[20000,0,0,0,0,0,0,25000], funding=[100000,120000], fees=[500,500], protectedClaims=[30000,40000], grants=[30000,30000], demands=[20000,25000];
const outs=Array.from({length:5},(_,i)=>spk(0x60+i));
const p=Buffer.concat([Buffer.from('LGRPOL01'),Buffer.from('0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206','hex'),H(Buffer.from('LGTR-01 disposable regtest deployment')),H(Buffer.from('LGTR-01 fixed fixture parent')),u64(1),Buffer.alloc(36,1),Buffer.alloc(36,2),spk(0x41),spk(0x42),...[funding,protectedClaims,fees,grants,x,demands].flat().map(u32),...outs]);
assert.equal(p.length,494);
const pd=H(p), plan=H(Buffer.concat([Buffer.from('LGRPLAN1'),pd,...x.map(u32)]));
const amt=[20000,25000,79500,94500,10000];
const tx=Buffer.concat([u32(2),Buffer.from([3]),Buffer.alloc(36,1),Buffer.from([0]),u32(0xfffffffe),Buffer.alloc(36,2),Buffer.from([0]),u32(0xfffffffe),Buffer.alloc(32,3),u32(0),Buffer.from([0]),u32(6),Buffer.from([5]),...amt.map((n,i)=>Buffer.concat([u64(n),Buffer.from([34]),outs[i]])),u32(0)]);
assert.equal(tx.length,348);
assert.equal(funding.reduce((a,b)=>a+b,0)+10000,amt.reduce((a,b)=>a+b,0)+fees.reduce((a,b)=>a+b,0));
const txh=H(H(tx));
console.log(JSON.stringify({profile:'LGTR-01',scope:'independent static wire encoder, no proof or network',policy_bytes:p.length,tx_bytes:tx.length,policy_digest:pd.toString('hex'),plan_digest:plan.toString('hex'),tx_sha256d_wire:txh.toString('hex'),txid:Buffer.from(txh).reverse().toString('hex'),output_sats:amt,fees_sats:fees.reduce((a,b)=>a+b,0)},null,2));
