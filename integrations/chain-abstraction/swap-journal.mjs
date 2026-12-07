// Linux/POSIX local filesystem pilot. Immutable exclusive reservation, fsync before
// execution; never automatically clear a reservation. No secret or raw transaction stored.
import {mkdir,open,readFile} from 'node:fs/promises';
import {join} from 'node:path';
const good=r=>r?.network==='testnet4'&&/^[0-9a-f]{64}$/.test(r.owner)&&/^[0-9a-f]{64}$/.test(r.approvalId);
const stamp=()=>new Date().toISOString();
async function syncDirectory(dir){const f=await open(dir,'r');try{await f.sync();}finally{await f.close();}}
async function writeSync(path,flags,body){const f=await open(path,flags,0o600);try{await f.writeFile(body);await f.sync();}finally{await f.close();}}
export async function createFileJournal(dir) {
  await mkdir(dir,{recursive:true,mode:0o700});
  const path=r=>{if(!good(r))throw Error('invalid journal key');return join(dir,'testnet4-'+r.owner)};
  async function bound(r) {
    const old=JSON.parse(await readFile(path(r)+'.json','utf8'));
    if(JSON.stringify(old.receipt)!==JSON.stringify(r))throw Error('journal receipt mismatch');
    return old;
  }
  return {
    async reserve(r){
      await writeSync(path(r)+'.json','wx',JSON.stringify({receipt:r,reservedAt:stamp()})+'\n');
      await syncDirectory(dir);
    },
    async reserveRefund(r){
      await bound(r);
      await writeSync(path(r)+'.refund','wx',JSON.stringify({approvalId:r.approvalId,at:stamp()})+'\n');
      await syncDirectory(dir);
    },
    async record(r,state,details){
      await bound(r);
      await writeSync(path(r)+'.events.jsonl','a',JSON.stringify({at:stamp(),state,details})+'\n');
      await syncDirectory(dir);
    },
    async read(r){return bound(r)}
  };
}
