"""Bounded private worker parity client. Never assembles or releases a witness."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from batch_digest import Q, MAGIC, hash256, require


def expected_probes(seed, batch_id, probes, lock, tx, amount):
    require(type(seed) is bytes and len(seed)==32,'invalid seed')
    require(type(batch_id) is int and 0<=batch_id<2**64,'invalid batch id')
    require(type(probes) is int and 1<=probes<=64,'invalid probe count')
    outputs=tx.outputs_bytes()
    require(outputs[-32:]==bytes(32),'zero nonce required')
    pre=[tx.bip143_preimage(0,lock.script[at:],amount) for at in lock.codes]
    require(all(p[-40:-8]==hash256(outputs) for p in pre),'unexpected output digest')
    expected={}
    for i in range(probes):
        nonce=hashlib.sha256(seed+struct.pack('<QQ',batch_id,i)).digest()
        ho=hash256(outputs[:-32]+nonce)
        for j,p in enumerate(pre):
            expected[i,j]=int.from_bytes(hash256(p[:-40]+ho+p[-8:]),'big')%Q
    return expected


def check_reply(stdout,count,expected,contexts):
    lines=stdout.splitlines()
    require(len(lines)>=2,'incomplete worker receipt')
    require(lines[0].startswith('READY protocol=batch-seeded-v1 '),'incorrect worker protocol')
    def fields(line):
        parts=line.split();pairs=[x.split('=',1) for x in parts[1:]]
        require(all(len(x)==2 for x in pairs),'malformed worker field')
        data=dict(pairs);require(len(data)==len(pairs),'duplicate worker field')
        return parts[0],data
    _,ready=fields(lines[0]);require(int(ready['contexts'])==contexts and int(ready['capacity'])>=count,'worker dimensions mismatch')
    hits=[];digests={};done=None
    for line in lines[1:]:
        require(done is None,'record after DONE')
        tag,f=fields(line)
        if tag=='HIT':
            i=int(f['index']);require(0<=i<count and i not in hits,'invalid or duplicate hit');hits.append(i)
        elif tag=='DIGEST':
            coord=int(f['index']),int(f['context']);require(coord in expected and coord not in digests,'invalid or duplicate probe')
            require(len(f['value'])==64 and all(c in '0123456789abcdef' for c in f['value']),'invalid digest encoding')
            digests[coord]=int(f['value'],16)
        elif tag=='DONE':
            done=f
        else: raise ValueError('unknown worker record')
    require(done is not None and int(done['request'])==1 and int(done['searched'])==count and int(done['hits'])==len(hits) and done['backend']==ready['backend'],'completion count mismatch')
    require(digests==expected,'missing or incorrect probe digests')
    return sorted(hits),done


def run_probe(binary,job,seed,batch_id,count,probes,lock,tx,amount,timeout=30):
    """One bounded request, fresh private temporary job, full probe parity required."""
    require(type(job) is bytes and job.startswith(MAGIC),'batch job required')
    require(type(count) is int and 1<=count<=2**20 and 1<=probes<=min(64,count),'probe limits')
    require(type(timeout) is int and 1<=timeout<=120,'timeout limits')
    expected=expected_probes(seed,batch_id,probes,lock,tx,amount)
    request=seed+struct.pack('<QII',batch_id,count,probes)+bytes(48)
    with tempfile.TemporaryDirectory(prefix='pq-dlc-13-private-') as td:
        jp=Path(td)/'job.bin';jp.write_bytes(job);jp.chmod(0o600)
        result=subprocess.run([str(Path(binary).resolve()),str(jp),str(count),'4'],input=request,capture_output=True,check=True,timeout=timeout)
    return check_reply(result.stdout.decode('ascii'),count,expected,lock.h+1)
