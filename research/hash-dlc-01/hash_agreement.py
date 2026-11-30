"""HD-02D.2: bounded authenticated single-slot agreement, research only.
Fixed four-member roster; honest databases and seeds must not roll back or leak.
Trusted enrollment, private local calls, no networking or liveness guarantee.
"""
import json
import sqlite3
import hmac
from contextlib import closing
from dataclasses import dataclass
from types import MappingProxyType
from hash_dlc import LamportSigner, canonical, key_id, verify, digest

PHASES = ('change', 'prepare', 'commit')


def slot_seed(seed, epoch, key, member, view, phase):
    return hmac.digest(seed, b'HDLC/consensus-slot/v1\0' + canonical([epoch,key,member,view,phase]), 'sha256')


@dataclass(frozen=True,init=False,eq=False)
class Book:
    epoch: str
    key: str
    views: int
    public: MappingProxyType
    binding: str

    def __init__(self, epoch, key, views, public):
        for name,value in (("epoch",epoch),("key",key),("views",views)):
            object.__setattr__(self,name,value)
        slots = {(i,v,p) for i in range(4) for v in range(1,views+1) for p in PHASES}
        if not epoch or not key or not slots or set(public) != slots:
            raise ValueError('incomplete roster')
        ids = [key_id(public[s]) for s in sorted(slots)]
        if len(set(ids)) != len(ids):
            raise ValueError('reused authentication key')
        object.__setattr__(self,"public",MappingProxyType(dict(public)))
        object.__setattr__(self,"binding",digest(b'HDLC/roster/v1', canonical([epoch,key,views,ids])).hex())

    @classmethod
    def fixture(cls, epoch, key, views, seeds):
        # Trusted enrollment helper. Production members publish their own public keys.
        if len(seeds) != 4 or len(set(seeds)) != 4 or any(len(s)!=32 for s in seeds):
            raise ValueError('four independent seeds required')
        return cls(epoch,key,views,{(i,v,p):LamportSigner(slot_seed(s,epoch,key,i,v,p)).public
                    for i,s in enumerate(seeds) for v in range(1,views+1) for p in PHASES})

    def check(self, wire):
        try:
            envelope = json.loads(wire)
            b = envelope['body']
            i,v,p = b['member'],b['view'],b['phase']
            if set(envelope) != {'body','sig'} or set(b) != {'member','epoch','key','view','phase','value','proof','roster'}:
                raise ValueError('fields')
            if type(i) is not int or type(v) is not int or (i,v,p) not in self.public or (b['epoch'],b['key'],b['roster']) != (self.epoch,self.key,self.binding):
                raise ValueError('context')
            x = bytes.fromhex(b['value'])
            if x.hex() != b['value'] or not isinstance(b['proof'],list) or len(b['proof'])>4 or any(not isinstance(w,str) for w in b['proof']):
                raise ValueError('encoding')
            if p=='change' and x or p!='change' and b['proof']:
                raise ValueError('phase fields')
            sig = tuple(bytes.fromhex(s) for s in envelope['sig'])
            if not verify(self.public[i,v,p],canonical(b),sig):
                raise ValueError('signature')
            return b
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError) as exc:
            raise ValueError('invalid receipt') from exc

    def quorum(self, wires, view, phase, value=None):
        if not 3 <= len(wires) <= 4:
            raise ValueError('quorum size')
        votes = [self.check(w) for w in wires]
        if len({b['member'] for b in votes})!=len(votes) or any((b['view'],b['phase'])!=(view,phase) or (value is not None and b['value']!=value.hex()) for b in votes):
            raise ValueError('quorum context')
        return votes

    def proposal(self, view, value, changes):
        prior = []
        for b in self.quorum(changes,view,'change'):
            if b['proof']:
                p = self.check(b['proof'][0])
                if p['view'] >= view:
                    raise ValueError('future evidence')
                self.quorum(b['proof'],p['view'],'prepare',bytes.fromhex(p['value']))
                prior.append((p['view'],p['value']))
        if prior and {x for v,x in prior if v==max(w for w,_ in prior)} != {value.hex()}:
            raise ValueError('must adopt prepared value')


class Member:
    def __init__(self, book, identity, seed, path):
        self.book,self.identity,self.seed,self.path = book,identity,seed,str(path)
        for v in range(1,book.views+1):
            for p in PHASES:
                if self.signer(v,p).public != book.public[identity,v,p]:
                    raise ValueError('seed/roster mismatch')
        with closing(self.connect()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS meta (binding TEXT PRIMARY KEY)')
            db.execute('CREATE TABLE IF NOT EXISTS votes (v INTEGER,p TEXT,body TEXT,evidence TEXT,PRIMARY KEY(v,p))')
            binding = book.binding+':'+str(identity)
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO meta SELECT ? WHERE NOT EXISTS (SELECT 1 FROM meta)',(binding,))
            if db.execute('SELECT binding FROM meta').fetchall()!=[(binding,)]:
                raise ValueError('wrong database')
            db.execute('COMMIT')

    def connect(self):
        db=sqlite3.connect(self.path,timeout=30,isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        return db

    def signer(self,view,phase):
        return LamportSigner(slot_seed(self.seed,self.book.epoch,self.book.key,self.identity,view,phase))

    def vote(self,view,phase,value=b'',evidence=(),*,after_commit=None):
        if type(view) is not int or (self.identity,view,phase) not in self.book.public or not isinstance(value,bytes):
            raise ValueError('invalid slot')
        if phase=='change' and (value or evidence):
            raise ValueError('change payload is derived from durable state')
        if phase=='prepare': self.book.proposal(view,value,evidence)
        if phase=='commit': self.book.quorum(evidence,view,'prepare',value)
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            old=db.execute('SELECT body FROM votes WHERE v=? AND p=?',(view,phase)).fetchone()
            if old:
                body=json.loads(old[0])
                if body['value']!=value.hex(): raise ValueError('conflicting vote')
            else:
                floor=db.execute('SELECT COALESCE(MAX(v),0) FROM votes').fetchone()[0]
                if view<floor or phase=='change' and view<=floor: raise ValueError('stale view')
                proof=[]
                if phase=='change':
                    row=db.execute("SELECT evidence FROM votes WHERE p='commit' ORDER BY v DESC LIMIT 1").fetchone()
                    if row: proof=json.loads(row[0])
                if phase=='commit':
                    row=db.execute("SELECT body FROM votes WHERE v=? AND p='prepare'",(view,)).fetchone()
                    if not row or json.loads(row[0])['value']!=value.hex(): raise ValueError('own prepare required')
                body=dict(member=self.identity,epoch=self.book.epoch,key=self.book.key,view=view,phase=phase,value=value.hex(),proof=proof,roster=self.book.binding)
                db.execute('INSERT INTO votes VALUES (?,?,?,?)',(view,phase,canonical(body).decode(),json.dumps(list(evidence))))
            db.execute('COMMIT')
        if after_commit: after_commit()
        return canonical(dict(body=body,sig=[s.hex() for s in self.signer(view,phase).sign(canonical(body))])).decode()


def authorize(book, signer, view, message, commits):
    if key_id(signer.public)!=book.key: raise ValueError('wrong settlement key')
    book.quorum(commits,view,'commit',message)
    return signer.sign(message)
