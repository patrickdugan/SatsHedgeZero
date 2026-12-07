"""PQSB-06L research authority; independently configured verifier, no egress."""
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 128
ZERO = '0' * 64

class Denied(Exception):
    pass

def valid_digest(x):
    return isinstance(x, str) and len(x) == 64 and all(c in '0123456789abcdef' for c in x)

class Verifier:
    """Authority-owned executable/config; never accepted from the requesting worker."""
    def __init__(self, executable, config):
        self.executable = Path(executable).resolve(strict=True)
        self.config = Path(config).resolve(strict=True)

    def __call__(self, old, new, sequence, digest):
        with tempfile.TemporaryDirectory(prefix='pqsb-verify-') as d:
            a, b = Path(d)/'old', Path(d)/'new'
            a.write_bytes(old); b.write_bytes(new)
            r = subprocess.run([str(self.executable), str(self.config), str(a), str(b),
                                str(sequence), digest], capture_output=True, timeout=180, check=True)
            return json.loads(r.stdout)

class Pin:
    def __init__(self, path, genesis, verifier):
        if not isinstance(genesis, bytes) or len(genesis) != 40:
            raise Denied('genesis header')
        self.path, self.genesis, self.verify = Path(path), genesis, verifier

    def connect(self):
        db = sqlite3.connect(self.path.resolve().as_uri()+'?mode=rw', uri=True,
                             isolation_level=None, timeout=10)
        db.execute('PRAGMA synchronous=FULL')
        return db

    def provision(self):
        fd = os.open(self.path, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600); os.close(fd)
        db = self.connect()
        try:
            db.executescript('BEGIN IMMEDIATE; CREATE TABLE history(seq INTEGER PRIMARY KEY, '
                             'digest TEXT UNIQUE NOT NULL, suffix BLOB NOT NULL);'
                             'CREATE TRIGGER no_update BEFORE UPDATE ON history BEGIN SELECT RAISE(ABORT,"immutable"); END;'
                             'CREATE TRIGGER no_delete BEFORE DELETE ON history BEGIN SELECT RAISE(ABORT,"immutable"); END;')
            db.execute('INSERT INTO history VALUES(0,?,?)', (ZERO,self.genesis))
            db.execute('COMMIT')
        finally: db.close()
        fd = os.open(self.path.parent, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def snapshot(self, db):
        rows = db.execute('SELECT seq,digest,suffix FROM history ORDER BY seq').fetchall()
        if not rows or len(rows)>MAX_RECORDS+1 or rows[0]!=(0,ZERO,self.genesis):
            raise Denied('invalid stored genesis/history')
        if any(i!=s or not valid_digest(d) or not b for i,(s,d,b) in enumerate(rows)):
            raise Denied('invalid stored sequence')
        if sum(len(b) for _,_,b in rows)>MAX_BYTES: raise Denied('history bound')
        return rows[-1][0],rows[-1][1],b''.join(b for _,_,b in rows)

    def read(self):
        db=self.connect()
        try: return self.snapshot(db)
        finally: db.close()

    def advance(self, candidate):
        """No claimed next digest accepted. Retain verified evidence suffix atomically."""
        if not isinstance(candidate,bytes) or len(candidate)>MAX_BYTES: raise Denied('candidate bound')
        old_seq,old_digest,old=self.read()
        if candidate==old: return 'exact-retry',old_seq,old_digest
        if old_seq>=MAX_RECORDS or len(candidate)<=len(old) or not candidate.startswith(old):
            raise Denied('not an extension of pinned bytes')
        result=self.verify(old,candidate,old_seq,old_digest)
        if (not isinstance(result,dict) or set(result)!={'sequence','digest'} or
            type(result['sequence']) is not int or result['sequence']!=old_seq+1 or
            not valid_digest(result['digest']) or result['digest']==ZERO):
            raise Denied('invalid verifier result')
        db=self.connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            seq,digest,now=self.snapshot(db)
            if now==candidate and seq==result['sequence'] and digest==result['digest']:
                db.execute('COMMIT');return 'exact-retry',seq,digest
            if (seq,digest,now)!=(old_seq,old_digest,old): raise Denied('stale verification')
            db.execute('INSERT INTO history VALUES(?,?,?)',(result['sequence'],result['digest'],candidate[len(old):]))
            db.execute('COMMIT')
            return 'advanced',result['sequence'],result['digest']
        finally: db.close()

    def reconcile(self, local):
        """Classify bytes only. Never truncate, overwrite, unlock or authorize egress."""
        seq,digest,pinned=self.read()
        if local==pinned: return 'matched',seq,digest,pinned
        if isinstance(local,bytes) and pinned.startswith(local): return 'restore-required',seq,digest,pinned
        if isinstance(local,bytes) and local.startswith(pinned): return 'verify-pending-extension',seq,digest,pinned
        return 'freeze-divergence',seq,digest,pinned

# Synthetic verifier only: one 32-byte frame tagged by SHA256. Native validation
# belongs to the separately compiled Rust executable, not these unit tests.
def toy(old,new,seq,digest):
    if len(new)!=len(old)+32 or not new.startswith(old) or new[-32:]==bytes(32):
        raise Denied('toy invalid extension')
    if (seq==0 and digest!=ZERO) or (seq>0 and digest!=hashlib.sha256(old).hexdigest()):
        raise Denied('toy old digest')
    return {'sequence':seq+1,'digest':hashlib.sha256(new).hexdigest()}

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.path=Path(self.temp.name)/'authority.db'
        self.g=b'PQSB06J1'+b'g'*32;self.a=self.g+b'a'*32;self.b=self.g+b'b'*32
        self.pin=Pin(self.path,self.g,toy);self.pin.provision()
    def tearDown(self): self.temp.cleanup()
    def test_valid_retry_and_conflict(self):
        self.assertEqual(self.pin.advance(self.a)[0],'advanced')
        self.assertEqual(self.pin.advance(self.a)[0],'exact-retry')
        with self.assertRaises(Denied):self.pin.advance(self.b)
    def test_bad_and_multiframe(self):
        for x in [b'x'*72,self.g+bytes(32),self.a+b'c'*32,self.g+b'a']:
            with self.assertRaises(Denied):self.pin.advance(x)
        self.assertEqual(self.pin.read(),(0,ZERO,self.g))
    def test_race(self):
        def go(x):
            try:return self.pin.advance(x)[0]
            except Denied:return 'denied'
        with ThreadPoolExecutor(2) as e:self.assertCountEqual(e.map(go,[self.a,self.b]),['advanced','denied'])
    def test_recovery_before_pin(self):
        self.assertEqual(self.pin.reconcile(self.a)[0],'verify-pending-extension')
        self.pin.advance(self.a);self.assertEqual(self.pin.reconcile(self.a)[0],'matched')
    def test_recovery_after_pin(self):
        self.pin.advance(self.a);status,_,_,raw=self.pin.reconcile(self.g)
        self.assertEqual((status,raw),('restore-required',self.a))
        self.assertEqual(self.pin.reconcile(self.b)[0],'freeze-divergence')
    def test_crash_after_commit(self):
        pid=os.fork()
        if pid==0:
            try:self.pin.advance(self.a)
            except BaseException:os._exit(99)
            os._exit(17)
        _,status=os.waitpid(pid,0);self.assertEqual(os.waitstatus_to_exitcode(status),17)
        self.assertEqual(self.pin.advance(self.a)[0],'exact-retry')
    def test_crash_before_commit(self):
        pid=os.fork()
        if pid==0:
            db=self.pin.connect();db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT INTO history VALUES(1,?,?)',('a'*64,b'a'*32));os._exit(18)
        _,status=os.waitpid(pid,0);self.assertEqual(os.waitstatus_to_exitcode(status),18)
        self.assertEqual(self.pin.read(),(0,ZERO,self.g));self.assertEqual(self.pin.advance(self.b)[0],'advanced')
    def test_no_reset(self):
        self.pin.advance(self.a)
        with self.assertRaises(FileExistsError):self.pin.provision()
        with self.pin.connect() as db:
            with self.assertRaises(sqlite3.Error):db.execute('DELETE FROM history')
    def test_verifier_refusal(self):
        def fail(*args):raise Denied('native unavailable')
        with self.assertRaises(Denied):Pin(self.path,self.g,fail).advance(self.a)
        self.assertEqual(self.pin.read(),(0,ZERO,self.g))
    def test_rollback_negative_control(self):
        old=Path(self.temp.name)/'stale.db'
        with sqlite3.connect(self.path) as src,sqlite3.connect(old) as dst:src.backup(dst)
        self.pin.advance(self.a)
        self.assertEqual(Pin(old,self.g,toy).advance(self.b)[0],'advanced')

if __name__=='__main__': unittest.main(verbosity=2)
