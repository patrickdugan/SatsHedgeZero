"""Research-only independent checkpoint pin. Trusted writer; no witness egress.
HMAC authenticates requests and fresh replies, not native finality or extension.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ZERO = '0' * 64

def wire(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()

def mac(key, direction, body):
    return hmac.new(key, b'PQSB06K/' + direction + b'\0' + wire(body), hashlib.sha256).hexdigest()

def digest(x):
    return isinstance(x, str) and len(x) == 64 and all(c in '0123456789abcdef' for c in x)

def head(x):
    return (isinstance(x, list) and len(x) == 2 and type(x[0]) is int
            and 0 <= x[0] < 2**63 and digest(x[1]) and (x[0] == 0) == (x[1] == ZERO))

class Denied(Exception):
    pass

class Pin:
    def __init__(self, path, key, registry, policy):
        if len(key) < 32 or not digest(registry) or not digest(policy):
            raise Denied('configuration')
        self.path, self.key, self.registry, self.policy = Path(path), key, registry, policy

    def provision(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        with sqlite3.connect(self.path) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.executescript('CREATE TABLE config(registry TEXT, policy TEXT);'
                             'CREATE TABLE history(seq INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE);'
                             'CREATE TRIGGER immut_u BEFORE UPDATE ON history BEGIN SELECT RAISE(ABORT,"immutable"); END;'
                             'CREATE TRIGGER immut_d BEFORE DELETE ON history BEGIN SELECT RAISE(ABORT,"immutable"); END;')
            db.execute('INSERT INTO config VALUES(?,?)', (self.registry, self.policy))
            db.execute('INSERT INTO history VALUES(0,?)', (ZERO,))
        fd = os.open(self.path.parent, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def handle(self, body, signature):
        if not isinstance(body, dict) or not isinstance(signature, str) or not hmac.compare_digest(mac(self.key, b'request', body), signature):
            raise Denied('authentication')
        if set(body) != {'registry','policy','nonce','op','old','new'} or body['registry'] != self.registry or body['policy'] != self.policy or not digest(body['nonce']):
            raise Denied('context')
        op, old, new = body['op'], body['old'], body['new']
        if not ((op == 'read' and old is None and new is None) or
                (op == 'cas' and head(old) and head(new) and new[0] == old[0]+1)):
            raise Denied('command')
        db = sqlite3.connect(self.path.resolve().as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=5)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT registry,policy FROM config').fetchall() != [(self.registry,self.policy)]:
                raise Denied('stored context')
            current = list(db.execute('SELECT seq,digest FROM history ORDER BY seq DESC LIMIT 1').fetchone())
            if op == 'read': status = 'read'
            elif current == old:
                db.execute('INSERT INTO history VALUES(?,?)', new)
                current, status = new, 'advanced'
            elif current == new and db.execute('SELECT digest FROM history WHERE seq=?',(old[0],)).fetchone() == (old[1],):
                status = 'exact-retry'
            else: status = 'conflict'
            db.execute('COMMIT')
        finally:
            db.close()
        reply = {'request':body, 'status':status, 'head':current}
        return reply, mac(self.key, b'reply', reply)

class Client:
    def __init__(self, key, registry, policy, transport):
        self.key, self.registry, self.policy, self.transport = key,registry,policy,transport
    def request(self, op, old=None, new=None):
        body = dict(registry=self.registry, policy=self.policy, nonce=secrets.token_hex(32), op=op, old=old, new=new)
        reply, sig = self.transport(body, mac(self.key,b'request',body))
        if not hmac.compare_digest(mac(self.key,b'reply',reply),sig) or reply['request'] != body or not head(reply['head']):
            raise Denied('reply binding')
        if op == 'read' and reply['status'] == 'read': return reply['head']
        if op == 'cas' and reply['status'] in ('advanced','exact-retry') and reply['head'] == new: return reply['status']
        raise Denied('pin conflict')

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.path=Path(self.temp.name)/'pin.db'
        self.key=b'k'*32;self.r='1'*64;self.p='2'*64
        self.pin=Pin(self.path,self.key,self.r,self.p);self.pin.provision()
        self.c=Client(self.key,self.r,self.p,self.pin.handle)
        self.z=[0,ZERO];self.a=[1,'a'*64];self.b=[1,'b'*64]
    def tearDown(self): self.temp.cleanup()
    def test_cas_retry_conflict(self):
        self.assertEqual(self.c.request('cas',self.z,self.a),'advanced')
        self.assertEqual(self.c.request('cas',self.z,self.a),'exact-retry')
        with self.assertRaises(Denied): self.c.request('cas',self.z,self.b)
    def test_concurrent_clones(self):
        def go(x):
            try:return self.c.request('cas',self.z,x)
            except Denied:return 'denied'
        with ThreadPoolExecutor(2) as e: self.assertCountEqual(e.map(go,[self.a,self.b]),['advanced','denied'])
    def test_restart(self):
        self.c.request('cas',self.z,self.a)
        p=Pin(self.path,self.key,self.r,self.p)
        self.assertEqual(Client(self.key,self.r,self.p,p.handle).request('read'),self.a)
    def test_stale_local_head(self):
        self.c.request('cas',self.z,self.a)
        self.c.request('cas',self.a,[2,'c'*64])
        with self.assertRaises(Denied): self.c.request('cas',self.z,self.a)
    def test_wrong_key_and_policy(self):
        for key,policy in [(b'x'*32,self.p),(self.key,'3'*64)]:
            with self.assertRaises(Denied):Client(key,self.r,policy,self.pin.handle).request('read')
    def test_replayed_reply(self):
        saved=[]
        def record(b,s):saved.append(self.pin.handle(b,s));return saved[-1]
        Client(self.key,self.r,self.p,record).request('read')
        with self.assertRaises(Denied):Client(self.key,self.r,self.p,lambda b,s:saved[0]).request('read')
    def test_missing_database(self):
        self.path.unlink()
        with self.assertRaises(sqlite3.Error):self.c.request('read')
    def test_no_reprovision(self):
        with self.assertRaises(FileExistsError):self.pin.provision()
    def test_authority_rollback_negative_control(self):
        old=Path(self.temp.name)/'old.db'
        with sqlite3.connect(self.path) as src,sqlite3.connect(old) as dst:src.backup(dst)
        self.c.request('cas',self.z,self.a)
        stale=Pin(old,self.key,self.r,self.p)
        self.assertEqual(Client(self.key,self.r,self.p,stale.handle).request('cas',self.z,self.b),'advanced')
    def test_trusted_writer_negative_control(self):
        # Pin does not verify that a digest is a real/native extension.
        self.assertEqual(self.c.request('cas',self.z,self.b),'advanced')

if __name__ == '__main__': unittest.main(verbosity=2)
