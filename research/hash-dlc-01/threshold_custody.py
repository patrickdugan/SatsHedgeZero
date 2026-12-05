"""HD-02E: trusted-dealer 2-of-4 Lamport secret sharing, research only.
One compromised holder is below threshold. Dealer erasure, private enrollment,
fixed roster and independent honest certificate verification are assumptions.
No distributed key generation, refresh, or side-channel protections.
"""
from itertools import combinations
from dataclasses import dataclass, replace
from secrets import randbelow, token_bytes
from hash_dlc import bits, digest, key_id, verify
from hash_agreement import Book

P = 2**521 - 1

@dataclass(frozen=True)
class Holder:
    identity: int
    public: tuple
    shares: tuple
    book: Book | None = None

    def enroll(self, book):
        if self.book is not None or type(book) is not Book or key_id(self.public) != book.key:
            raise ValueError('invalid enrollment')
        return replace(self,book=book)

    def release(self, view, message, commits):
        if self.book is None or key_id(self.public) != self.book.key:
            raise ValueError('wrong or unenrolled custody key')
        self.book.quorum(commits,view,'commit',message)
        return self.identity,tuple(self.shares[i][b] for i,b in enumerate(bits(message)))


def deal():
    public,shares=[],[[] for _ in range(4)]
    for _ in range(256):
        row=[]; columns=[[] for _ in range(4)]
        for _ in range(2):
            secret=token_bytes(32); a=randbelow(P); s=int.from_bytes(secret,'big')
            row.append(digest(b'HDLC/leaf/v1',secret))
            for i in range(4): columns[i].append((s+a*(i+1))%P)
        public.append(tuple(row))
        for i in range(4): shares[i].append(tuple(columns[i]))
    public=tuple(public)
    return public,tuple(Holder(i+1,public,tuple(rows)) for i,rows in enumerate(shares))


def combine(public,message,bundles):
    valid={}
    for i,ys in bundles:
        if type(i) is int and 1<=i<=4 and isinstance(ys,tuple) and len(ys)==256 and all(type(y) is int and 0<=y<P for y in ys):
            if i in valid: raise ValueError('duplicate holder')
            valid[i]=ys
    for i,j in combinations(valid,2):
        inv=pow((j-i)%P,-1,P)
        secrets=[((j*y-i*z)*inv)%P for y,z in zip(valid[i],valid[j])]
        if any(s>=2**256 for s in secrets): continue
        sig=tuple(s.to_bytes(32,'big') for s in secrets)
        if verify(public,message,sig): return sig
    raise ValueError('no valid pair of shares')
