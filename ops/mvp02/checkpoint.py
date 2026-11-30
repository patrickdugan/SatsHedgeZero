#!/usr/bin/env python3
"""Publish a pair of minimum WAL tips from quiescent, authenticated snapshots.
Linux operator utility. The destination and lock must be in an independent trust domain.
Frame verification is not semantic replay, and no network trust is inferred.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile

SPECS = {"router": (b"SHZWAL06", b"SHZ/HFT/WAL-FRAME/V1", 16 * 1024 * 1024),
         "fees": (b"SHZFEE06", b"SHZ/HFT06/FEE-WAL/V1", 1024 * 1024)}


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def tagged(tag, body):
    h = hashlib.sha256(tag).digest()
    return hashlib.sha256(h + h + body).digest()


def validate_tip(t):
    check(isinstance(t, dict) and type(t.get("records")) is int and 0 < t["records"] < 2**64, "bad record count")
    h = t.get("digest")
    check(isinstance(h, str) and len(h) == 64 and all(c in "0123456789abcdef" for c in h), "bad tip digest")
    return {"records": t["records"], "digest": h}


def scan(path, kind, minimum=None):
    magic, tag, max_frame = SPECS[kind]
    prev = bytes(32)
    n = 0
    found = minimum is None
    if minimum is not None:
        minimum = validate_tip(minimum)
    with open(path, "rb") as f:
        check(f.read(8) == magic, f"{kind}: wrong magic")
        while True:
            raw = f.read(4)
            if not raw:
                break
            check(len(raw) == 4, f"{kind}: torn length")
            length, = struct.unpack("<I", raw)
            check(0 < length <= max_frame, f"{kind}: frame bounds")
            payload = f.read(length)
            digest = f.read(32)
            check(len(payload) == length and len(digest) == 32, f"{kind}: torn frame")
            n += 1
            check(n < 2**64, f"{kind}: count overflow")
            prev = tagged(tag, prev + struct.pack("<QI", n, length) + payload)
            check(prev == digest, f"{kind}: invalid hash chain")
            found |= minimum == {"records": n, "digest": prev.hex()}
    check(n > 0 and found, f"{kind}: missing genesis or pinned prefix")
    return {"records": n, "digest": prev.hex()}


def read_pair(path):
    doc = json.loads(Path(path).read_text())
    check(isinstance(doc, dict) and set(doc) == set(SPECS), "checkpoint pair required")
    return {k: validate_tip(doc[k]) for k in SPECS}


def publish(router, fees, expected, destination, bootstrap=False):
    paths = {"router": Path(router).resolve(strict=True), "fees": Path(fees).resolve(strict=True)}
    dest = Path(destination).absolute()
    parent = dest.parent.resolve(strict=True)
    dest = parent / dest.name
    check(all(parent != p.parent and not parent.is_relative_to(p.parent) for p in paths.values()),
          "checkpoint must be outside snapshot directory")
    check(not dest.is_symlink(), "symlink checkpoint")
    lock_path = dest.with_name(dest.name + ".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        check(not dest.is_symlink(), "symlink checkpoint")
        if bootstrap:
            check(not dest.exists(), "bootstrap cannot overwrite trusted checkpoint")
            old = {}
        else:
            check(dest.is_file(), "existing trusted checkpoint required")
            old = read_pair(dest)
        wanted = read_pair(expected)
        tips = {k: scan(paths[k], k, old.get(k)) for k in SPECS}
        check(tips == wanted, "snapshot tips differ from independently captured expected pair")
        fd, tmp = tempfile.mkstemp(prefix=".checkpoint-", dir=parent)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(tips, f, sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, dest)
            dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return tips


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--router", required=True)
    p.add_argument("--fees", required=True)
    p.add_argument("--expected", required=True, help="trusted status journal_checkpoint object")
    p.add_argument("--destination", required=True)
    p.add_argument("--bootstrap", action="store_true")
    a = p.parse_args()
    print(json.dumps(publish(a.router, a.fees, a.expected, a.destination, a.bootstrap), sort_keys=True))


if __name__ == "__main__":
    main()
