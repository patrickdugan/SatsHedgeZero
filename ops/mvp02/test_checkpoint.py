import json
from pathlib import Path
import struct
import tempfile
import unittest

from checkpoint import SPECS, tagged, publish, scan


def wal(kind, frames):
    magic, tag, _ = SPECS[kind]
    raw = magic
    prev = bytes(32)
    for n, p in enumerate(frames, 1):
        prev = tagged(tag, prev + struct.pack("<QI", n, len(p)) + p)
        raw += struct.pack("<I", len(p)) + p + prev
    return raw


class CheckpointTests(unittest.TestCase):
    def test_pair_ancestry_and_no_mutation_on_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source = root / "source"
            pin = root / "trusted"
            source.mkdir()
            pin.mkdir()
            r, f, expected, dest = source / "router.wal", source / "fees.wal", source / "status.json", pin / "pin.json"
            def snapshot(fr, ff):
                r.write_bytes(wal("router", fr))
                f.write_bytes(wal("fees", ff))
                expected.write_text(json.dumps({"router": scan(r, "router"), "fees": scan(f, "fees")}))
            def write(bootstrap=False):
                return publish(r, f, expected, dest, bootstrap)
            snapshot([b"genesis"], [b"genesis"])
            with self.assertRaises(ValueError):
                write()
            old = write(True)
            with self.assertRaises(ValueError):
                write(True)
            snapshot([b"genesis", b"event"], [b"genesis", b"fee"])
            new = write()
            self.assertNotEqual(old, new)
            self.assertEqual(new["router"]["records"], 2)
            committed = dest.read_bytes()
            for rr, ff in [([b"genesis"], [b"genesis", b"fee"]),
                           ([b"genesis", b"event"], [b"genesis"]),
                           ([b"genesis", b"fork"], [b"genesis", b"fee"])]:
                snapshot(rr, ff)
                with self.assertRaises(ValueError):
                    write()
                self.assertEqual(dest.read_bytes(), committed)
            snapshot([b"genesis", b"event", b"next"], [b"genesis", b"fee"])
            r.write_bytes(r.read_bytes()[:-1])
            with self.assertRaises(ValueError):
                write()
            self.assertEqual(dest.read_bytes(), committed)
            snapshot([b"genesis", b"event", b"next"], [b"genesis", b"fee"])
            expected.write_text(json.dumps(new))
            with self.assertRaises(ValueError):
                write()
            self.assertEqual(dest.read_bytes(), committed)


if __name__ == "__main__":
    unittest.main()
