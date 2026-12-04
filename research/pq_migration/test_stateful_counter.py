import concurrent.futures
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest

from stateful_counter import CounterError, StatefulCounter


class CounterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "counter.sqlite"
        self.key = "a" * 64

    def test_reservation_survives_restart_and_exhaustion(self):
        store = StatefulCounter.create(self.path, self.key, 2)
        self.assertEqual(store.reserve(0), 0)
        reopened = StatefulCounter(self.path, self.key, capacity=2)
        self.assertEqual(reopened.reserve(1), 1)
        self.assertIsNone(reopened.reserve(2))
        self.assertIsNone(reopened.reserve(2))

    def test_concurrent_signers_get_distinct_burned_indices(self):
        StatefulCounter.create(self.path, self.key, 16)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: StatefulCounter(self.path, self.key, capacity=16).reserve(0), range(16)))
        self.assertEqual(sorted(results), list(range(16)))
        self.assertIsNone(StatefulCounter(self.path, self.key, capacity=16).reserve(16))

    def test_rollback_detected_against_external_floor(self):
        store = StatefulCounter.create(self.path, self.key, 4)
        backup = self.path.with_suffix(".backup")
        shutil.copyfile(self.path, backup)
        store.reserve(0)
        shutil.copyfile(backup, self.path)
        with self.assertRaises(CounterError):
            store.reserve(1)

    def test_key_substitution_missing_and_recreation_rejected(self):
        StatefulCounter.create(self.path, self.key, 4)
        with self.assertRaises(CounterError):
            StatefulCounter(self.path, "b" * 64, capacity=4).reserve(0)
        with self.assertRaises(FileExistsError):
            StatefulCounter.create(self.path, self.key, 4)
        with self.assertRaises(CounterError):
            StatefulCounter(self.path.with_name("missing"), self.key, capacity=4).reserve(0)

    def test_invalid_or_missing_floor_rejected(self):
        store = StatefulCounter.create(self.path, self.key, 4)
        for floor in [None, True, -1, 2**63, 0.0]:
            with self.subTest(floor=floor), self.assertRaises(CounterError):
                store.reserve(floor)

    def test_trusted_capacity_is_required_and_bound_on_reopen(self):
        StatefulCounter.create(self.path, self.key, 4)
        with self.assertRaises(CounterError):
            StatefulCounter(self.path, self.key, capacity=5).reserve(0)
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE state SET capacity=8")
        with self.assertRaises(CounterError):
            StatefulCounter(self.path, self.key, capacity=4).reserve(0)

    def test_dynamic_sqlite_types_fail_closed_without_advancing(self):
        store = StatefulCounter.create(self.path, self.key, 4)
        for column, value in [("next_counter", 0.5), ("next_counter", "malformed"),
                              ("capacity", 4.5), ("capacity", "malformed")]:
            with self.subTest(column=column, value=value):
                with sqlite3.connect(self.path) as db:
                    db.execute("PRAGMA ignore_check_constraints=ON")
                    db.execute("UPDATE state SET capacity=4, next_counter=0")
                    db.execute(f"UPDATE state SET {column}=?", (value,))
                with self.assertRaises(CounterError):
                    store.reserve(0)
                with sqlite3.connect(self.path) as db:
                    observed = db.execute(f"SELECT {column} FROM state").fetchone()[0]
                self.assertEqual(observed, value)

    def test_invalid_capacity_and_key_do_not_create_files(self):
        for capacity in [None, True, -1, 2**63, 0.0]:
            with self.subTest(capacity=capacity), self.assertRaises(CounterError):
                StatefulCounter.create(self.path, self.key, capacity)
            self.assertFalse(self.path.exists())
        with self.assertRaises(CounterError):
            StatefulCounter.create(self.path, "invalid", 4)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
