"""Checks that incomplete work and differing samples cannot become speedups."""
import copy
import unittest

from bench_nonce import checked_result, summarize


class MeasurementTests(unittest.TestCase):
    def pair(self):
        base = dict(status="completed", batch_count=1000, backend="cpu", cuda_arch="default",
                    pair_id="a", samples_sha256="same", searched=1000, candidate_digest="same")
        return [dict(base, arm="fresh_process", host_seconds=2), dict(base, arm="persistent", host_seconds=1)]

    def test_incomplete_arm_stays_out_of_comparison(self):
        rows = self.pair()
        rows[1]["status"] = "incomplete"
        self.assertEqual(summarize(rows), [])

    def test_sample_identity_is_required(self):
        rows = self.pair()
        rows[1]["samples_sha256"] = "different"
        with self.assertRaises(ValueError):
            summarize(rows)

    def test_count_and_result_identity_are_required(self):
        for key, value in (("searched", 999), ("candidate_digest", "different")):
            with self.subTest(key=key):
                rows = self.pair()
                rows[1][key] = value
                with self.assertRaises(ValueError):
                    summarize(rows)

    def test_duplicate_arms_are_rejected(self):
        rows = self.pair()
        rows.append(copy.deepcopy(rows[0]))
        with self.assertRaises(ValueError):
            summarize(rows)

    def test_nonfinite_duration_is_rejected(self):
        for value in (float("nan"), float("inf"), 0, -1):
            rows = self.pair()
            rows[1]["host_seconds"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                summarize(rows)

    def test_shared_wrong_count_is_rejected(self):
        rows = self.pair()
        for row in rows:
            row["searched"] = 999
        with self.assertRaises(ValueError):
            summarize(rows)

    def test_paired_ratio_retains_scope(self):
        result = summarize(self.pair())[0]
        self.assertEqual(result["median_paired_transport_speedup"], 2)
        self.assertEqual(result["complete_pairs"], 1)
        self.assertIsNone(result["p90"])

    def test_protocol_count_and_probe_checks(self):
        valid = ([1], [(0, 0, 7)], {"searched": 2, "hits": 1})
        self.assertEqual(checked_result(valid, 2, 1, 1), ([1], [(0, 0, 7)]))
        for bad in (([2], valid[1], valid[2]), ([1, 1], valid[1], {"searched": 2, "hits": 2}),
                    (valid[0], [], valid[2]), (valid[0], valid[1], {"searched": 1, "hits": 1})):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    checked_result(bad, 2, 1, 1)


if __name__ == "__main__":
    unittest.main()
