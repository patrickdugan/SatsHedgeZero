"""Checks for unit accounting and invalid receipts; no GPU required."""
import json
import unittest

import pqb_local as local


def problem(track="round0"):
    return dict(local.SHAPES[track], track=track, gate_bits=24)


def log(backend="cuda"):
    records = [
        ("@setup", {"t_s": 0.5, "device": "cpu-emulation" if backend == "cpu" else "test GPU"}),
        ("@batch", {"z": 100, "gpu_ms": 200, "wall_ms": 200, "hits": 0}),
        ("@batch", {"z": 200, "gpu_ms": 200, "wall_ms": 100, "hits": 1}),
        ("@done", {"zblocks": 300, "elapsed_s": 0.9}),
    ]
    return "\n".join(tag + " " + json.dumps(body) for tag, body in records)


class TestAccounting(unittest.TestCase):
    def test_actual_three_shape_units(self):
        self.assertEqual([local.trials_per_z(problem(t)) for t in local.SHAPES], [72, 192, 64])

    def test_overlapping_event_durations_use_wall_denominator(self):
        got = local.parse_telemetry(log(), problem(), "cuda")
        self.assertEqual(got["predicate_trials"], 57600)
        self.assertAlmostEqual(got["upstream_event_duration_sum_s"], 0.4)
        self.assertAlmostEqual(got["batch_wall_s"], 0.3)
        self.assertAlmostEqual(got["steady_trials_per_s"], 200 * 192 / 0.1)

    def test_shape_and_gate_are_checked(self):
        for field, wrong in (("K", 12), ("n_slots", 108), ("t", 9), ("gate_bits", 8), ("H", True), ("H", 1.0)):
            p = problem()
            p[field] = wrong
            with self.subTest(field=field), self.assertRaises(ValueError):
                local.trials_per_z(p)

    def test_cpu_label_cannot_be_cuda(self):
        with self.assertRaises(ValueError):
            local.parse_telemetry(log("cpu"), problem(), "cuda")

    def test_lost_work_rejects_run(self):
        with self.assertRaises(ValueError):
            local.parse_telemetry(log() + '\n@lost {"why":"overflow"}', problem(), "cuda")

    def test_censored_run_cannot_be_completed(self):
        with self.assertRaises(ValueError):
            local.parse_telemetry("\n".join(log().splitlines()[:-1]), problem(), "cuda")

    def test_final_count_must_match_batches(self):
        with self.assertRaises(ValueError):
            local.parse_telemetry(log().replace('"zblocks": 300', '"zblocks": 301'), problem(), "cuda")

    def test_nonfinite_and_negative_numbers_rejected(self):
        for old, new in (('"wall_ms": 100', '"wall_ms": -1'),
                         ('"gpu_ms": 200', '"gpu_ms": NaN'),
                         ('"z": 100', '"z": true')):
            with self.subTest(new=new), self.assertRaises(ValueError):
                local.parse_telemetry(log().replace(old, new), problem(), "cuda")

    def test_single_batch_has_no_steady_estimate(self):
        text = log().splitlines()
        text.pop(2)
        text[-1] = '@done {"zblocks":100,"elapsed_s":0.7}'
        got = local.parse_telemetry("\n".join(text), problem(), "cuda")
        self.assertIsNone(got["steady_trials_per_s"])


if __name__ == "__main__":
    unittest.main()
