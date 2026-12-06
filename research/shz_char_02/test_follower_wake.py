#!/usr/bin/env python3
"""Test the scheduling helper without running native nodes or real funds."""
import time
import unittest
from unittest.mock import patch
from native_windows import follower_wake, domain_hash

DOMAIN = "1234"
DIGEST = list(bytes.fromhex("11" * 32))
LEADER = "22" * 32
BLOCK = "33" * 32

class Node:
    def __init__(self, cursor=0, exact=True):
        self.cursor = cursor
        self.exact = exact
        self.reads = []
    def call(self, method, params=None):
        self.reads.append((method, params))
        if method == "getdomaininfo":
            return {"next_ballot": self.cursor}
        if method == "getallcharbonds":
            return [{"txid": LEADER, "attestations": {"ballot_number": 0}}]
        if method == "getattestationforbondatballot":
            return {"block_hash": BLOCK, "entries": [{
                "key": bytes(domain_hash(DOMAIN)).hex() if self.exact else "44" * 32,
                "value": bytes(DIGEST).hex(),
            }]}
        raise AssertionError(method)

class Client:
    def __init__(self, decided=False, fail=False):
        self.decided = decided
        self.fail = fail
        self.wakes = 0
    def call(self, action, **params):
        if action == "poll":
            return {"resolutions": [{"Decision": {"payload": DIGEST}}] if self.decided else []}
        if action == "request_attestation":
            self.wakes += 1
            if self.fail:
                raise RuntimeError("ambiguous wake")
            return {}
        raise AssertionError(action)

class FollowerWake(unittest.TestCase):
    def wake(self, node, client, trace):
        follower_wake(node, client, DOMAIN, 0, DIGEST, LEADER, BLOCK,
                      time.perf_counter(), trace)
    def test_exact_local_vote_one_wake(self):
        node, client, trace = Node(), Client(), {}
        self.wake(node, client, trace)
        self.assertEqual(client.wakes, 1)
        self.assertEqual(trace["disposition"], "wake_returned")
    def test_advanced_cursor_exact_decision_no_wake(self):
        client, trace = Client(decided=True), {}
        self.wake(Node(cursor=1), client, trace)
        self.assertEqual(client.wakes, 0)
        self.assertEqual(trace["disposition"], "already_decided")
    def test_advanced_cursor_missing_decision_fails_closed(self):
        client, trace = Client(), {}
        with self.assertRaises(ValueError):
            self.wake(Node(cursor=1), client, trace)
        self.assertEqual(client.wakes, 0)
    def test_wrong_domain_no_wake(self):
        client, trace = Client(), {}
        # Fake monotonic time to avoid 30 seconds of polling.
        with patch("native_windows.time.monotonic", side_effect=[0, 0, 31]), \
             patch("native_windows.time.sleep"):
            with self.assertRaises(RuntimeError):
                self.wake(Node(exact=False), client, trace)
        self.assertEqual(client.wakes, 0)
    def test_ambiguous_wake_never_retried(self):
        client, trace = Client(fail=True), {}
        with self.assertRaises(RuntimeError):
            self.wake(Node(), client, trace)
        self.assertEqual(client.wakes, 1)
        self.assertEqual(trace["disposition"], "wake_attempted")
        self.assertIn("failure_type", trace)

if __name__ == "__main__":
    unittest.main()
