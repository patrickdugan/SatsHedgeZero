from __future__ import annotations

from dataclasses import fields, replace
from itertools import product
import unittest

from reference import (
    MAX_U128,
    Authorization,
    Context,
    Coordinator,
    Electorate,
    Member,
    Proposal,
    Rejected,
    Vote,
    electorate,
    verify,
    votes_for,
)


def enumerate_quorums() -> dict[str, int]:
    """Enumerate every 5-member weighting in [1,4] and every quorum pair."""
    configurations = strict_pairs = inclusive_pairs = fault_budget_checks = 0
    min_strict_margin: int | None = None
    for weights in product(range(1, 5), repeat=5):
        configurations += 1
        total = sum(weights)
        weight = [sum(w for i, w in enumerate(weights) if mask & (1 << i)) for mask in range(32)]
        strict = [mask for mask in range(32) if 3 * weight[mask] > 2 * total]
        inclusive = [mask for mask in range(32) if 3 * weight[mask] >= 2 * total]
        for index, left in enumerate(strict):
            for right in strict[index:]:
                strict_pairs += 1
                intersection = left & right
                margin = 3 * weight[intersection] - total
                assert margin > 0
                min_strict_margin = margin if min_strict_margin is None else min(min_strict_margin, margin)
                for faulty in range(32):
                    if 3 * weight[faulty] <= total:
                        fault_budget_checks += 1
                        assert intersection & ~faulty
        for index, left in enumerate(inclusive):
            for right in inclusive[index:]:
                inclusive_pairs += 1
                intersection = left & right
                assert 3 * weight[intersection] >= total
                for faulty in range(32):
                    if 3 * weight[faulty] < total:
                        fault_budget_checks += 1
                        assert intersection & ~faulty
    return {
        "configurations": configurations,
        "strict_quorum_pairs": strict_pairs,
        "inclusive_quorum_pairs": inclusive_pairs,
        "fault_budget_checks": fault_budget_checks,
        "minimum_strict_integer_margin": min_strict_margin or 0,
        "violations": 0,
    }


class SafetyModelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proposal = Proposal(Context(), 1, "genesis")
        self.members = electorate()

    def rejected(self, proposal: Proposal | None = None, votes: tuple[Vote, ...] | None = None,
                 members: Electorate | None = None) -> None:
        with self.assertRaises(Rejected):
            verify(members or self.members, proposal or self.proposal,
                   votes if votes is not None else votes_for(self.proposal))

    def test_valid_strict_quorum(self) -> None:
        self.assertEqual(verify(self.members, self.proposal, votes_for(self.proposal)), 4)

    def test_exact_two_thirds_needs_strict_application_policy(self) -> None:
        three = electorate((1, 1, 1))
        self.rejected(votes=votes_for(self.proposal, (0, 1)), members=three)
        self.assertEqual(verify(three, self.proposal, votes_for(self.proposal, (0, 1, 2))), 3)

    def test_boundary_counterexample_explains_native_fault_budget(self) -> None:
        left, right, faults = {0, 1}, {1, 2}, {1}
        self.assertEqual(3 * len(left), 2 * 3)
        self.assertEqual(3 * len(right), 2 * 3)
        self.assertEqual(left & right, faults)
        self.assertEqual(3 * len(faults), 3)

    def test_duplicate_voter_rejected_before_weighting(self) -> None:
        original = votes_for(self.proposal)
        self.rejected(votes=original + original[:1])

    def test_unknown_voter_rejected(self) -> None:
        self.rejected(votes=votes_for(self.proposal, (0, 1, 2, 99)))

    def test_duplicate_bond_and_operator_rejected(self) -> None:
        first = self.members.members[0]
        for candidate in (first, replace(first, anchor="another-anchor")):
            self.rejected(members=replace(self.members, members=self.members.members + (candidate,)))

    def test_zero_negative_and_overflowing_weights_rejected(self) -> None:
        for weight in (0, -1, MAX_U128 + 1):
            self.rejected(members=electorate((weight, 1, 1, 1, 1)))
        self.rejected(members=electorate((MAX_U128, 1)))

    def test_missing_signature_rejected(self) -> None:
        votes = list(votes_for(self.proposal))
        votes[-1] = replace(votes[-1], signature_valid=False)
        self.rejected(votes=tuple(votes))

    def test_every_context_coordinate_is_bound(self) -> None:
        for coordinate in fields(Context):
            changed = replace(self.proposal.context, **{coordinate.name: "different"})
            with self.subTest(coordinate=coordinate.name):
                self.rejected(proposal=replace(self.proposal, context=changed))
                votes = tuple(replace(vote, context=changed) for vote in votes_for(self.proposal))
                self.rejected(votes=votes)

    def test_payload_digest_is_bound(self) -> None:
        votes = tuple(replace(vote, proposal="another-root") for vote in votes_for(self.proposal))
        self.rejected(votes=votes)

    def test_missing_data_or_failed_replay_rejected(self) -> None:
        for field in ("available", "replay_valid"):
            changed = replace(self.proposal, **{field: False})
            self.rejected(proposal=changed, votes=votes_for(changed))

    def test_skewed_stake_uses_weight(self) -> None:
        members = electorate((100, 1, 1, 1, 1))
        self.assertEqual(verify(members, self.proposal, votes_for(self.proposal, (0,))), 100)
        self.rejected(votes=votes_for(self.proposal, (1, 2, 3, 4)), members=members)

    def test_partition_and_offline_stall(self) -> None:
        self.rejected(votes=votes_for(self.proposal, (0, 1)))
        self.rejected(votes=votes_for(self.proposal, (2, 3, 4)))
        self.rejected(votes=())

    def test_wrong_parent_and_out_of_order_ballot_rejected(self) -> None:
        for changed in (replace(self.proposal, parent="wrong"), replace(self.proposal, ballot=2)):
            state = Coordinator()
            with self.assertRaises(Rejected):
                state.accept(changed, self.members, votes_for(changed))
            self.assertEqual(state.next_ballot, 1)
            self.assertEqual(state.wal, [])

    def test_exact_replay_is_idempotent_and_conflict_rejected(self) -> None:
        state = Coordinator()
        state.accept(self.proposal, self.members, votes_for(self.proposal))
        count = len(state.wal)
        state.accept(self.proposal, self.members, votes_for(self.proposal))
        self.assertEqual(len(state.wal), count)
        self.assertEqual(state.next_ballot, 2)
        changed = replace(self.proposal, commands=(("BTC", "alice", 0),))
        with self.assertRaises(Rejected):
            state.accept(changed, self.members, votes_for(changed))

    def test_crash_at_each_model_persistence_boundary(self) -> None:
        initial = {("BTC", "alice"): 10, ("BTC", "bob"): 0}
        proposal = replace(self.proposal, commands=(("BTC", "alice", -3), ("BTC", "bob", 3)))
        for crash in ("after_prepare", "after_apply", ""):
            state = Coordinator(balances=dict(initial))
            state.accept(proposal, self.members, votes_for(proposal), crash=crash)
            recovered = Coordinator.recover(state.wal, initial)
            self.assertEqual(recovered.balances[("BTC", "bob")], 3)
            self.assertEqual(recovered.next_ballot, 2)
            recovered.accept(proposal, self.members, votes_for(proposal))
            self.assertEqual(recovered.balances[("BTC", "bob")], 3)

    def test_corrupt_checkpoint_and_unknown_record_rejected(self) -> None:
        state = Coordinator()
        state.accept(self.proposal, self.members, votes_for(self.proposal))
        bad = [*state.wal[:-1], {**state.wal[-1], "digest": "corrupt"}]
        with self.assertRaises(Rejected):
            Coordinator.recover(bad)
        with self.assertRaises(Rejected):
            Coordinator.recover([{"kind": "native_impossible_roll"}])

    def test_trade_claim_requires_each_authorization(self) -> None:
        for coordinate in fields(Authorization):
            auth = replace(Authorization(), **{coordinate.name: False})
            with self.subTest(coordinate=coordinate.name):
                with self.assertRaises(Rejected):
                    Coordinator().claim("op", "reserve", "settlement", auth)

    def test_fence_survives_restart_and_reorg(self) -> None:
        state = Coordinator()
        state.claim("stable-operation", "reserve", "authorized-payment")
        state = Coordinator.recover(state.wal)
        state.reorg("anchor-b")
        self.assertTrue(state.frozen)
        with self.assertRaises(Rejected):
            state.claim("new-operation", "new-reserve", "new-payment")
        state.resume()
        state = Coordinator.recover(state.wal)
        with self.assertRaises(Rejected):
            state.claim("stable-operation", "new-reserve", "authorized-payment")
        self.assertEqual(state.fences["stable-operation"], "authorized-payment")

    def test_cross_market_double_reservation_rejected(self) -> None:
        state = Coordinator()
        state.claim("BTC-perp-operation", "shared-collateral", "pay-perp")
        with self.assertRaises(Rejected):
            state.claim("option-operation", "shared-collateral", "pay-option")

    def test_reorg_cannot_rebind_operation_to_new_payload(self) -> None:
        state = Coordinator()
        state.claim("op", "reserve", "first-payload")
        state.reorg("anchor-b")
        state.resume()
        with self.assertRaises(Rejected):
            state.claim("op", "new-reserve", "second-payload")
        self.assertEqual(state.fences["op"], "first-payload")

    def test_asset_isolation(self) -> None:
        initial = {("BTC", "alice"): 10, ("BTC", "bob"): 0, ("USDT", "alice"): 100}
        state = Coordinator(balances=dict(initial))
        proposal = replace(self.proposal, commands=(("BTC", "alice", -3), ("BTC", "bob", 3)))
        state.accept(proposal, self.members, votes_for(proposal))
        self.assertEqual(state.balances[("USDT", "alice")], 100)
        self.assertEqual(sum(v for (asset, _), v in state.balances.items() if asset == "BTC"), 10)

    def test_cross_asset_netting_and_overdraft_rejected(self) -> None:
        for commands in (
            (("BTC", "alice", -1), ("USDT", "alice", 1)),
            (("BTC", "alice", -11), ("BTC", "bob", 11)),
        ):
            state = Coordinator(balances={("BTC", "alice"): 10})
            proposal = replace(self.proposal, commands=commands)
            with self.assertRaises(Rejected):
                state.accept(proposal, self.members, votes_for(proposal))
            self.assertEqual(state.wal, [])

    def test_lost_notification_backfill(self) -> None:
        state = Coordinator()
        first = self.proposal
        second = replace(first, ballot=2, parent=first.digest())
        third = replace(first, ballot=3, parent=second.digest())
        # One notification for ballot 3 still requires polling every missing ballot.
        for proposal in (first, second, third):
            state.accept(proposal, self.members, votes_for(proposal))
        self.assertEqual(state.next_ballot, 4)


if __name__ == "__main__":
    unittest.main()
