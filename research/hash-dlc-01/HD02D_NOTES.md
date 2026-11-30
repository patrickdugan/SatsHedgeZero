# HD-02D safety reference

Exhaustive combinatorial check: 125 quorum-pair/fault-set combinations, 0 honest-intersection violations (four members, quorum at least three, zero or one fixed faulty identity). This checks quorum arithmetic only, not protocol state-space safety.

A commit voter retains a prepared certificate. A later view-change quorum intersects a commit quorum in at least one honest replica. Honest replicas reject older-view votes after advancing their view. A proposal carries the highest valid prepared evidence reported in its view-change quorum. Full cross-view agreement requires an inductive proof over interleavings and remains unverified.

The six new Python regression fixtures are authored but not executed in this turn. Authentication is an ideal receipt registry, not actual public-key signatures. Replica state is in memory and assumes no rollback of honest members. The signing gate is a model interface, not protection against direct access to the seed. There is no network, leader election, timeout scheduler, distributed custody, or liveness theorem. HD-02C is a separate crash-only control. Do not use with funds.

Next: executable state-space exploration with two values and multiple views, durable state, and authenticated transport using a reviewed hash-based signature scheme.
