use lightninger_bitvm3_clearing::clearing_step::Tamper;
use shz_proof_runtime::{
    checkpoint::{publish, shards, Context, Span},
    clearing::{workload, Recorded, CONSTRAINTS},
};

fn context() -> Context {
    Context {
        relation: [1; 32],
        parameters: [2; 32],
        epoch: [3; 32],
    }
}

#[test]
fn ordered_replay_preserves_all_boundaries() {
    let workload = workload("drill", 4).unwrap();
    let plan = |workers| {
        shards(&workload, 1, workers, |slice| {
            Span::from_batches(context(), slice)
        })
        .unwrap()
    };
    let parts = plan(4);
    assert_eq!(parts, plan(1));
    let left = parts[0].join(&parts[1]).unwrap();
    let right = parts[2].join(&parts[3]).unwrap();
    let whole = Span::from_batches(context(), &workload).unwrap();
    assert_eq!(left.join(&right).unwrap(), whole);
    assert!(right.join(&left).is_err());
    assert!(parts[0].join(&parts[2]).is_err());
    assert!(parts[0].join(&parts[0]).is_err());

    let mut changed = right.clone();
    changed.first.chain[0] ^= 1;
    assert!(left.join(&changed).is_err());
    changed = right.clone();
    changed.context.epoch[0] ^= 1;
    assert!(left.join(&changed).is_err());
    assert_ne!(right.id().unwrap(), changed.id().unwrap());
    changed = right;
    changed.context.parameters[0] ^= 1;
    assert!(left.join(&changed).is_err());
}

#[test]
fn interrupted_or_conflicting_checkpoint_has_no_partial_publication() {
    let folder = tempfile::tempdir().unwrap();
    let target = folder.path().join("committed");
    std::fs::write(folder.path().join("abandoned-staging-file"), b"partial").unwrap();
    assert!(!target.exists());
    std::thread::scope(|scope| {
        let a = scope.spawn(|| publish(&target, b"complete"));
        let b = scope.spawn(|| publish(&target, b"complete"));
        a.join().unwrap().unwrap();
        b.join().unwrap().unwrap();
    });
    assert!(publish(&target, b"different").is_err());
    assert_eq!(std::fs::read(target).unwrap(), b"complete");
}

#[test]
fn exact_export_preserves_unique_and_shared_public_wires() {
    let batches = workload("drill", 2).unwrap();
    let shape = Recorded::record(&batches[0]).unwrap();
    assert_eq!(shape.cs.rows.len(), CONSTRAINTS);
    assert_eq!(shape.cs.values.len(), 436_441);
    assert_eq!(shape.wire_order().1, 45);
    assert_eq!(&shape.public_wires[11..29], &shape.public_wires[42..60]);
}

#[test]
fn refuses_changed_ending_payout_and_commitment() {
    let mut batches = workload("drill", 2).unwrap();
    batches[0].end.cash += 1;
    assert!(Recorded::record(&batches[0]).is_err());
    batches[0].end.cash -= 1;
    batches[0].end.chain[0] ^= 1;
    assert!(Recorded::record(&batches[0]).is_err());
    batches[0].end.chain[0] ^= 1;
    batches[0]
        .step
        .tampers
        .push(Tamper::set("cash_after", 0, i128::from(i64::MAX) + 1));
    assert!(Recorded::record(&batches[0]).is_err());
    let mut span = Span::from_batches(context(), &batches).unwrap();
    span.first.seq = u64::MAX;
    assert!(span.batch_count().is_err());
}

#[test]
fn clearing_workload_sizes_have_identical_prefixes() {
    let long = workload("cycle", 64).unwrap();
    for n in [2, 16] {
        let short = workload("cycle", n).unwrap();
        for (a, b) in short.iter().zip(&long) {
            assert_eq!(a.step.pre, b.step.pre);
            assert_eq!(a.step.rows, b.step.rows);
            assert_eq!(a.end, b.end);
        }
    }
}

#[test]
fn imports_the_exact_adjacent_live_venue_batches() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lightninger_dlc_batcher/artifacts/venue_batches.json"
    );
    let batches = workload(&format!("journal:{path}"), 2).unwrap();
    assert_eq!(batches[0].step.pre.seq, 306);
    assert_eq!(batches[0].end, batches[1].step.pre);
    assert_eq!(batches[1].end.seq, 308);
    for batch in batches {
        Recorded::record(&batch).unwrap();
    }
}
