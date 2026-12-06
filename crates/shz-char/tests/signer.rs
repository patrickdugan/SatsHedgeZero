use shz_char::{
    BitcoinAnchor, Command, CommandBatch, JournalCheckpoint, Proposal, ProposalContext, ZERO,
    signer::{DurableSigner, SignerError, SignerIdentity},
};
use shz_dlc::pubkey_x_from_secret;
use std::{
    fs,
    io::Write,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "shz-char-signer-{}-{}.wal",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn identity() -> SignerIdentity {
    SignerIdentity {
        network: [1; 32],
        venue: [2; 32],
        domain: [3; 32],
        namespace: [4; 32],
        operator_anchor: [5; 32],
        operator_key: pubkey_x_from_secret(&[6; 32]).unwrap(),
    }
}
fn proposal(ballot: u64) -> Proposal {
    let context = ProposalContext {
        network: [1; 32],
        venue: [2; 32],
        domain: [3; 32],
        ballot,
        snapshot: [7; 32],
        anchor: BitcoinAnchor {
            height: 100,
            block_hash: [8; 32],
        },
        parent: ZERO,
        config: [9; 32],
        execution_policy: [10; 32],
        tariff: [11; 32],
    };
    let batch = CommandBatch::new(vec![Command {
        kind: 1,
        logical_time_us: 110,
        payload: b"canonical command".to_vec(),
    }])
    .unwrap();
    Proposal::new(
        context,
        &batch,
        (100, 200),
        [12; 32],
        [13; 32],
        JournalCheckpoint {
            records: 1,
            digest: [12; 32],
        },
        JournalCheckpoint {
            records: 2,
            digest: [13; 32],
        },
    )
    .unwrap()
}

#[test]
fn restart_returns_exact_signature_and_preserves_fence() {
    let tmp = Temp::new();
    let p = proposal(0);
    let mut signer = DurableSigner::create(&tmp.0, identity()).unwrap();
    let first = signer.sign(&p, p.digest().unwrap(), &[6; 32]).unwrap();
    let tip = signer.tip().unwrap();
    drop(signer);
    let mut signer = DurableSigner::open(&tmp.0, identity(), Some(tip)).unwrap();
    assert_eq!(
        signer.sign(&p, p.digest().unwrap(), &[6; 32]).unwrap(),
        first
    );
    assert_eq!(signer.tip().unwrap(), tip);
    let mut fork = p;
    fork.post_state = [14; 32];
    assert!(matches!(
        signer.sign(&fork, fork.digest().unwrap(), &[6; 32]),
        Err(SignerError::Equivocation)
    ));
}

#[test]
fn anchor_snapshot_and_parent_changes_cannot_reset_same_ballot() {
    let tmp = Temp::new();
    let p = proposal(5);
    let mut signer = DurableSigner::create(&tmp.0, identity()).unwrap();
    signer.sign(&p, p.digest().unwrap(), &[6; 32]).unwrap();
    for i in 0..4 {
        let mut changed = p.clone();
        match i {
            0 => changed.context.anchor.block_hash = [99; 32],
            1 => changed.context.snapshot = [99; 32],
            2 => changed.context.parent = [99; 32],
            _ => changed.context.anchor.height += 1,
        }
        assert!(matches!(
            signer.sign(&changed, changed.digest().unwrap(), &[6; 32]),
            Err(SignerError::Equivocation)
        ));
    }
    let stale = proposal(4);
    assert!(matches!(
        signer.sign(&stale, stale.digest().unwrap(), &[6; 32]),
        Err(SignerError::StaleBallot)
    ));
    let next = proposal(6);
    signer
        .sign(&next, next.digest().unwrap(), &[6; 32])
        .unwrap();
}

#[test]
fn replay_approval_and_correct_key_are_required_before_persistence() {
    let tmp = Temp::new();
    let p = proposal(0);
    let mut signer = DurableSigner::create(&tmp.0, identity()).unwrap();
    let tip = signer.tip().unwrap();
    assert!(matches!(
        signer.sign(&p, [55; 32], &[6; 32]),
        Err(SignerError::ReplayApproval)
    ));
    assert!(matches!(
        signer.sign(&p, p.digest().unwrap(), &[99; 32]),
        Err(SignerError::Identity)
    ));
    assert_eq!(signer.tip().unwrap(), tip);
    let mut wrong = p;
    wrong.context.venue = [99; 32];
    assert!(matches!(
        signer.sign(&wrong, wrong.digest().unwrap(), &[6; 32]),
        Err(SignerError::Identity)
    ));
    assert_eq!(signer.tip().unwrap(), tip);
}

#[test]
fn exclusive_lock_prevents_concurrent_signer_instances() {
    let tmp = Temp::new();
    let signer = DurableSigner::create(&tmp.0, identity()).unwrap();
    assert!(matches!(
        DurableSigner::open(&tmp.0, identity(), None),
        Err(SignerError::Locked)
    ));
    drop(signer);
    assert!(DurableSigner::open(&tmp.0, identity(), None).is_ok());
}

#[test]
fn independently_pinned_tip_detects_valid_prefix_rollback() {
    let tmp = Temp::new();
    let mut signer = DurableSigner::create(&tmp.0, identity()).unwrap();
    let prefix = fs::read(&tmp.0).unwrap();
    let p = proposal(0);
    signer.sign(&p, p.digest().unwrap(), &[6; 32]).unwrap();
    let tip = signer.tip().unwrap();
    drop(signer);
    fs::write(&tmp.0, prefix).unwrap();
    assert!(matches!(
        DurableSigner::open(&tmp.0, identity(), Some(tip)),
        Err(SignerError::Rollback)
    ));
}

#[test]
fn torn_and_modified_journals_fail_closed() {
    let tmp = Temp::new();
    let signer = DurableSigner::create(&tmp.0, identity()).unwrap();
    drop(signer);
    let good = fs::read(&tmp.0).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&tmp.0)
        .unwrap()
        .write_all(&[0x12])
        .unwrap();
    assert!(matches!(
        DurableSigner::open(&tmp.0, identity(), None),
        Err(SignerError::Corrupt)
    ));
    let mut changed = good;
    let n = changed.len();
    changed[n - 1] ^= 1;
    fs::write(&tmp.0, changed).unwrap();
    assert!(matches!(
        DurableSigner::open(&tmp.0, identity(), None),
        Err(SignerError::Corrupt)
    ));
}

#[test]
fn identity_and_namespace_cannot_be_changed_on_existing_journal() {
    let tmp = Temp::new();
    let signer = DurableSigner::create(&tmp.0, identity()).unwrap();
    drop(signer);
    let mut changed = identity();
    changed.namespace = [99; 32];
    assert!(matches!(
        DurableSigner::open(&tmp.0, changed, None),
        Err(SignerError::Identity)
    ));
    let text = String::from_utf8_lossy(&fs::read(&tmp.0).unwrap()).to_string();
    assert!(!text.contains("secret"));
}
