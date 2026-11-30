//! Separate-process journal crash fixture. No network or real payment.
//! The parent waits for the child to exit before removing its stale lock.
use shz_ldk::durable_capability::{DurablePaymentGate, JournalError, PaymentIntent, PaymentScope, Status};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
const CHILD_PATH: &str = "SHZ_TEST_CAPABILITY_CHILD_PATH";
const CHILD_PHASE: &str = "SHZ_TEST_CAPABILITY_CHILD_PHASE";

fn scope() -> PaymentScope {
    PaymentScope {
        principal: "fixture-owner".into(), agent: "fixture-agent".into(), grant_id: "fixture-grant".into(),
        payee: format!("02{}", "ab".repeat(32)), expires_at: 100, max_total_msat: 1000,
    }
}
fn intent() -> PaymentIntent {
    PaymentIntent { attempt_id: "a".into(), payment_hash: [17; 32],
        payee: scope().payee, amount_msat: 600, max_fee_msat: 100 }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("shz-cap-child-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[test]
fn journal_crash_child() {
    let Some(path) = std::env::var_os(CHILD_PATH) else { return; };
    let mut gate = DurablePaymentGate::create(Path::new(&path), scope()).unwrap();
    gate.reserve("fixture-agent", 1, intent()).unwrap();
    if std::env::var(CHILD_PHASE).unwrap() == "reserved" {
        // Abrupt process exit: no Drop handlers, no lock cleanup.
        std::process::exit(71);
    }
    let _: Result<Result<(), ()>, JournalError> = gate.dispatch_once("fixture-agent", 2, "a", |_| {
        // Claim was fsynced, but the transport outcome is unobservable.
        std::process::exit(72)
    });
    panic!("child must exit inside the callback");
}

fn run_child(path: &Path, phase: &str, exit_code: i32) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "journal_crash_child", "--nocapture"])
        .env(CHILD_PATH, path).env(CHILD_PHASE, phase).status().unwrap();
    assert_eq!(status.code(), Some(exit_code));
    let mut lock = path.as_os_str().to_owned();
    lock.push(".writer-lock");
    let lock = PathBuf::from(lock);
    assert!(lock.exists(), "abrupt process exit left the writer lock");
    assert!(DurablePaymentGate::open(path, &scope()).is_err());
    // Only this isolated fixture's child was the writer, and wait() returned.
    std::fs::remove_file(lock).unwrap();
}

#[test]
fn journal_restart_distinguishes_pre_dispatch_and_unknown_outcome() {
    let a = Scratch::new();
    let path = a.0.join("payment.journal");
    run_child(&path, "reserved", 71);
    let mut gate = DurablePaymentGate::open(&path, &scope()).unwrap();
    assert_eq!(gate.status("a"), Some(Status::Reserved));
    assert_eq!(gate.held_msat(), 700);
    gate.dispatch_once("fixture-agent", 3, "a", |_| Ok::<_, ()>(())).unwrap().unwrap();
    assert_eq!(gate.status("a"), Some(Status::Claimed));

    let b = Scratch::new();
    let path = b.0.join("payment.journal");
    run_child(&path, "claimed", 72);
    let mut gate = DurablePaymentGate::open(&path, &scope()).unwrap();
    assert_eq!(gate.held_msat(), 700);
    assert_eq!(gate.status("a"), Some(Status::Claimed));
    assert!(matches!(gate.dispatch_once::<(), ()>("fixture-agent", 3, "a", |_| panic!("duplicate callback")), Err(JournalError::Transition)));
    assert!(matches!(gate.cancel_reserved("a"), Err(JournalError::Transition)));
    let mut other = intent();
    other.attempt_id = "b".into();
    other.payment_hash = [18; 32];
    other.amount_msat = 201;
    assert!(matches!(gate.reserve("fixture-agent", 4, other), Err(JournalError::Budget)));
    assert_eq!(gate.held_msat(), 700);
    assert_eq!(gate.spent_msat(), 0);
}
