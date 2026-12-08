#![cfg(feature = "char-ordering")]
use shz_dex::routing::char_shadow::ShadowMirror;
use shz_dex::routing::durable::FeeRecipients;
use shz_dex::routing::tiered::{Arm, ExecutionPolicy, RevenuePolicy, TariffSchedule, TieredConfig};
use shz_dex::routing::tiered_durable::DurableTieredRouter;
use shz_dex::routing::{Policy, Registry, public};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "shz-char-shadow-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn router(t: &Tmp) -> DurableTieredRouter {
    let scope = Policy {
        network: [9; 32],
        epoch: 1,
        relay_keys: [public(&[3; 32]), public(&[4; 32])],
    }
    .scope();
    let registry = Registry::new(scope, public(&[8; 32]), vec![]).unwrap();
    let config = TieredConfig {
        scope,
        router: 1,
        entitlement_key: public(&[5; 32]),
        tariff: TariffSchedule::default_candidate(),
        execution: ExecutionPolicy::defaults(Arm::FeedOnly),
        revenue: RevenuePolicy::default(),
    };
    DurableTieredRouter::create(
        &t.0.join("router.wal"),
        &registry,
        config,
        vec![],
        FeeRecipients {
            oracle: public(&[6; 32]),
            router: public(&[7; 32]),
        },
    )
    .unwrap()
}
#[test]
fn complete_journal_is_mirrored_without_mutating_source() {
    let t = Tmp::new();
    let mut r = router(&t);
    let dir = t.0.join("shadow");
    let mut m = ShadowMirror::open(t.0.join("router.wal"), &dir).unwrap();
    let first = r.char_shadow_checkpoint().unwrap();
    assert!(m.checkpoint(&first).unwrap());
    r.set_emergency_hold(true).unwrap();
    let before = fs::read(t.0.join("router.wal")).unwrap();
    assert!(m.checkpoint(&r.char_shadow_checkpoint().unwrap()).unwrap());
    assert_eq!(fs::read(dir.join("router-mirror.wal")).unwrap(), before);
    assert_eq!(fs::read(t.0.join("router.wal")).unwrap(), before);
    assert!(!m.checkpoint(&r.char_shadow_checkpoint().unwrap()).unwrap());
    drop(m);
    let mut reopened = ShadowMirror::open(t.0.join("router.wal"), &dir).unwrap();
    assert!(
        !reopened
            .checkpoint(&r.char_shadow_checkpoint().unwrap())
            .unwrap()
    );
}
#[test]
fn missing_checkpoint_after_archive_sync_is_repaired() {
    let t = Tmp::new();
    let r = router(&t);
    let dir = t.0.join("shadow");
    let snapshot = r.char_shadow_checkpoint().unwrap();
    let mut m = ShadowMirror::open(t.0.join("router.wal"), &dir).unwrap();
    m.checkpoint(&snapshot).unwrap();
    drop(m);
    fs::remove_file(dir.join("checkpoint.json")).unwrap();
    let mut m = ShadowMirror::open(t.0.join("router.wal"), &dir).unwrap();
    assert!(m.checkpoint(&snapshot).unwrap());
    assert!(dir.join("checkpoint.json").is_file());
}
#[test]
fn restored_source_prefix_is_detected() {
    let t = Tmp::new();
    let mut r = router(&t);
    let old = fs::read(t.0.join("router.wal")).unwrap();
    let dir = t.0.join("shadow");
    r.set_emergency_hold(true).unwrap();
    let snapshot = r.char_shadow_checkpoint().unwrap();
    let mut m = ShadowMirror::open(t.0.join("router.wal"), &dir).unwrap();
    m.checkpoint(&snapshot).unwrap();
    drop(m);
    drop(r);
    fs::write(t.0.join("router.wal"), old).unwrap();
    assert!(ShadowMirror::open(t.0.join("router.wal"), &dir).is_err());
}
#[test]
fn second_mirror_writer_and_same_source_path_are_refused() {
    let t = Tmp::new();
    let r = router(&t);
    let dir = t.0.join("shadow");
    let _m = ShadowMirror::open(t.0.join("router.wal"), &dir).unwrap();
    assert!(ShadowMirror::open(t.0.join("router.wal"), &dir).is_err());
    let path = t.0.join("router-mirror.wal");
    fs::copy(t.0.join("router.wal"), &path).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(ShadowMirror::open(&path, &t.0).is_err());
    assert_eq!(fs::read(path).unwrap(), before);
    drop(r);
}
#[test]
fn failed_checkpoint_poisons_observer() {
    let t = Tmp::new();
    let mut r = router(&t);
    let dir = t.0.join("shadow");
    let mut m = ShadowMirror::open(t.0.join("router.wal"), &dir).unwrap();
    m.checkpoint(&r.char_shadow_checkpoint().unwrap()).unwrap();
    r.set_emergency_hold(true).unwrap();
    let mut bad = r.char_shadow_checkpoint().unwrap();
    bad.tip.digest = [17; 32];
    assert!(m.checkpoint(&bad).is_err());
    assert!(m.checkpoint(&r.char_shadow_checkpoint().unwrap()).is_err());
}
