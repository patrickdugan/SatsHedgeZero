//! Cross-repository read-only replay of actual stock Core regtest captures.
//! The test's generating node and fixture plan are the explicit trust roots.
//! The statement below is a synthetic accounting envelope, not a Nova or
//! UTXORef proof of the source fixture's economic relation.

use super::{ActiveBlock, ActiveCoin, RawEvidence, TrustedSnapshot};
use super::super::{AuditError, CustodyLocation, GraphPins, HybridAudit, OutputPin, TerminalProfile};
use crate::pqsb_reserve::{Configuration, Hash, Regtest, Statement, Terms, sha256};
use bitcoin::{BlockHash, OutPoint};
use std::{collections::BTreeMap, fs, path::{Path, PathBuf}};

type Fields = BTreeMap<String, String>;

fn fields(raw: &[u8]) -> Fields {
    let text = std::str::from_utf8(raw).expect("UTF8 fixture fields");
    let mut result = Fields::new();
    for line in text.lines() {
        let (key, value) = line.split_once('\t').expect("tab-separated field");
        assert!(!key.is_empty() && !value.is_empty() && !value.contains('\t'));
        assert!(result.insert(key.into(), value.into()).is_none(), "duplicate field");
    }
    result
}

fn number(f: &Fields, key: &str) -> u64 {
    f[key].parse().expect("integer fixture field")
}

fn digest(f: &Fields, key: &str) -> Hash {
    hex::decode(&f[key]).expect("digest hex").try_into().expect("32-byte digest")
}

fn pin(f: &Fields, name: &str) -> OutputPin {
    let txid = f[&format!("{name}_txid")].parse().expect("txid");
    let vout = number(f, &format!("{name}_vout")).try_into().expect("vout");
    OutputPin {
        outpoint: OutPoint { txid, vout },
        script_sha256: digest(f, &format!("{name}_script_sha256")),
        sats: number(f, &format!("{name}_sats")),
    }
}

fn anchor(f: &Fields, name: &str) -> ActiveBlock {
    ActiveBlock {
        hash: f[&format!("{name}_hash")].parse::<BlockHash>().expect("block hash"),
        height: number(f, &format!("{name}_height")).try_into().expect("height"),
    }
}

fn observed(f: &Fields, name: &str, expected: &OutputPin) -> Option<ActiveCoin> {
    match f[&format!("{name}_present")].as_str() {
        "0" => {
            for suffix in ["hash", "height", "sats", "script_sha256"] {
                assert!(!f.contains_key(&format!("{name}_{suffix}")));
            }
            None
        }
        "1" => Some(ActiveCoin {
            output: OutputPin {
                outpoint: expected.outpoint,
                sats: number(f, &format!("{name}_sats")),
                script_sha256: digest(f, &format!("{name}_script_sha256")),
            },
            creation: anchor(f, name),
        }),
        _ => panic!("invalid presence flag"),
    }
}

fn read_block(dir: &Path, block: ActiveBlock) -> Vec<u8> {
    let path = dir.join(format!("{}.block", block.hash));
    assert!(fs::metadata(&path).expect("captured block exists").len() <= 4_000_000);
    fs::read(path).expect("read captured raw block")
}

#[test]
#[ignore = "requires private-regtest capture directory"]
fn hybrid_audit_native_capture() {
    let dir = PathBuf::from(std::env::var_os("PQVM_NATIVE_CAPTURE")
        .expect("PQVM_NATIVE_CAPTURE must be supplied"));
    let raw_pins = fs::read(dir.join("pins.tsv")).expect("fixture pins");
    let f = fields(&raw_pins);
    assert_eq!(f["schema"], "jb-pqvm04-native-capture-v1");
    assert_eq!(f["profile"], "reduced_cpu_fixture");
    assert_eq!(number(&f, "reserve_sats"), 300_000);
    let safe = pin(&f, "safe");
    let terminal = pin(&f, "terminal");
    assert_eq!(safe.sats, 285_000);
    assert_eq!(terminal.sats, 250_000);
    assert_eq!(safe.outpoint.vout, 0);
    assert_eq!(terminal.outpoint.vout, 0);
    assert_eq!(number(&f, "recovery_debit"), 15_000);
    assert_eq!(number(&f, "sweep_fee"), 35_000);
    let regtest = Regtest::checked(
        Configuration { enabled: true }, "regtest", false, &f["genesis"], [1; 32],
    ).expect("regtest fixture genesis");
    let statement = Statement {
        genesis: regtest.genesis, deployment: [1; 32], epoch: 1,
        prior_state: [2; 32], snapshot: [3; 32], next_state: [4; 32],
        contract: [5; 32], oracle_event: [6; 32], outcome_e8: 0,
        template: sha256(&raw_pins), source_pool: [8; 32], destination_pool: [9; 32],
        destination_script: safe.script_sha256,
        payout_sats: 0, remaining_sats: number(&f, "reserve_sats"), fee_sats: 0,
        terms: Terms { maximum_fee_sats: 35_000, minimum_sat_per_vbyte: 1,
            lock_height: 0, admission_deadline: 999, minimum_confirmations: 1 },
    };
    let audit = HybridAudit::new(&regtest, &statement, GraphPins {
        graph_manifest: sha256(&raw_pins), safe: safe.clone(), terminal: terminal.clone(),
        recovery_debit: number(&f, "recovery_debit"), sweep_fee: number(&f, "sweep_fee"),
        min_confirmations: 1, terminal_profile: TerminalProfile::ReducedCpuFixture,
    }).expect("fixture accounting");
    let mut last_tip = None;
    let mut terminal_evidence = None;
    for (name, location, amount) in [
        ("safe_holding", CustodyLocation::SafeHolding, Some(285_000)),
        ("terminal_holding", CustodyLocation::TerminalReducedFixture, Some(250_000)),
        ("terminal_spent", CustodyLocation::Unresolved, None),
        ("reorg_to_reserve", CustodyLocation::Unresolved, None),
    ] {
        let obs = fields(&fs::read(dir.join(format!("{name}.tsv"))).expect("captured observation"));
        assert_eq!(obs["name"], name);
        let tip = anchor(&obs, "tip");
        if let Some(previous) = last_tip {
            assert_ne!(previous, tip.hash, "distinct observation tips");
        }
        last_tip = Some(tip.hash);
        let safe_unspent = observed(&obs, "safe", &safe);
        let terminal_unspent = observed(&obs, "terminal", &terminal);
        let spent_safe_creation = if terminal_unspent.is_some() {
            Some(anchor(&obs, "spent_safe"))
        } else {
            assert!(!obs.contains_key("spent_safe_hash"));
            assert!(!obs.contains_key("spent_safe_height"));
            None
        };
        let safe_block = safe_unspent.as_ref().map(|c| c.creation)
            .or(spent_safe_creation).map(|b| read_block(&dir, b));
        let terminal_block = terminal_unspent.as_ref().map(|c| read_block(&dir, c.creation));
        let snapshot = TrustedSnapshot {
            scope: audit.scope(), tip, safe_unspent, terminal_unspent, spent_safe_creation,
        };
        let result = audit.inspect_raw(&snapshot, RawEvidence {
            safe_block: safe_block.as_deref(), terminal_block: terminal_block.as_deref(),
        }).expect("verified native block evidence");
        assert_eq!(result.location, location);
        assert_eq!(result.observed_sats, amount);
        assert!(!result.production_enabled);
        if name == "terminal_holding" {
            let mut damaged = terminal_block.as_ref().unwrap().clone();
            damaged[0] ^= 1;
            assert_eq!(audit.inspect_raw(&snapshot, RawEvidence {
                safe_block: safe_block.as_deref(), terminal_block: Some(&damaged),
            }), Err(AuditError::Observation));
            terminal_evidence = Some((safe_block.unwrap(), terminal_block.unwrap()));
        }
        if name == "reorg_to_reserve" {
            let (old_safe, old_terminal) = terminal_evidence.as_ref().unwrap();
            // A new unresolved observation cannot consume stale evidence.
            assert_eq!(audit.inspect_raw(&snapshot, RawEvidence {
                safe_block: Some(old_safe), terminal_block: Some(old_terminal),
            }), Err(AuditError::Observation));
        }
        println!("native capture {name}: {:?}", result.location);
    }
}
