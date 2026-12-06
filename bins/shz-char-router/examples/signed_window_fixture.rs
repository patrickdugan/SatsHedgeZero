//! Deterministic trading and gateway signatures for private Char regtest only.
#![forbid(unsafe_code)]

use serde_json::{Value, json};
use shz_char::Electorate;
use shz_char::ingress::{Gateway, IngressCandidate, IngressPolicy, IngressReceipt, intent_digest};
use shz_dex::OrderSide;
use shz_dex::routing::char::{AuthenticatedCommand, LaneRec, RouterEvent};
use shz_dex::routing::durable::Head;
use shz_dex::routing::tiered::{ExecutionPolicy, FeedTier, IntentV6, MarkView};
use shz_dex::routing::{Action, Allocation, Scope, Share, public};
use shz_dlc::{Bip340Signature, BtcOutPoint, bip340_sign, tagged_hash};
use std::{env, error::Error, fs};

const ORACLE: [u8; 32] = [7; 32];
const AUTHORITY: [u8; 32] = [8; 32];
const PRICE: u64 = 100_000;
const START: u64 = 2_000_000;

fn channel(owner: u8) -> BtcOutPoint {
    BtcOutPoint {
        txid: [owner; 32],
        vout: 0,
    }
}

fn mark() -> Result<AuthenticatedCommand, Box<dyn Error>> {
    let now = START - 300_000;
    let price = PRICE * 100_000_000;
    let body = json!({"seq":1,"slot_us":now,"status":"VALID","median_e8":price});
    let digest = tagged_hash(b"SHZ/PUBLIC-RELAY-PACKET/V1", &serde_json::to_vec(&body)?);
    let signature = bip340_sign(&ORACLE, &digest)?;
    Ok(AuthenticatedCommand {
        event: RouterEvent::Mark {
            mark: MarkView {
                packet_digest: digest,
                seq: 1,
                price_e8: Some(price),
                boundary_us: now,
                public_release_us: now,
            },
            now,
        },
        admin_signature: None,
        mark_packet: Some(json!({
            "body":body, "digest":hex::encode(digest), "signature":hex::encode(signature.to_bytes()),
        })),
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().collect();
    if let [_, action, signer, digest] = args.as_slice() {
        if action != "sign" {
            return Err("expected sign SIGNER DIGEST".into());
        }
        let signer: u8 = signer.parse()?;
        if ![30, 31, 60, 61, 70, 71].contains(&signer) {
            return Err("only published private-regtest fixture keys are supported".into());
        }
        let digest: [u8; 32] = hex::decode(digest)?
            .try_into()
            .map_err(|_| "digest length")?;
        println!(
            "{}",
            serde_json::to_string(&bip340_sign(&[signer; 32], &digest)?)?
        );
        return Ok(());
    }
    let [_, config, interval] = args.as_slice() else {
        return Err("usage: signed_window_fixture DEMO_CONFIG_JSON INTERVAL_US".into());
    };
    let interval: u64 = interval.parse()?;
    if ![25_000, 50_000, 100_000, 250_000, 500_000].contains(&interval) {
        return Err("unsupported benchmark interval".into());
    }
    let config: Value = serde_json::from_slice(&fs::read(config)?)?;
    let scope: Scope = serde_json::from_value(config["router"]["scope"].clone())?;
    let execution: ExecutionPolicy = serde_json::from_value(config["router"]["execution"].clone())?;
    let electorate: Electorate = serde_json::from_value(config["gate"]["electorate"].clone())?;
    let policy = IngressPolicy {
        network: electorate.network(),
        venue: electorate.venue(),
        gateways: (41..=42)
            .map(|n| Gateway {
                key: public(&[n; 32]),
                session: [n + 10; 32],
            })
            .collect(),
        required_receipts: 2,
        max_clock_skew_us: 1000,
    };
    let mut allocations = Vec::new();
    let mut lanes = Vec::new();
    for n in [30, 31] {
        allocations.push(
            Allocation::signed(
                scope,
                &[n; 32],
                &AUTHORITY,
                channel(n),
                100_000_000,
                vec![Share {
                    router: 1,
                    sats: 100_000_000,
                }],
            )
            .map_err(|e| format!("allocation: {e:?}"))?,
        );
        lanes.push(LaneRec {
            channel: channel(n),
            peer: public(&[n + 30; 32]),
            monitor: public(&[n + 40; 32]),
            initial: Head {
                revision: 0,
                commitment: 10,
                state: [n + 50; 32],
            },
        });
    }
    let order = |n, sequence, action, side, target| {
        let cancel = action == Action::Cancel;
        IntentV6 {
            scope,
            router: 1,
            channel: channel(n),
            owner: [0; 32],
            sequence,
            expires_us: START + 4_000_000,
            action,
            side,
            tier: FeedTier::Standard,
            tariff_version: 1,
            entitlement_digest: [0; 32],
            execution_policy: execution.id(),
            quantity: if cancel { 0 } else { 1000 },
            limit_usd: if cancel { 0 } else { PRICE },
            leverage_bps: if cancel { 0 } else { 10_000 },
            max_fee_ppm: 0,
            max_fee_sats: 0,
            max_mark_age_us: if cancel { 0 } else { 3_000_000 },
            early_window_opt_in: false,
            cancel_target: target,
            signature: Bip340Signature {
                r_x: [0; 32],
                s: [0; 32],
            },
        }
        .signed(&[n; 32])
        .map_err(|e| format!("intent: {e:?}"))
    };
    let post = |sequence| order(30, sequence, Action::Post, OrderSide::Short, [0; 32]);
    let pending = post(2)?;
    let cancel = order(30, 3, Action::Cancel, OrderSide::Short, pending.id())?;
    let workload = [
        [
            post(1)?,
            order(31, 1, Action::Take, OrderSide::Long, [0; 32])?,
        ],
        [pending, cancel],
    ];
    let mut candidate_sets = Vec::new();
    for (round, orders) in workload.into_iter().enumerate() {
        let cutoff = START + interval * (round as u64 + 1);
        let mut candidates = Vec::new();
        for (index, intent) in orders.into_iter().enumerate() {
            let event = RouterEvent::Submit {
                intent,
                entitlement: None,
                now: cutoff,
            };
            let payload = AuthenticatedCommand::new(event)
                .ingress_payload()?
                .ok_or("payload")?;
            let digest = intent_digest(&payload)?;
            let mut receipts = Vec::new();
            for n in 41u8..=42 {
                receipts.push(IngressReceipt::sign(
                    policy.network,
                    policy.venue,
                    [n + 10; 32],
                    (round * 2 + index + 1) as u64,
                    digest,
                    cutoff - 20 + index as u64,
                    START + 4_000_000,
                    &[n; 32],
                )?);
            }
            candidates.push(IngressCandidate { payload, receipts });
        }
        candidate_sets.push(json!({ "cutoff_us":cutoff, "candidates":candidates }));
    }
    println!(
        "{}",
        json!({
            "allocations": allocations, "lanes": lanes, "policy": policy,
            "mark": mark()?.command(START - 300_000)?, "windows": candidate_sets,
        })
    );
    Ok(())
}
