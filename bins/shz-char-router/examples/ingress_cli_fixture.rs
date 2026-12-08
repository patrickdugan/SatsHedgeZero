//! Public signed fixtures for the CLI's admission regression.
#![forbid(unsafe_code)]
use serde_json::{Value, json};
use shz_char::Electorate;
use shz_char::ingress::{Gateway, IngressCandidate, IngressPolicy, IngressReceipt, intent_digest};
use shz_dex::OrderSide;
use shz_dex::routing::char::{AuthenticatedCommand, RouterEvent};
use shz_dex::routing::tiered::{ExecutionPolicy, FeedTier, IntentV6};
use shz_dex::routing::{Action, Scope, public};
use shz_dlc::{Bip340Signature, BtcOutPoint};
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    let path = env::args()
        .nth(1)
        .ok_or("usage: ingress_cli_fixture DEMO_CONFIG_JSON")?;
    let config: Value = serde_json::from_slice(&fs::read(path)?)?;
    let scope: Scope = serde_json::from_value(config["router"]["scope"].clone())?;
    let execution: ExecutionPolicy = serde_json::from_value(config["router"]["execution"].clone())?;
    let electorate: Electorate = serde_json::from_value(config["gate"]["electorate"].clone())?;
    let policy = IngressPolicy {
        network: electorate.network(),
        venue: electorate.venue(),
        gateways: vec![
            Gateway {
                key: public(&[31; 32]),
                session: [41; 32],
            },
            Gateway {
                key: public(&[32; 32]),
                session: [42; 32],
            },
        ],
        required_receipts: 2,
        max_clock_skew_us: 1000,
    };
    let mut authenticated = Vec::new();
    let mut candidates = Vec::new();
    for index in 0u64..2 {
        let intent = IntentV6 {
            scope,
            router: 1,
            channel: BtcOutPoint {
                txid: [50; 32],
                vout: 0,
            },
            owner: [0; 32],
            sequence: index + 1,
            expires_us: 5_000_000,
            action: Action::Post,
            side: OrderSide::Long,
            tier: FeedTier::Standard,
            tariff_version: 1,
            entitlement_digest: [0; 32],
            execution_policy: execution.id(),
            quantity: 1000,
            limit_usd: 1000,
            leverage_bps: 10_000,
            max_fee_ppm: 0,
            max_fee_sats: 0,
            max_mark_age_us: 1_000_000,
            early_window_opt_in: false,
            cancel_target: [0; 32],
            signature: Bip340Signature {
                r_x: [0; 32],
                s: [0; 32],
            },
        }
        .signed(&[30; 32])
        .map_err(|error| format!("fixture intent: {error:?}"))?;
        let command = AuthenticatedCommand::new(RouterEvent::Submit {
            intent,
            entitlement: None,
            now: 1_000_001 + index,
        });
        let payload = command
            .ingress_payload()?
            .ok_or("missing fixture payload")?;
        let digest = intent_digest(&payload)?;
        let mut receipts = Vec::new();
        for gateway in 0u8..2 {
            receipts.push(IngressReceipt::sign(
                policy.network,
                policy.venue,
                [41 + gateway; 32],
                index + 1,
                digest,
                900_000 + index * 100 + gateway as u64 * 10,
                5_000_000,
                &[31 + gateway; 32],
            )?);
        }
        candidates.push(IngressCandidate { payload, receipts });
        authenticated.push(command);
    }
    println!(
        "{}",
        serde_json::to_string(&json!({"policy":policy,"candidates":candidates,
        "authenticated_commands":authenticated,"cutoff_us":1_000_000,
        "scope":"Public fixture keys. Trader signatures are valid; their channel has no allocation. Admission must succeed and subsequent business submissions must reject deterministically."}))?
    );
    Ok(())
}
