//! Inspect public descriptor files and create unsigned reserve migration plans.

use std::{error::Error, io::Read};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use shz_utxoref::{
    reserve::{Utxo, inventory, plan_migration},
    settlement::{Descriptor, Path},
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrationRequest {
    source: Utxo,
    destination: Descriptor,
    path: Path,
    sat_per_kvb: u64,
    max_fee_sats: u64,
}

fn request<T: DeserializeOwned>() -> Result<T, Box<dyn Error>> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    let mut input = Vec::new();
    std::io::stdin().take(LIMIT + 1).read_to_end(&mut input)?;
    if input.len() as u64 > LIMIT {
        return Err("reserve request exceeds the input limit".into());
    }
    Ok(serde_json::from_slice(&input)?)
}

fn run(cmd: &str) -> Result<Value, Box<dyn Error>> {
    match cmd {
        "describe" => {
            let descriptor: Descriptor = request()?;
            let compiled = descriptor.compile()?;
            let paths = [Path::Primary, Path::Recovery].map(|role| {
                let path = compiled.path(role);
                json!({
                    "role": role,
                    "script": hex::encode(&path.script),
                    "control_block": path.control_block.as_deref().map(hex::encode),
                    "recovery_csv_blocks": path.csv_blocks, "sequence": path.sequence(),
                    "max_witness_bytes": path.max_witness_bytes(),
                })
            });
            Ok(json!({
                "funding_script_pubkey": compiled.funding_script().ok().map(hex::encode),
                "experimental_merkle_root": compiled.experimental_merkle_root().map(hex::encode),
                "paths": paths,
            }))
        }
        "inventory" => {
            let source: Vec<Utxo> = request()?;
            Ok(serde_json::to_value(inventory(&source)?)?)
        }
        "plan" => {
            let args: MigrationRequest = request()?;
            let (plan, _) = plan_migration(
                &args.source,
                args.path,
                &args.destination,
                args.sat_per_kvb,
                args.max_fee_sats,
            )?;
            Ok(serde_json::to_value(plan)?)
        }
        _ => Err("usage: shz-reserve describe|inventory|plan < request.json".into()),
    }
}

fn main() {
    let result = run(&std::env::args().nth(1).unwrap_or_default());
    match result {
        Ok(value) => println!("{value}"),
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
