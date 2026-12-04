//! Read a bounded public inventory JSON file. Demo rows are synthetic public fixtures.
use shz_utxoref::pq::{KeyDisclosure, PublicUtxo, inventory, p2wsh_sorted_2of2};
use std::{error::Error, io::Read};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() > 1 {
        return Err("usage: pq_inventory [public-utxos.json]".into());
    }
    let (source, rows) = if let Some(path) = args.first() {
        let mut data = Vec::new();
        std::fs::File::open(path)?
            .take(2_097_153)
            .read_to_end(&mut data)?;
        if data.len() > 2_097_152 {
            return Err("inventory exceeds 2 MiB".into());
        }
        (
            "operator-supplied-public-inventory",
            serde_json::from_slice::<Vec<PublicUtxo>>(&data)?,
        )
    } else {
        let a = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")?;
        let b = hex::decode("02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")?;
        let p2wsh = p2wsh_sorted_2of2(&a, &b)?;
        let mut tr = vec![0x51, 0x20];
        tr.extend_from_slice(&a[1..]);
        let base = PublicUtxo {
            txid: [7; 32],
            vout: 0,
            value_sats: 10_000,
            script_pubkey: tr,
            known_spend_or_script_reveal: false,
            offchain_key_disclosure: KeyDisclosure::Unknown,
        };
        (
            "synthetic-public-test-fixtures",
            vec![
                base.clone(),
                PublicUtxo {
                    vout: 1,
                    script_pubkey: p2wsh.script_pubkey,
                    ..base
                },
            ],
        )
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema":"shz-pq-exposure/v1","source":source,"inventory":inventory(&rows)?,
            "transactions_created":false,"wallet_secrets_read":false
        }))?
    );
    Ok(())
}
