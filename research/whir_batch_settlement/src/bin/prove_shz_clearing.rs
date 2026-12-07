//! CLI driver proving SatsHedgeZero's 3-party, 3-trade multilateral DLC batch settlement
//! (and optional demo trade batches) using transparent Spartan-WHIR SPARK.
use std::{path::PathBuf, process::ExitCode};

use shz_whir_batch_settlement::{
    build_demo_batch_inputs, build_three_party_clearing_inputs, prove_and_export_spark_with_mode,
};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "three-party".to_owned());
    let out_dir = PathBuf::from(
        args.next()
            .unwrap_or_else(|| "artifacts/three_party_3trades".to_owned()),
    );
    let gc_tuned = args.any(|a| a == "--gc-tuned");

    let inputs = match mode.as_str() {
        "three-party" | "3party" => match build_three_party_clearing_inputs() {
            Ok((_art, inp)) => inp,
            Err(e) => {
                eprintln!("error building 3-party clearing ceremony: {e}");
                return ExitCode::FAILURE;
            }
        },
        "demo-1" => build_demo_batch_inputs(1).expect("demo-1"),
        "demo-2" => build_demo_batch_inputs(2).expect("demo-2"),
        other => {
            eprintln!("unknown mode '{other}'; expected: three-party | demo-1 | demo-2");
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "Proving SatsHedgeZero batch '{}' ({} trades) -> {}",
        inputs.label,
        inputs.transcripts.len(),
        out_dir.display()
    );
    match prove_and_export_spark_with_mode(&inputs, &out_dir, gc_tuned) {
        Ok(meta) => {
            println!("{}", serde_json::to_string_pretty(&meta).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("proving failed: {e}");
            ExitCode::FAILURE
        }
    }
}
