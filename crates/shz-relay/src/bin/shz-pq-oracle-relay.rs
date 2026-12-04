//! Offline assembler and verifier. Pins and checkpoints are operator inputs.

use std::{error::Error, fs::File, io::Read};

use serde::de::DeserializeOwned;
use shz_oracle::pq_quorum::{Certificate, Roster, Statement, verify_attestation};
use shz_relay::pq_public::{Cursor, PublicMark};

fn read<T: DeserializeOwned>(path: &str) -> Result<T, Box<dyn Error>> {
    const MAX_BYTES: u64 = 512 * 1024;
    let mut data = Vec::new();
    File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BYTES {
        return Err("input exceeds size limit".into());
    }
    Ok(serde_json::from_slice(&data)?)
}

fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    match args {
        [cmd, pin, statement, one, two, three, legacy @ ..] if cmd == "assemble" && legacy.len() <= 1 => {
            let roster = Roster::new(read(pin)?)?;
            let statement: Statement = read(statement)?;
            let votes = [read(one)?, read(two)?, read(three)?];
            match statement {
                Statement::Mark { .. } => {
                    let frost = legacy.first().map(|path| read(path)).transpose()?;
                    let mark = PublicMark::assemble(&roster, statement, votes, frost)?;
                    println!("{}", serde_json::to_string(&mark)?);
                }
                _ if legacy.is_empty() => {
                    let event = Certificate::assemble(&roster, statement, votes)?;
                    println!("{}", serde_json::to_string(&event)?);
                }
                _ => return Err("legacy authorization applies to marks".into()),
            }
        }
        [cmd, pin, cert, cursor] if cmd == "verify-mark" => {
            let roster = Roster::new(read(pin)?)?;
            let mark: PublicMark = read(cert)?;
            let mut cursor: Cursor = read(cursor)?;
            cursor.accept(&mark, &roster)?;
            println!("{}", serde_json::to_string(&cursor)?);
        }
        [cmd, announcement_pin, announcement, attestation_pin, attestation, now] if cmd == "verify-attestation" => {
            let outcome = verify_attestation(
                &read(announcement)?, &Roster::new(read(announcement_pin)?)?,
                &read(attestation)?, &Roster::new(read(attestation_pin)?)?, now.parse()?,
            )?;
            println!("{outcome}");
        }
        _ => return Err("usage: assemble PIN STATEMENT VOTE1 VOTE2 VOTE3 [LEGACY] | verify-mark PIN MARK CHECKPOINT | verify-attestation ANNOUNCEMENT_PIN ANNOUNCEMENT ATTESTATION_PIN ATTESTATION NOW_US".into()),
    }
    Ok(())
}

fn main() {
    if let Err(err) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
