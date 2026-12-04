//! Offline operator-approved oracle vote workflow.

use std::{error::Error, fs::File, io::Read, path::Path};

use rand_core::OsRng;
use shz_frost_member::pq_member::Journal;
use shz_oracle::pq_quorum::{Roster, Statement};
use shz_pq_signatures::{Algorithm, SigningKey};
use zeroize::Zeroizing;

fn read(path: &str, limit: u64) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("input exceeds size limit".into());
    }
    Ok(data)
}

fn key(algorithm: Algorithm, epoch: u64, path: &str) -> Result<SigningKey, Box<dyn Error>> {
    let size = 3 * algorithm.slh_seed_part_bytes().ok_or("expected SLH-DSA")?;
    let mut seeds = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((size + 1) as u64)
        .read_to_end(&mut seeds)?;
    Ok(SigningKey::restore_slh(algorithm, epoch, &seeds)?)
}

fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    match args {
        [cmd, algorithm, epoch, seeds] if cmd == "public-key" => {
            let algorithm = Algorithm::try_from(u8::from_str_radix(algorithm, 16)?)?;
            let key = key(algorithm, epoch.parse()?, seeds)?;
            println!("{}", hex::encode(key.public_key().encode()));
        }
        [cmd, pin, member, journal] if cmd == "init" => {
            let roster = Roster::new(serde_json::from_slice(&read(pin, 4096)?)?)?;
            Journal::initialize(Path::new(journal), &roster, member.parse()?)?;
        }
        [cmd, pin, member, journal, seeds, statement] if cmd == "vote" => {
            let roster = Roster::new(serde_json::from_slice(&read(pin, 4096)?)?)?;
            let member = member.parse()?;
            let statement: Statement = serde_json::from_slice(&read(statement, 128 * 1024)?)?;
            let key = key(roster.key(member)?.algorithm(), roster.epoch(), seeds)?;
            let mut journal = Journal::open(Path::new(journal), roster.deployment(), member)?;
            let vote = journal.sign_approved(&roster, &statement, &key, &mut OsRng)?;
            println!("{}", serde_json::to_string(&vote)?);
        }
        _ => return Err("usage: public-key ALGORITHM_HEX EPOCH SEEDS | init PIN MEMBER JOURNAL | vote PIN MEMBER JOURNAL SEEDS STATEMENT".into()),
    }
    Ok(())
}

fn main() {
    if let Err(err) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
