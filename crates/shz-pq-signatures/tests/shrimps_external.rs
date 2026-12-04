#![cfg(feature = "shrimps-external")]

use rand_core::OsRng;
use serde_json::json;
use shz_pq_signatures::{
    Action, Algorithm, Envelope, Error, Intent, Policy, PublicKey, Signature, SigningKey,
};
use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

struct Fixture {
    child: Child,
    directory: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn verify(binary: &Path, public: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let mut child = Command::new(binary)
        .arg("verify")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Error::UnsupportedAlgorithm)?;
    let request = json!({
        "public_key": encode(public), "message": encode(message), "signature": encode(signature),
    });
    serde_json::to_writer(child.stdin.take().ok_or(Error::Malformed)?, &request)
        .map_err(|_| Error::BadSignature)?;
    let output = child.wait_with_output().map_err(|_| Error::BadSignature)?;
    if output.status.success() && matches!(serde_json::from_slice::<bool>(&output.stdout), Ok(true))
    {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

#[test]
#[ignore = "requires the pinned Go shrimps-probe binary in SHZ_SHRIMPS_PROBE"]
fn go_devices_authorize_rust_hybrid_policy() {
    let binary =
        PathBuf::from(std::env::var_os("SHZ_SHRIMPS_PROBE").expect("pinned probe executable"));
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "shz-shrimps-cross-{}-{since_epoch}",
        std::process::id()
    ));
    let child = Command::new(&binary)
        .arg("fixture")
        .arg(&directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut fixture = Fixture { child, directory };
    let mut out = BufReader::new(fixture.child.stdout.take().unwrap());
    let mut input = fixture.child.stdin.take().unwrap();
    let mut line = String::new();
    assert_ne!(out.read_line(&mut line).unwrap(), 0);
    let public = decode(&serde_json::from_str::<String>(&line).unwrap());
    let key = PublicKey::new(Algorithm::ShrimpsHashsig, 4, &public).unwrap();
    assert_eq!(PublicKey::decode(&key.encode()).unwrap(), key);
    let classic = SigningKey::generate(Algorithm::Bip340, 4, &mut OsRng).unwrap();
    let policy = Policy::all(4, vec![key.clone(), classic.public_key().clone()]).unwrap();
    let external =
        |key: &[u8; 32], message: &[u8], signature: &[u8]| verify(&binary, key, message, signature);
    for (revision, (device, size)) in [(0, 2564), (1, 2564), (0, 4052)].into_iter().enumerate() {
        let intent = Intent {
            deployment: [1; 32],
            principal: [2; 32],
            request_id: [revision as u8; 32],
            action: Action::ChannelAcknowledgement,
            payload: b"synthetic channel update",
        };
        let msg = policy.shrimps_signing_message(&key, &intent).unwrap();
        let request = json!({"device": device, "message": encode(&msg)});
        writeln!(input, "{request}").unwrap();
        input.flush().unwrap();
        line.clear();
        assert_ne!(out.read_line(&mut line).unwrap(), 0);
        let signature = decode(&serde_json::from_str::<String>(&line).unwrap());
        assert_eq!(signature.len(), size);
        assert!(matches!(
            Signature::from_shrimps(&key, &signature[..size - 1]),
            Err(Error::Malformed)
        ));
        let signature = Signature::from_shrimps(&key, &signature).unwrap();
        let bip = classic.sign(&policy, &intent, &mut OsRng).unwrap();
        let wire = Envelope::assemble(4, vec![signature.clone(), bip])
            .unwrap()
            .encode();
        let envelope = Envelope::decode(&wire).unwrap();
        assert_eq!(
            policy.verify(&intent, &envelope),
            Err(Error::UnsupportedAlgorithm)
        );
        assert!(
            policy
                .verify_with_shrimps(&intent, &envelope, external)
                .is_ok()
        );
        let stripped = Envelope::assemble(4, vec![signature.clone()]).unwrap();
        assert_eq!(
            policy.verify_with_shrimps(&intent, &stripped, external),
            Err(Error::Policy)
        );
        assert!(Envelope::decode(&wire[..wire.len() - 1]).is_err());
        if revision == 0 {
            let other_intent = Intent {
                action: Action::BatchApproval,
                ..intent
            };
            let other_bip = classic.sign(&policy, &other_intent, &mut OsRng).unwrap();
            let transplanted = Envelope::assemble(4, vec![other_bip, signature]).unwrap();
            assert_eq!(
                policy.verify_with_shrimps(&other_intent, &transplanted, external),
                Err(Error::BadSignature)
            );
            let mismatched_epoch =
                PublicKey::new(Algorithm::ShrimpsHashsig, 5, key.as_bytes()).unwrap();
            assert_eq!(
                policy.shrimps_signing_message(&mismatched_epoch, &intent),
                Err(Error::Epoch)
            );
        }
    }
    drop(input);
    assert!(fixture.child.wait().unwrap().success());
}
