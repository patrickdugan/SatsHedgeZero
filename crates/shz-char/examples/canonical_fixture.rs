//! Generates the public interoperability vector. Every key below is a disclosed
//! deterministic fixture and must never be used for funded signing.
use shz_char::{
    ApplicationVote, BitcoinAnchor, Certificate, Command, CommandBatch, Electorate,
    JournalCheckpoint, Proposal, ProposalContext, StakeMember, ZERO,
};
use shz_dlc::pubkey_x_from_secret;

fn main() {
    let electorate = Electorate::new(
        [1; 32],
        [2; 32],
        [3; 32],
        BitcoinAnchor {
            height: 100,
            block_hash: [4; 32],
        },
        (1..=5u8)
            .map(|i| StakeMember {
                anchor: [i; 32],
                operator: pubkey_x_from_secret(&[i; 32]).unwrap(),
                weight: 1,
            })
            .collect(),
    )
    .unwrap();
    let context = ProposalContext {
        network: electorate.network(),
        venue: electorate.venue(),
        domain: electorate.domain(),
        ballot: 0,
        snapshot: electorate.id(),
        anchor: electorate.anchor(),
        parent: ZERO,
        config: [5; 32],
        execution_policy: [6; 32],
        tariff: [7; 32],
    };
    let batch = CommandBatch::new(vec![
        Command {
            kind: 1,
            logical_time_us: 110,
            payload: b"first".to_vec(),
        },
        Command {
            kind: 2,
            logical_time_us: 120,
            payload: b"second".to_vec(),
        },
    ])
    .unwrap();
    let proposal = Proposal::new(
        context,
        &batch,
        (100, 200),
        [8; 32],
        [9; 32],
        JournalCheckpoint {
            records: 1,
            digest: [8; 32],
        },
        JournalCheckpoint {
            records: 3,
            digest: [9; 32],
        },
    )
    .unwrap();
    let certificate = Certificate::new(
        proposal.digest().unwrap(),
        (1..=4u8)
            .map(|i| ApplicationVote::sign([i; 32], &proposal, &[i; 32]).unwrap())
            .collect(),
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema":"shz-char-canonical-v1",
            "provenance":"Public deterministic test keys. No live signing or Bitcoin funds.",
            "electorate":electorate,"proposal":proposal,"batch":batch,"certificate":certificate,
            "encoding":{
                "electorate_hex":hex::encode(electorate.canonical_bytes().unwrap()),
                "batch_hex":hex::encode(batch.canonical_bytes().unwrap()),
                "proposal_hex":hex::encode(proposal.canonical_bytes().unwrap()),
            },
            "hashes":{
                "electorate":hex::encode(electorate.id()),
                "commands_root":hex::encode(batch.root().unwrap()),
                "availability_root":hex::encode(batch.availability_root().unwrap()),
                "proposal":hex::encode(proposal.digest().unwrap()),
                "certificate":hex::encode(certificate.digest().unwrap()),
            }
        }))
        .unwrap()
    );
}
