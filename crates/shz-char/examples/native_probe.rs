//! Source-pinned private-regtest qualification, with five local test keys.
//! This publishes a synthetic command commitment and records actual native RPC
//! evidence. Router replay and venue execution are tested by shz-tiered-router.
use serde_json::{json, Value};
use shz_char::{
    native::{parse_hash, CookieRpcTransport, NativeCharBackend, NativeResult, RpcTransport},
    verify_certificate, ApplicationVote, Certificate, Command, CommandBatch, Electorate,
    JournalCheckpoint, Proposal, ProposalContext, StakeMember, ZERO,
};
use shz_dlc::pubkey_x_from_secret;
use std::{
    env, fs,
    net::SocketAddr,
    thread,
    time::{Duration, Instant},
};

struct RecordingTransport {
    rpc: CookieRpcTransport,
    calls: Vec<Value>,
}
impl RpcTransport for RecordingTransport {
    fn call(&mut self, method: &str, params: Value) -> NativeResult<Value> {
        let result = self.rpc.call(method, params.clone()).inspect_err(|_| {
            eprintln!("native qualification RPC failed: {method}");
        })?;
        self.calls
            .push(json!({"method":method,"params":params,"result":result.clone()}));
        Ok(result)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 5 {
        return Err("usage: native_probe LOOPBACK_RPC COOKIE DOMAIN_HEX ANCHORS_JSON".into());
    }
    let address: SocketAddr = args[1].parse()?;
    let transport = RecordingTransport {
        rpc: CookieRpcTransport::new(address, &args[2], Duration::from_secs(60))?,
        calls: Vec::new(),
    };
    let mut backend = NativeCharBackend::new(transport, hex::decode(&args[3])?)?;
    let anchors: Vec<String> = serde_json::from_slice(&fs::read(&args[4])?)?;
    if anchors.len() != 5 {
        return Err("qualification requires five distinct anchors".into());
    }
    let network = backend.check_regtest()?;
    let anchor = backend.current_anchor()?;
    let members: Vec<_> = anchors
        .iter()
        .enumerate()
        .map(|(index, value)| {
            Ok(StakeMember {
                anchor: parse_hash(value)?,
                operator: pubkey_x_from_secret(&[index as u8 + 1; 32]).map_err(|_| "test key")?,
                weight: 10_000_000,
            })
        })
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    let electorate = Electorate::new(network, [8; 32], backend.domain().hash, anchor, members)?;
    backend.verify_electorate(&electorate)?;
    let info = backend.get_domain_info()?;
    let ballot = info["next_ballot"].as_u64().ok_or("missing next ballot")?;
    if ballot != 0 {
        return Err("qualification requires a fresh domain".into());
    }
    let commands = CommandBatch::new(vec![Command {
        kind: 1,
        logical_time_us: 110,
        payload: b"SHZ-CHAR-01 native qualification command".to_vec(),
    }])?;
    let proposal = Proposal::new(
        ProposalContext {
            network,
            venue: electorate.venue(),
            domain: electorate.domain(),
            ballot,
            snapshot: electorate.id(),
            anchor,
            parent: ZERO,
            config: [9; 32],
            execution_policy: [10; 32],
            tariff: [11; 32],
        },
        &commands,
        (100, 200),
        [12; 32],
        [13; 32],
        JournalCheckpoint {
            records: 0,
            digest: [12; 32],
        },
        JournalCheckpoint {
            records: 1,
            digest: [13; 32],
        },
    )?;
    if !backend.publish_expected(ballot, proposal.digest()?)? {
        return Err("native vote not staged".into());
    }
    backend.request_attestation()?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let observation = loop {
        if let Some(value) = backend.observe_decision(&proposal, 1)? {
            break value;
        }
        if Instant::now() >= deadline {
            return Err("native decision timeout".into());
        }
        thread::sleep(Duration::from_millis(100));
    };
    let votes = anchors
        .iter()
        .enumerate()
        .map(|(index, anchor)| {
            Ok(ApplicationVote::sign(
                parse_hash(anchor)?,
                &proposal,
                &[index as u8 + 1; 32],
            )?)
        })
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    let certificate = Certificate::new(proposal.digest()?, votes);
    verify_certificate(&proposal, &certificate, &electorate)?;
    backend.check_anchors(&[anchor])?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "qualified":true,
            "scope":"single private regtest node, five local anchors, synthetic command, local application test keys",
            "native_signature_verifier":"connected Char node PureSign validation",
            "rust_checks":"source-pinned bytes, hashes, context, active stake, unique anchors, strict quorum, application certificate",
            "router_replay_exercised":false,
            "electorate":electorate,"proposal":proposal,"commands":commands,
            "certificate":certificate,"observation":observation,
            "rpc_evidence":backend.into_transport().calls,
        }))?
    );
    Ok(())
}
