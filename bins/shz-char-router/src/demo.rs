//! Public, deterministic keys for isolated CLI exercises. Enabled only by the
//! explicit mock-regtest feature. These identities have no bonded BTC backing.

use super::*;
use shz_char::native::{NativeDomain, REGTEST_GENESIS, parse_hash};
use shz_char::{BitcoinAnchor, Electorate, StakeMember};
use shz_dex::routing::char::RouterEvent;
use shz_dex::routing::tiered::{Arm, ExecutionPolicy};
use shz_dex::routing::{Policy, public};
use shz_dlc::tagged_hash;
use std::fs::OpenOptions;

fn write_new(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path).map_err(|_| "cannot create demo file")?;
    file.write_all(bytes)
        .map_err(|_| "cannot write demo file")?;
    file.sync_all().map_err(|_| "cannot persist demo file")?;
    Ok(())
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|_| "cannot encode demo JSON")?;
    bytes.push(b'\n');
    write_new(path, &bytes, false)
}

pub fn write(target: &Path) -> Result<()> {
    fs::create_dir(target).map_err(|_| "demo directory must be new and its parent must exist")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(target, fs::Permissions::from_mode(0o700))
            .map_err(|_| "cannot protect demo directory")?;
    }
    fs::create_dir(target.join("keys")).map_err(|_| "cannot create demo key directory")?;
    let network = parse_hash(REGTEST_GENESIS).map_err(|e| e.to_string())?;
    let domain =
        NativeDomain::new(b"lightninger-char-private-v1".to_vec()).map_err(|e| e.to_string())?;
    let scope = Policy {
        network,
        epoch: 1,
        relay_keys: [public(&[4; 32]), public(&[5; 32])],
    }
    .scope();
    let venue = tagged_hash(b"SHZ/CHAR/DEMO/V1", b"public-keys-private-regtest");
    let members: Vec<_> = (0u8..5)
        .map(|i| StakeMember {
            anchor: [i + 1; 32],
            operator: public(&[20 + i; 32]),
            weight: 1,
        })
        .collect();
    let electorate = Electorate::new(
        network,
        venue,
        domain.hash,
        BitcoinAnchor {
            height: 100,
            block_hash: [2; 32],
        },
        members.clone(),
    )
    .map_err(|e| e.to_string())?;
    let config = Config {
        version: 1,
        registry: RegistryConfig {
            authority: public(&[8; 32]),
            allocations: vec![],
        },
        router: RouterConfig {
            scope,
            router: 1,
            entitlement_key: public(&[9; 32]),
            tariff: TariffSchedule::default_candidate(),
            execution: ExecutionPolicy::defaults(Arm::FeedOnly),
            revenue: RevenuePolicy::default(),
        },
        lanes: vec![],
        fee_recipients: RecipientsConfig {
            oracle: public(&[10; 32]),
            router: public(&[11; 32]),
        },
        gate: GateConfig {
            electorate,
            mode: EvidenceMode::MockRegtest,
            first_ballot: 1,
            oracle_key: public(&[7; 32]),
            min_confirmations: 1,
            max_clock_step_us: 60_000_000,
            ingress_policy: None,
            certified_window: None,
        },
        native: None,
        signer: None,
        archive: None,
    };
    write_json(&target.join("config.json"), &config)?;
    for (i, member) in members.iter().enumerate() {
        let mut signer_config = config.clone();
        signer_config.signer = Some(SignerConfig {
            identity: SignerIdentity {
                network,
                venue,
                domain: domain.hash,
                namespace: tagged_hash(b"SHZ/CHAR/DEMO-SIGNER/V1", b"public-keys"),
                operator_anchor: member.anchor,
                operator_key: member.operator,
            },
            secret_file: format!("keys/operator-{i}.hex").into(),
            journal: format!("signer-{i}.wal").into(),
            minimum_tip_file: None,
        });
        write_json(&target.join(format!("signer-{i}.json")), &signer_config)?;
        write_new(
            &target.join(format!("keys/operator-{i}.hex")),
            format!("{}\n", hex::encode([20 + i as u8; 32])).as_bytes(),
            true,
        )?;
    }
    let command =
        AuthenticatedCommand::new(RouterEvent::Process { now: 1_000_000 }).command(1_000_000)?;
    let batch = CommandBatch::new(vec![command]).map_err(|e| e.to_string())?;
    write_json(&target.join("commands.json"), &batch)?;
    write_json(
        &target.join("manifest.json"),
        &json!({
            "schema":"shz-char-cli-demo/v1","public_demo_keys":true,"bonded_btc":false,
            "network":"private-regtest-model","coordinator":"config.json","signers":5,
            "commands":"commands.json","initial_window_us":[1_000_000,1_100_000],
            "scope":"Five local application signers; native Char and matching/settlement are exercised separately."
        }),
    )?;
    Ok(())
}
