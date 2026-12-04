//! Read-only, same-block NEAR RPC observations for the sandbox-qualified oracle escrow.
//! Finality and execution are trusted to the pinned RPC service.

use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use thiserror::Error;

use crate::pq_quorum::{Hash, Roster, RosterConfig};

const MAX_REPLY: u64 = 256 * 1024;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid NEAR bond pin")]
    Pin,
    #[error("NEAR RPC transport failed")]
    Transport,
    #[error("NEAR RPC response is malformed or contains an error")]
    Response,
    #[error("NEAR finalized block is stale or does not match the checkpoint")]
    Finality,
    #[error("NEAR views do not refer to the same finalized block")]
    Block,
    #[error("NEAR escrow code hash or deployment differs from the operator pin")]
    Contract,
    #[error("NEAR escrow roster is malformed or underbonded")]
    Roster,
    #[error("NEAR escrow has no active bonded roster")]
    NoActiveRoster,
    #[error("oracle roster member has no active bond")]
    NoBond,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRef {
    pub height: u64,
    pub hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub rpc_url: String,
    pub account: String,
    /// SHA-256 of the separately qualified WASM, using NEAR's Base58 encoding.
    pub code_hash: String,
    pub deployment: Hash,
    pub minimum_block: BlockRef,
    pub max_final_age_us: u64,
    pub minimum_bond_yocto: String,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RosterSeal {
    pub epoch: u64,
    pub fingerprint: String,
    pub bonded: [bool; 5],
}

pub struct BondedRoster {
    roster: Roster,
    seal: RosterSeal,
}

impl BondedRoster {
    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    pub fn seal(&self) -> &RosterSeal {
        &self.seal
    }

    pub fn require_bond(&self, member: u8) -> Result<(), Error> {
        match member
            .checked_sub(1)
            .and_then(|slot| self.seal.bonded.get(usize::from(slot)))
        {
            Some(true) => Ok(()),
            _ => Err(Error::NoBond),
        }
    }
}

pub struct Observation {
    pub block: BlockRef,
    pub active: Option<BondedRoster>,
    finalized_us: u64,
}

fn base58(value: &str) -> bool {
    (32..=44).contains(&value.len()) && value.bytes().all(|b| {
        matches!(b, b'1'..=b'9'|b'A'..=b'H'|b'J'..=b'N'|b'P'..=b'Z'|b'a'..=b'k'|b'm'..=b'z')
    })
}

fn account_id(value: &str) -> bool {
    if !(2..=64).contains(&value.len()) {
        return false;
    }
    let mut separator = true;
    for byte in value.bytes() {
        match byte {
            b'a'..=b'z' | b'0'..=b'9' => separator = false,
            b'.' | b'-' | b'_' if !separator => separator = true,
            _ => return false,
        }
    }
    !separator
}

fn transport_protocol(url: &str) -> Result<&'static str, Error> {
    let (scheme, rest) = url.split_once("://").ok_or(Error::Pin)?;
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty()
        || url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || url.contains(['@', '?', '#', '\\'])
    {
        return Err(Error::Pin);
    }
    match scheme {
        "https" => Ok("=https"),
        "http"
            if authority
                .strip_prefix("127.0.0.1:")
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n != 0)) =>
        {
            Ok("=http")
        }
        _ => Err(Error::Pin),
    }
}

fn number<T: std::str::FromStr>(value: &str) -> Result<T, Error> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Response);
    }
    value.parse().map_err(|_| Error::Response)
}

pub fn unix_time_us() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_micros()).ok())
        .ok_or(Error::Finality)
}

impl Pin {
    pub fn validate(&self) -> Result<(), Error> {
        transport_protocol(&self.rpc_url)?;
        if !account_id(&self.account)
            || self.deployment == [0; 32]
            || !base58(&self.code_hash)
            || self.code_hash.bytes().all(|b| b == b'1')
            || self.minimum_block.height == 0
            || !base58(&self.minimum_block.hash)
            || self.max_final_age_us == 0
            || !number::<u128>(&self.minimum_bond_yocto).is_ok_and(|amount| amount >= 2)
        {
            return Err(Error::Pin);
        }
        Ok(())
    }

    pub fn observe(&self) -> Result<Observation, Error> {
        let observation_time = unix_time_us()?;
        let observation = self.observe_with(observation_time, |method, params| {
            rpc(&self.rpc_url, method, params)
        })?;
        check_time(
            unix_time_us()?,
            observation.finalized_us,
            self.max_final_age_us,
        )?;
        Ok(observation)
    }

    fn observe_with(
        &self,
        now_us: u64,
        mut request: impl FnMut(&str, Value) -> Result<Value, Error>,
    ) -> Result<Observation, Error> {
        self.validate()?;
        let result = request("block", json!({"finality": "final"}))?;
        let header: Header = parse(result.get("header").cloned().ok_or(Error::Response)?)?;
        let block = BlockRef {
            height: header.height,
            hash: header.hash,
        };
        let timestamp_us = number::<u64>(&header.timestamp_nanosec)? / 1_000;
        check_time(now_us, timestamp_us, self.max_final_age_us)?;
        if !base58(&block.hash)
            || block.height < self.minimum_block.height
            || (block.height == self.minimum_block.height && block.hash != self.minimum_block.hash)
        {
            return Err(Error::Finality);
        }

        let account = request(
            "query",
            json!({
                "request_type": "view_account", "account_id": self.account, "block_id": block.hash
            }),
        )?;
        same_block(&account, &block)?;
        if account["code_hash"].as_str() != Some(self.code_hash.as_str()) {
            return Err(Error::Contract);
        }
        let mut view = |method: &str, args: Value| -> Result<Value, Error> {
            let reply = request(
                "query",
                json!({
                    "request_type": "call_function", "account_id": self.account, "block_id": block.hash,
                    "method_name": method, "args_base64": STANDARD.encode(serde_json::to_vec(&args).map_err(|_| Error::Response)?)
                }),
            )?;
            same_block(&reply, &block)?;
            let result: Vec<u8> = parse(reply.get("result").cloned().ok_or(Error::Response)?)?;
            serde_json::from_slice(&result).map_err(|_| Error::Response)
        };
        let settings: Settings = parse(view("settings", json!({}))?)?;
        if settings.deployment != self.deployment {
            return Err(Error::Contract);
        }
        let bond = number::<u128>(&settings.bond)?;
        if bond < number::<u128>(&self.minimum_bond_yocto)? {
            return Err(Error::Roster);
        }
        let active = if settings.active.is_null() {
            None
        } else {
            let epoch = settings.active.as_str().ok_or(Error::Response)?;
            let state: EscrowRoster = parse(view("roster", json!({"epoch": epoch}))?)?;
            Some(state.validate(self.deployment, number(epoch)?, block.height, bond)?)
        };
        Ok(Observation {
            block,
            active,
            finalized_us: timestamp_us,
        })
    }
}

fn parse<T: DeserializeOwned>(value: Value) -> Result<T, Error> {
    serde_json::from_value(value).map_err(|_| Error::Response)
}

fn check_time(now: u64, observed: u64, max_age: u64) -> Result<(), Error> {
    if observed == 0 || now.checked_sub(observed).is_none_or(|age| age > max_age) {
        return Err(Error::Finality);
    }
    Ok(())
}

fn same_block(value: &Value, block: &BlockRef) -> Result<(), Error> {
    if value.get("error").is_some() {
        return Err(Error::Response);
    }
    if value["block_hash"].as_str() != Some(block.hash.as_str())
        || value["block_height"].as_u64() != Some(block.height)
    {
        return Err(Error::Block);
    }
    Ok(())
}

#[derive(Deserialize)]
struct Header {
    height: u64,
    hash: String,
    timestamp_nanosec: String,
}

#[derive(Deserialize)]
struct Settings {
    deployment: Hash,
    bond: String,
    active: Value,
}

#[derive(Deserialize)]
struct EscrowRoster {
    config: RosterConfig,
    fingerprint: String,
    heights: Heights,
    slots: [Slot; 5],
}

#[derive(Deserialize)]
struct Heights {
    phase: String,
    sign_until: String,
    challenge_until: String,
}

#[derive(Deserialize)]
struct Slot {
    account: String,
    revoked: bool,
    deposit: Deposit,
    slash: Value,
}

#[derive(Deserialize)]
struct Deposit {
    amount: String,
    pending: bool,
}

impl EscrowRoster {
    fn validate(
        self,
        deployment: Hash,
        epoch: u64,
        height: u64,
        bond: u128,
    ) -> Result<BondedRoster, Error> {
        let sign_until = number::<u64>(&self.heights.sign_until)?;
        if self.config.deployment != deployment
            || self.config.epoch != epoch
            || self.heights.phase != "active"
            || sign_until <= height
            || number::<u64>(&self.heights.challenge_until)? <= sign_until
        {
            return Err(Error::Roster);
        }
        let revoked = self.config.revoked;
        let roster = Roster::new(self.config).map_err(|_| Error::Roster)?;
        if self.fingerprint != hex::encode(roster.id()) {
            return Err(Error::Roster);
        }
        let mut bonded = [false; 5];
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.revoked != revoked[i]
                || !account_id(&slot.account)
                || self.slots[..i]
                    .iter()
                    .any(|prior| prior.account == slot.account)
            {
                return Err(Error::Roster);
            }
            let amount = number::<u128>(&slot.deposit.amount)?;
            if slot.deposit.pending
                || amount
                    != if slot.revoked || !slot.slash.is_null() {
                        0
                    } else {
                        bond
                    }
            {
                return Err(Error::Roster);
            }
            bonded[i] = amount == bond;
        }
        Ok(BondedRoster {
            roster,
            seal: RosterSeal {
                epoch,
                fingerprint: self.fingerprint,
                bonded,
            },
        })
    }
}

fn rpc(url: &str, method: &str, params: Value) -> Result<Value, Error> {
    let protocol = transport_protocol(url)?;
    let mut command = Command::new(if cfg!(windows) { "curl.exe" } else { "curl" });
    command.args([
        "--disable",
        "--silent",
        "--fail",
        "--globoff",
        "--connect-timeout",
        "3",
        "--max-time",
        "5",
        "--proto",
        protocol,
        "--header",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
        "--url",
        url,
    ]);
    if protocol == "=http" {
        command.args(["--noproxy", "*"]);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Transport)?;
    let result = (|| {
        let mut input = child.stdin.take().ok_or(Error::Transport)?;
        input
            .write_all(
                &serde_json::to_vec(
                    &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
                )
                .map_err(|_| Error::Response)?,
            )
            .map_err(|_| Error::Transport)?;
        drop(input);
        let mut body = Vec::new();
        child
            .stdout
            .take()
            .ok_or(Error::Transport)?
            .take(MAX_REPLY + 1)
            .read_to_end(&mut body)
            .map_err(|_| Error::Transport)?;
        if body.len() as u64 > MAX_REPLY {
            return Err(Error::Response);
        }
        Ok(body)
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| Error::Transport)?;
    let body = result?;
    if !status.success() {
        return Err(Error::Transport);
    }
    let mut response: Value = serde_json::from_slice(&body).map_err(|_| Error::Response)?;
    if response["jsonrpc"] != "2.0"
        || response["id"].as_u64() != Some(1)
        || response.get("error").is_some()
    {
        return Err(Error::Response);
    }
    response
        .as_object_mut()
        .and_then(|o| o.remove("result"))
        .ok_or(Error::Response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_quorum::MarkMode;
    use shz_pq_signatures::{Algorithm, SigningKey};

    fn pin() -> Pin {
        Pin {
            rpc_url: "http://127.0.0.1:3030".into(),
            account: "sandbox".into(),
            code_hash: "B".repeat(43),
            deployment: [6; 32],
            minimum_block: BlockRef {
                height: 50,
                hash: "A".repeat(43),
            },
            max_final_age_us: 50,
            minimum_bond_yocto: "100".into(),
        }
    }

    fn config(deployment: Hash) -> RosterConfig {
        let members = std::array::from_fn(|i| {
            let key = SigningKey::restore_slh(Algorithm::SlhDsaShake128f, 7, &[10 + i as u8; 48])
                .unwrap();
            hex::encode(key.public_key().encode())
        });
        RosterConfig {
            deployment,
            epoch: 7,
            members,
            revoked: [false, false, false, false, true],
            mark_mode: MarkMode::Pq,
        }
    }

    #[test]
    fn reads_one_finalized_block_and_excludes_slashed_and_revoked_members() {
        let pin = pin();
        let roster_config = config(pin.deployment);
        let fingerprint = hex::encode(Roster::new(roster_config.clone()).unwrap().id());
        let slots: Vec<_> = (0..5).map(|slot| json!({
            "account": format!("member-{slot}.sandbox"),
            "revoked": slot == 4,
            "deposit": {"amount": if slot == 0 || slot == 4 { "0" } else { "100" }, "pending": false},
            "slash": (slot == 0).then(|| json!({"evidence": "example"}))
        })).collect();
        let mut views = 0;
        let observation = pin.observe_with(1020, |method, query| {
            if method == "block" {
                assert_eq!(query["finality"], "final");
                return Ok(json!({"header": {
                    "height": 50, "hash": pin.minimum_block.hash, "timestamp_nanosec": "1000000",
                    "prev_hash": "irrelevant"
                }}));
            }
            assert_eq!(method, "query");
            assert_eq!(query["account_id"], pin.account);
            assert_eq!(query["block_id"], pin.minimum_block.hash);
            views += 1;
            match query["request_type"].as_str().unwrap() {
                "view_account" => Ok(json!({
                    "block_height": 50, "block_hash": pin.minimum_block.hash, "code_hash": pin.code_hash
                })),
                "call_function" => {
                    let bytes = STANDARD.decode(query["args_base64"].as_str().unwrap()).unwrap();
                    let args: Value = serde_json::from_slice(&bytes).unwrap();
                    let result = match query["method_name"].as_str().unwrap() {
                        "settings" => {
                            assert_eq!(args, json!({}));
                            json!({"deployment": pin.deployment, "bond": "100", "active": "7"})
                        }
                        "roster" => {
                            assert_eq!(args, json!({"epoch": "7"}));
                            json!({"config": roster_config, "fingerprint": fingerprint, "slots": slots,
                                   "heights": {"phase": "active", "sign_until": "110", "challenge_until": "160"}})
                        }
                        _ => unreachable!(),
                    };
                    Ok(json!({"block_height": 50, "block_hash": pin.minimum_block.hash,
                              "result": serde_json::to_vec(&result).unwrap()}))
                }
                _ => unreachable!(),
            }
        }).unwrap();
        assert_eq!(views, 3);
        assert_eq!(observation.block, pin.minimum_block);
        let active = observation.active.unwrap();
        assert_eq!(active.seal.bonded, [false, true, true, true, false]);
        assert!(matches!(active.require_bond(1), Err(Error::NoBond)));
        assert!(active.require_bond(2).is_ok());
        assert!(matches!(active.require_bond(5), Err(Error::NoBond)));
    }

    #[test]
    fn rejects_stale_heads_mixed_views_and_code_substitution() {
        let pin = pin();
        let header = json!({"header": {
            "height": 50, "hash": pin.minimum_block.hash, "timestamp_nanosec": "1000000"
        }});
        assert!(matches!(
            pin.observe_with(1051, |_, _| Ok(header.clone())),
            Err(Error::Finality)
        ));
        assert!(matches!(
            pin.observe_with(999, |_, _| Ok(header.clone())),
            Err(Error::Finality)
        ));
        assert!(matches!(pin.observe_with(1000, |method, _| {
            if method == "block" { return Ok(header.clone()); }
            Ok(json!({"block_height": 51, "block_hash": pin.minimum_block.hash, "code_hash": pin.code_hash}))
        }), Err(Error::Block)));
        assert!(matches!(pin.observe_with(1000, |method, _| {
            if method == "block" { return Ok(header.clone()); }
            Ok(json!({"block_height": 50, "block_hash": pin.minimum_block.hash, "code_hash": "D".repeat(43)}))
        }), Err(Error::Contract)));
        assert!(transport_protocol("http://example.org").is_err());
        assert!(transport_protocol("https://example.org@other.invalid").is_err());
        assert_eq!(
            transport_protocol("https://example.org/rpc").unwrap(),
            "=https"
        );
    }
}
