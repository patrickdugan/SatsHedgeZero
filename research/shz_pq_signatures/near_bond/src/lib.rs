//! Experimental NEAR escrow for the Lightninger PQ oracle quorum.
#![forbid(unsafe_code)]

use near_sdk::{
    AccountId, Gas, NearToken, PanicOnDefault, Promise, PromiseResult, env,
    json_types::{U64, U128},
    near, require,
    serde_json::{self, Value, json},
    store::LookupMap,
};
use shz_oracle::pq_quorum::{
    DecisionRef, Equivocation, Roster, RosterConfig, SignedStatement, equivocation_id,
};

#[cfg(test)]
mod tests;

const MEMBERS: usize = 5;
const STORAGE_PER_EPOCH: u128 = 4_096;
const STORAGE_PER_STAGED_VOTE: u128 = 256;
const MAX_PROOF_BYTES: usize = 256 * 1024;
const CALLBACK_GAS: Gas = Gas::from_tgas(10);

#[near(serializers = [borsh])]
#[derive(Clone, Copy)]
enum Phase {
    Proposed {
        fund_until: u64,
    },
    Bonded {
        sign_until: u64,
        challenge_until: u64,
    },
    Cancelled,
}

#[near(serializers = [borsh])]
#[derive(Default)]
struct Payment {
    amount: u128,
    pending: bool,
}

#[near(serializers = [borsh])]
struct Slash {
    evidence: [u8; 48],
    challenger: AccountId,
    reward: Payment,
    treasury: Payment,
}

#[near(serializers = [borsh])]
struct MemberBond {
    account: AccountId,
    revoked: bool,
    deposit: Payment,
    slash: Option<Slash>,
}

#[near(serializers = [borsh])]
struct Epoch {
    roster: Vec<u8>,
    fingerprint: [u8; 48],
    phase: Phase,
    members: [MemberBond; MEMBERS],
}

#[near(serializers = [borsh])]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StagedVote {
    epoch: u64,
    member: u8,
    challenger: AccountId,
    decision: [u8; 48],
}

#[near(serializers = [json])]
#[derive(Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum PaymentKind {
    Refund,
    Reward,
    Treasury,
}

fn member_index(member: u8) -> usize {
    require!((1..=MEMBERS as u8).contains(&member), "invalid member slot");
    usize::from(member - 1)
}

fn deadline(height: u64, blocks: u64) -> u64 {
    height
        .checked_add(blocks)
        .unwrap_or_else(|| env::panic_str("height overflow"))
}

fn storage_deposit() -> u128 {
    env::storage_byte_cost().as_yoctonear() * STORAGE_PER_EPOCH
}

fn stage_deposit() -> u128 {
    env::storage_byte_cost().as_yoctonear() * STORAGE_PER_STAGED_VOTE
}

fn read_vote(signed_json: &str) -> SignedStatement {
    require!(
        signed_json.len() <= MAX_PROOF_BYTES / 2,
        "signed vote too large"
    );
    serde_json::from_str(signed_json).unwrap_or_else(|_| env::panic_str("malformed signed vote"))
}

fn read_decision(encoded: &str) -> [u8; 48] {
    let mut decision = [0; 48];
    hex::decode_to_slice(encoded, &mut decision)
        .unwrap_or_else(|_| env::panic_str("invalid decision fingerprint"));
    require!(
        hex::encode(decision) == encoded,
        "noncanonical decision fingerprint"
    );
    decision
}

fn payment_view(payment: &Payment) -> Value {
    json!({"amount": U128(payment.amount), "pending": payment.pending})
}

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct Escrow {
    owner: AccountId,
    treasury: AccountId,
    deployment: [u8; 32],
    bond: u128,
    funding_blocks: u64,
    signing_blocks: u64,
    challenge_blocks: u64,
    last_epoch: u64,
    pending: Option<u64>,
    current: Option<u64>,
    epochs: LookupMap<u64, Epoch>,
    staged: LookupMap<StagedVote, (u8, [u8; 32])>,
}

#[near]
impl Escrow {
    /// Supply an independently pinned network identifier. Never reinitialize an existing account.
    #[init]
    #[private]
    pub fn new(
        owner: AccountId,
        treasury: AccountId,
        network: [u8; 32],
        bond: U128,
        funding_blocks: U64,
        signing_blocks: U64,
        challenge_blocks: U64,
    ) -> Self {
        require!(network != [0; 32], "empty network");
        require!(bond.0 >= 2, "bond must fund both slash credits");
        require!(
            [funding_blocks, signing_blocks, challenge_blocks]
                .into_iter()
                .all(|n| n.0 > 0),
            "empty timing window"
        );
        require!(
            treasury != env::current_account_id(),
            "treasury must be external"
        );
        let mut identity = b"SHZ/ORACLE/NEAR-BOND/V1".to_vec();
        identity.extend_from_slice(&network);
        identity.extend_from_slice(env::current_account_id().as_bytes());
        Self {
            owner,
            treasury,
            deployment: env::sha256_array(&identity),
            bond: bond.0,
            funding_blocks: funding_blocks.0,
            signing_blocks: signing_blocks.0,
            challenge_blocks: challenge_blocks.0,
            last_epoch: 0,
            pending: None,
            current: None,
            epochs: LookupMap::new(b"epochs".to_vec()),
            staged: LookupMap::new(b"staged".to_vec()),
        }
    }

    pub fn settings(&self) -> Value {
        let height = env::block_height();
        let active = self.current.filter(|epoch| {
            matches!(self.epoch(*epoch).phase, Phase::Bonded { sign_until, .. } if height < sign_until)
        });
        json!({
            "deployment": self.deployment,
            "owner": self.owner,
            "treasury": self.treasury,
            "bond": U128(self.bond),
            "funding_blocks": U64(self.funding_blocks),
            "signing_blocks": U64(self.signing_blocks),
            "challenge_blocks": U64(self.challenge_blocks),
            "storage_deposit": U128(storage_deposit()),
            "stage_deposit": U128(stage_deposit()),
            "active": active.map(U64),
            "pending": self.pending.map(U64)
        })
    }

    #[payable]
    pub fn propose(&mut self, config: RosterConfig, accounts: [AccountId; MEMBERS]) -> String {
        self.require_owner();
        require!(self.pending.is_none(), "another roster is awaiting funding");
        require!(config.deployment == self.deployment, "wrong deployment");
        require!(config.epoch > self.last_epoch, "epoch must increase");
        require!(
            env::attached_deposit().as_yoctonear() == storage_deposit(),
            "attach the epoch storage deposit"
        );
        for (i, account) in accounts.iter().enumerate() {
            require!(
                account != &env::current_account_id(),
                "bond owner must be external"
            );
            require!(!accounts[..i].contains(account), "duplicate bond owner");
        }
        let encoded = serde_json::to_vec(&config).expect("serializable roster");
        let epoch = config.epoch;
        let revoked = config.revoked;
        let fingerprint = Roster::new(config)
            .unwrap_or_else(|_| env::panic_str("invalid oracle roster"))
            .id();
        let mut accounts = accounts.into_iter();
        let members = std::array::from_fn(|i| MemberBond {
            account: accounts.next().unwrap(),
            revoked: revoked[i],
            deposit: Payment::default(),
            slash: None,
        });
        self.epochs.insert(
            epoch,
            Epoch {
                roster: encoded,
                fingerprint,
                phase: Phase::Proposed {
                    fund_until: deadline(env::block_height(), self.funding_blocks),
                },
                members,
            },
        );
        self.last_epoch = epoch;
        self.pending = Some(epoch);
        hex::encode(fingerprint)
    }

    #[payable]
    pub fn deposit(&mut self, epoch: U64, member: u8) {
        let payer = env::predecessor_account_id();
        let bond = self.bond;
        require!(
            env::attached_deposit().as_yoctonear() == bond,
            "wrong bond amount"
        );
        let entry = self.epoch_mut(epoch.0);
        require!(
            matches!(entry.phase, Phase::Proposed { fund_until } if env::block_height() < fund_until),
            "funding closed"
        );
        let slot = &mut entry.members[member_index(member)];
        require!(
            slot.account == payer && !slot.revoked,
            "unauthorized bond owner"
        );
        require!(slot.deposit.amount == 0, "slot already funded");
        slot.deposit.amount = bond;
    }

    pub fn activate(&mut self, epoch: U64) {
        self.require_owner();
        require!(self.pending == Some(epoch.0), "roster is not pending");
        let height = env::block_height();
        let entry = self.epoch(epoch.0);
        require!(
            matches!(entry.phase, Phase::Proposed { fund_until } if height < fund_until),
            "funding closed"
        );
        require!(
            entry
                .members
                .iter()
                .all(|slot| slot.revoked || slot.deposit.amount == self.bond),
            "roster has unfunded slots"
        );
        let challenge_blocks = self.challenge_blocks;
        if let Some(current) = self.current {
            let prior = self.epoch_mut(current);
            let Phase::Bonded { sign_until, .. } = prior.phase else {
                env::panic_str("invalid current roster");
            };
            let sign_until = sign_until.min(height);
            prior.phase = Phase::Bonded {
                sign_until,
                challenge_until: deadline(sign_until, challenge_blocks),
            };
        }
        let sign_until = deadline(height, self.signing_blocks);
        self.epoch_mut(epoch.0).phase = Phase::Bonded {
            sign_until,
            challenge_until: deadline(sign_until, challenge_blocks),
        };
        self.current = Some(epoch.0);
        self.pending = None;
    }

    pub fn cancel_proposal(&mut self, epoch: U64) {
        require!(self.pending == Some(epoch.0), "roster is not pending");
        let Phase::Proposed { fund_until } = self.epoch(epoch.0).phase else {
            env::panic_str("roster is not proposed");
        };
        require!(
            env::predecessor_account_id() == self.owner || env::block_height() >= fund_until,
            "funding window still open"
        );
        self.epoch_mut(epoch.0).phase = Phase::Cancelled;
        self.pending = None;
    }

    /// A proof is passed as its existing oracle JSON so no alternate digest is introduced.
    pub fn challenge(&mut self, epoch: U64, proof_json: String) -> String {
        let entry = self.challengeable_epoch(epoch.0);
        require!(proof_json.len() <= MAX_PROOF_BYTES, "proof too large");
        let proof: Equivocation = serde_json::from_str(&proof_json)
            .unwrap_or_else(|_| env::panic_str("malformed equivocation"));
        let member = proof.first.vote.member;
        let roster = Self::roster_for_vote(entry, member);
        let evidence = proof
            .verify(&roster)
            .unwrap_or_else(|_| env::panic_str("invalid equivocation"));
        self.slash(epoch.0, member, evidence)
    }

    /// Verify and save the lower canonical decision without moving its member's deposit.
    #[payable]
    pub fn stage_vote(&mut self, epoch: U64, signed_json: String) -> String {
        let entry = self.challengeable_epoch(epoch.0);
        require!(
            env::attached_deposit().as_yoctonear() == stage_deposit(),
            "attach staged vote storage"
        );
        let signed = read_vote(&signed_json);
        let member = signed.vote.member;
        let roster = Self::roster_for_vote(entry, member);
        let prepared = roster
            .prepare(&signed.statement)
            .unwrap_or_else(|_| env::panic_str("invalid signed statement"));
        let key = StagedVote {
            epoch: epoch.0,
            member,
            challenger: env::predecessor_account_id(),
            decision: prepared.decision(),
        };
        require!(!self.staged.contains_key(&key), "vote already staged");
        roster
            .verify_vote(&prepared, &signed.vote)
            .unwrap_or_else(|_| env::panic_str("invalid vote signature"));
        self.staged.insert(key, prepared.lock_key());
        hex::encode(prepared.decision())
    }

    /// The second vote must match the first vote's authenticated slot and request.
    pub fn finish_challenge(
        &mut self,
        epoch: U64,
        first_decision: String,
        signed_json: String,
    ) -> String {
        let entry = self.challengeable_epoch(epoch.0);
        let signed = read_vote(&signed_json);
        let member = signed.vote.member;
        let roster = Self::roster_for_vote(entry, member);
        let key = StagedVote {
            epoch: epoch.0,
            member,
            challenger: env::predecessor_account_id(),
            decision: read_decision(&first_decision),
        };
        let &(action, request) = self
            .staged
            .get(&key)
            .unwrap_or_else(|| env::panic_str("no matching staged vote"));
        let prepared = roster
            .prepare(&signed.statement)
            .unwrap_or_else(|_| env::panic_str("invalid signed statement"));
        let first = DecisionRef {
            action,
            request,
            fingerprint: key.decision,
        };
        let evidence = equivocation_id(&roster, member, first, prepared.decision_ref())
            .unwrap_or_else(|_| env::panic_str("invalid equivocation"));
        roster
            .verify_vote(&prepared, &signed.vote)
            .unwrap_or_else(|_| env::panic_str("invalid vote signature"));
        self.staged.remove(&key);
        self.slash(epoch.0, member, evidence)
    }

    pub fn clear_staged_vote(
        &mut self,
        epoch: U64,
        member: u8,
        decision: String,
        challenger: AccountId,
    ) -> bool {
        let entry = self.epoch(epoch.0);
        let open = matches!(entry.phase, Phase::Bonded { challenge_until, .. } if env::block_height() < challenge_until);
        let slot = &entry.members[member_index(member)];
        require!(
            env::predecessor_account_id() == challenger || !open || slot.deposit.amount == 0,
            "staged vote still owned by challenger"
        );
        self.staged
            .remove(&StagedVote {
                epoch: epoch.0,
                member,
                challenger,
                decision: read_decision(&decision),
            })
            .is_some()
    }

    pub fn withdraw(&mut self, epoch: U64, member: u8, kind: PaymentKind) -> Promise {
        let treasury = self.treasury.clone();
        let entry = self.epoch_mut(epoch.0);
        let height = env::block_height();
        if matches!(kind, PaymentKind::Refund) {
            require!(
                matches!(entry.phase, Phase::Cancelled)
                    || matches!(entry.phase, Phase::Bonded { challenge_until, .. } if height >= challenge_until),
                "bond is still locked"
            );
        }
        let slot = &mut entry.members[member_index(member)];
        let recipient = match kind {
            PaymentKind::Refund => slot.account.clone(),
            PaymentKind::Reward => slot
                .slash
                .as_ref()
                .unwrap_or_else(|| env::panic_str("no challenger credit"))
                .challenger
                .clone(),
            PaymentKind::Treasury => treasury,
        };
        require!(
            env::predecessor_account_id() == recipient,
            "unauthorized payout"
        );
        let payment = Self::payment(slot, kind);
        require!(
            payment.amount > 0 && !payment.pending,
            "no available payout"
        );
        payment.pending = true;
        Promise::new(recipient)
            .transfer(NearToken::from_yoctonear(payment.amount))
            .then(
                Self::ext(env::current_account_id())
                    .with_static_gas(CALLBACK_GAS)
                    .settle_payout(epoch, member, kind),
            )
    }

    #[private]
    pub fn settle_payout(&mut self, epoch: U64, member: u8, kind: PaymentKind) -> bool {
        require!(env::promise_results_count() == 1, "missing payout result");
        let successful = matches!(env::promise_result(0), PromiseResult::Successful(_));
        let slot = &mut self.epoch_mut(epoch.0).members[member_index(member)];
        let payment = Self::payment(slot, kind);
        require!(payment.pending, "no pending payout");
        if successful {
            payment.amount = 0;
        }
        payment.pending = false;
        successful
    }

    pub fn roster(&self, epoch: U64) -> Value {
        let entry = self.epoch(epoch.0);
        let heights = match entry.phase {
            Phase::Proposed { fund_until } => {
                json!({"phase": "proposed", "fund_until": U64(fund_until)})
            }
            Phase::Bonded {
                sign_until,
                challenge_until,
            } => {
                let height = env::block_height();
                let phase = if height < sign_until {
                    "active"
                } else if height < challenge_until {
                    "dispute"
                } else {
                    "expired"
                };
                json!({"phase": phase, "sign_until": U64(sign_until), "challenge_until": U64(challenge_until)})
            }
            Phase::Cancelled => json!({"phase": "cancelled"}),
        };
        let slots = entry.members.each_ref().map(|slot| {
            let slash = slot.slash.as_ref().map(|slash| {
                json!({
                    "evidence": hex::encode(slash.evidence),
                    "challenger": slash.challenger,
                    "reward": payment_view(&slash.reward),
                    "treasury": payment_view(&slash.treasury)
                })
            });
            json!({
                "account": slot.account,
                "revoked": slot.revoked,
                "deposit": payment_view(&slot.deposit),
                "slash": slash
            })
        });
        let config: RosterConfig = serde_json::from_slice(&entry.roster)
            .unwrap_or_else(|_| env::panic_str("invalid saved roster"));
        json!({"fingerprint": hex::encode(entry.fingerprint), "config": config, "heights": heights, "slots": slots})
    }

    fn require_owner(&self) {
        require!(
            env::predecessor_account_id() == self.owner,
            "governance only"
        );
    }

    fn challengeable_epoch(&self, epoch: u64) -> &Epoch {
        let entry = self.epoch(epoch);
        require!(
            matches!(entry.phase, Phase::Bonded { challenge_until, .. } if env::block_height() < challenge_until),
            "challenge window closed"
        );
        entry
    }

    fn roster_for_vote(entry: &Epoch, member: u8) -> Roster {
        let slot = &entry.members[member_index(member)];
        require!(slot.deposit.amount > 0, "no slashable bond");
        let config = serde_json::from_slice(&entry.roster)
            .unwrap_or_else(|_| env::panic_str("invalid saved roster"));
        let roster = Roster::new(config).unwrap_or_else(|_| env::panic_str("invalid saved roster"));
        require!(roster.id() == entry.fingerprint, "saved roster mismatch");
        roster
    }

    fn slash(&mut self, epoch: u64, member: u8, evidence: [u8; 48]) -> String {
        let slot = &mut self.epoch_mut(epoch).members[member_index(member)];
        let amount = std::mem::take(&mut slot.deposit.amount);
        slot.slash = Some(Slash {
            evidence,
            challenger: env::predecessor_account_id(),
            reward: Payment {
                amount: amount / 2,
                pending: false,
            },
            treasury: Payment {
                amount: amount - amount / 2,
                pending: false,
            },
        });
        hex::encode(evidence)
    }

    fn epoch(&self, epoch: u64) -> &Epoch {
        self.epochs
            .get(&epoch)
            .unwrap_or_else(|| env::panic_str("unknown roster"))
    }

    fn epoch_mut(&mut self, epoch: u64) -> &mut Epoch {
        self.epochs
            .get_mut(&epoch)
            .unwrap_or_else(|| env::panic_str("unknown roster"))
    }

    fn payment(slot: &mut MemberBond, kind: PaymentKind) -> &mut Payment {
        match kind {
            PaymentKind::Refund => &mut slot.deposit,
            PaymentKind::Reward | PaymentKind::Treasury => {
                let slash = slot
                    .slash
                    .as_mut()
                    .unwrap_or_else(|| env::panic_str("no slash credit"));
                match kind {
                    PaymentKind::Reward => &mut slash.reward,
                    PaymentKind::Treasury => &mut slash.treasury,
                    PaymentKind::Refund => unreachable!(),
                }
            }
        }
    }
}
