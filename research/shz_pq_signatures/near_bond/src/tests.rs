use super::*;
use near_sdk::{
    RuntimeFeesConfig,
    test_utils::{VMContextBuilder, get_created_receipts},
    testing_env,
};
use shz_oracle::pq_quorum::MarkMode;
use shz_pq_signatures::{Algorithm, SigningKey};

fn account(id: &str) -> AccountId {
    id.parse().unwrap()
}

fn set_context(predecessor: &str, height: u64, attached: u128, result: Option<PromiseResult>) {
    let predecessor = account(predecessor);
    let context = VMContextBuilder::new()
        .current_account_id(account("escrow.near"))
        .signer_account_id(predecessor.clone())
        .predecessor_account_id(predecessor)
        .block_height(height)
        .attached_deposit(NearToken::from_yoctonear(attached))
        .build();
    testing_env!(
        context,
        near_sdk::test_vm_config(),
        RuntimeFeesConfig::test(),
        Default::default(),
        result.into_iter().collect()
    );
}

fn escrow() -> Escrow {
    set_context("escrow.near", 9, 0, None);
    Escrow::new(
        account("owner.near"),
        account("treasury.near"),
        [7; 32],
        U128(101),
        U64(10),
        U64(100),
        U64(40),
    )
}

fn propose(vault: &mut Escrow) {
    let algorithm = Algorithm::SlhDsaShake128f;
    let members = std::array::from_fn(|i| {
        let key = SigningKey::restore_slh(algorithm, 1, &[i as u8 + 10; 48]).unwrap();
        hex::encode(key.public_key().encode())
    });
    let accounts = std::array::from_fn(|i| account(&format!("oracle-{i}.near")));
    let config = RosterConfig {
        deployment: vault.deployment,
        epoch: 1,
        members,
        revoked: [false, false, false, true, true],
        mark_mode: MarkMode::Pq,
    };
    set_context("owner.near", 10, storage_deposit(), None);
    vault.propose(config, accounts);
}

#[test]
fn expiry_unlocks_an_unrotated_roster_and_failed_payout_can_retry() {
    let mut vault = escrow();
    propose(&mut vault);
    for i in 0..3 {
        set_context(&format!("oracle-{i}.near"), 11, 101, None);
        vault.deposit(U64(1), i + 1);
    }
    set_context("owner.near", 12, 0, None);
    vault.activate(U64(1));
    assert_eq!(vault.settings()["active"], "1");
    set_context("oracle-0.near", 112, 0, None);
    assert_eq!(vault.settings()["active"], Value::Null);
    assert_eq!(vault.roster(U64(1))["heights"]["phase"], "dispute");
    set_context("oracle-0.near", 152, 0, None);
    assert_eq!(vault.roster(U64(1))["heights"]["phase"], "expired");
    drop(vault.withdraw(U64(1), 1, PaymentKind::Refund));
    assert_eq!(get_created_receipts().len(), 2);
    assert_eq!(
        vault.roster(U64(1))["slots"][0]["deposit"],
        json!({"amount":"101","pending":true})
    );

    set_context("escrow.near", 153, 0, Some(PromiseResult::Failed));
    assert!(!vault.settle_payout(U64(1), 1, PaymentKind::Refund));
    assert_eq!(
        vault.roster(U64(1))["slots"][0]["deposit"],
        json!({"amount":"101","pending":false})
    );
    set_context("oracle-0.near", 154, 0, None);
    drop(vault.withdraw(U64(1), 1, PaymentKind::Refund));
    set_context(
        "escrow.near",
        155,
        0,
        Some(PromiseResult::Successful(Vec::new())),
    );
    assert!(vault.settle_payout(U64(1), 1, PaymentKind::Refund));
    assert_eq!(
        vault.roster(U64(1))["slots"][0]["deposit"],
        json!({"amount":"0","pending":false})
    );
    assert_eq!(vault.roster(U64(1))["slots"][1]["deposit"]["amount"], "101");
}

#[test]
fn expired_proposal_allows_anyone_to_release_its_funded_slots() {
    let mut vault = escrow();
    propose(&mut vault);
    set_context("oracle-0.near", 19, 101, None);
    vault.deposit(U64(1), 1);
    set_context("bystander.near", 20, 0, None);
    vault.cancel_proposal(U64(1));
    assert_eq!(vault.settings()["pending"], Value::Null);
    assert_eq!(vault.roster(U64(1))["heights"]["phase"], "cancelled");
    set_context("oracle-0.near", 21, 0, None);
    drop(vault.withdraw(U64(1), 1, PaymentKind::Refund));
    assert_eq!(get_created_receipts().len(), 2);
}
