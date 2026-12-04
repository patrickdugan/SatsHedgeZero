#![cfg(feature = "order-amortization")]

use rand_core::OsRng;
use shz_pq_signatures::order_amortization::{Batch, BatchTree, Order, Session, Window};
use shz_pq_signatures::{Action, Algorithm, Envelope, Error, Intent, Policy, SigningKey};

fn window() -> Window {
    Window {
        deployment: [1; 32],
        principal: [2; 32],
        lane: [3; 32],
        first_sequence: 10,
        count: 3,
        opens_us: 100,
        expires_us: 101,
    }
}

fn orders() -> [Order<'static>; 3] {
    let window = window();
    [
        (Action::TradeIntent, &b"place"[..]),
        (Action::TradeIntent, &b"take"[..]),
        (Action::CancelIntent, &b"cancel"[..]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (action, payload))| Order {
        lane: window.lane,
        sequence: window.first_sequence + i as u64,
        intent: Intent {
            deployment: window.deployment,
            principal: window.principal,
            request_id: [i as u8 + 1; 32],
            action,
            payload,
        },
    })
    .collect::<Vec<_>>()
    .try_into()
    .ok()
    .unwrap()
}

fn keys(epoch: u64) -> ([SigningKey; 2], Policy) {
    let keys = [Algorithm::Bip340, Algorithm::SlhDsaShake128f]
        .map(|algorithm| SigningKey::generate(algorithm, epoch, &mut OsRng).unwrap());
    let policy = Policy::all(
        epoch,
        keys.each_ref().map(|key| key.public_key().clone()).into(),
    )
    .unwrap();
    (keys, policy)
}

fn sign(keys: &[SigningKey], policy: &Policy, intent: &Intent<'_>) -> Envelope {
    Envelope::assemble(
        keys[0].public_key().epoch(),
        keys.iter()
            .map(|key| key.sign(policy, intent, &mut OsRng).unwrap())
            .collect(),
    )
    .unwrap()
}

#[test]
fn batch_binds_membership_window_and_active_policy() {
    let window = window();
    let orders = orders();
    let tree = BatchTree::new(window, &orders).unwrap();
    let commitment: String = tree.batch().intent().payload[58..]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        commitment,
        "044047dda0acd1b73a20acc76494ef6160a3754b85fa97e78dfdfb7665c6c38fc7352b1cc2cea9c43a1e58a790ac69af"
    );
    let (keys, policy) = keys(1);
    let signed = sign(&keys, &policy, &tree.batch().intent());
    let payload = tree.batch().intent().payload;
    let batch = Batch::decode(window.deployment, window.principal, payload).unwrap();
    let verified = batch
        .verify(&policy, &Envelope::decode(&signed.encode()).unwrap())
        .unwrap();
    for (i, order) in orders.iter().enumerate() {
        let proof = tree.proof(i).unwrap();
        verified
            .verify_order(&policy, order, 100, order.sequence, &proof)
            .unwrap();
        assert_eq!(
            verified.verify_order(&policy, order, 100, order.sequence + 1, &proof),
            Err(Error::Policy)
        );
        assert_eq!(
            verified.verify_order(&policy, order, 101, order.sequence, &proof),
            Err(Error::Policy)
        );
        assert_eq!(
            verified.verify_order(&policy, order, 100, order.sequence, &proof[..47]),
            Err(Error::Malformed)
        );
    }
    assert!(tree.proof(3).is_err());
    assert!(BatchTree::new(window, &[orders[1], orders[0], orders[2]]).is_err());
    assert!(Batch::decode(window.deployment, window.principal, &payload[..105]).is_err());
    let proof = tree.proof(0).unwrap();
    let wrong = Order {
        intent: Intent {
            payload: b"other terms",
            ..orders[0].intent
        },
        ..orders[0]
    };
    assert_eq!(
        verified.verify_order(&policy, &wrong, 100, 10, &proof),
        Err(Error::BadSignature)
    );
    let wrong = Order {
        intent: Intent {
            request_id: [0; 32],
            ..orders[0].intent
        },
        ..orders[0]
    };
    assert_eq!(
        verified.verify_order(&policy, &wrong, 100, 10, &proof),
        Err(Error::BadSignature)
    );
    let wrong = Order {
        lane: [0; 32],
        ..orders[0]
    };
    assert_eq!(
        verified.verify_order(&policy, &wrong, 100, 10, &proof),
        Err(Error::Policy)
    );
    let substituted = Batch::decode([7; 32], window.principal, payload).unwrap();
    assert!(matches!(
        substituted.verify(&policy, &signed),
        Err(Error::BadSignature)
    ));
    let rotated = Policy::all(
        2,
        keys.iter()
            .map(|key| {
                let key = key.public_key();
                shz_pq_signatures::PublicKey::new(key.algorithm(), 2, key.as_bytes()).unwrap()
            })
            .collect(),
    )
    .unwrap();
    assert_eq!(
        verified.verify_order(&rotated, &orders[0], 100, 10, &proof),
        Err(Error::Epoch)
    );
    let single = sign(&keys[..1], &policy, &batch.intent());
    assert!(matches!(batch.verify(&policy, &single), Err(Error::Policy)));
}

#[test]
fn session_requires_owner_and_delegate_and_binds_exact_grant() {
    let window = window();
    let orders = orders();
    let (owners, active) = keys(7);
    let (delegates, _) = keys(7);
    let delegate_keys = delegates.each_ref().map(|key| key.public_key().clone());
    let [classical, pq] = delegate_keys.clone();
    let session = Session::new(window, classical, pq).unwrap();
    let session = Session::decode(
        window.deployment,
        window.principal,
        session.intent().payload,
    )
    .unwrap();
    let certificate = sign(&owners, &active, &session.intent());
    let verified = session.verify(&active, &certificate).unwrap();
    let order = verified.order(&active, &orders[2], 100, 12).unwrap();
    let signed_order = sign(&delegates, verified.key_policy(), &order.intent());
    verified
        .verify_order(&active, &orders[2], 100, 12, &signed_order)
        .unwrap();

    let signed_classical = sign(&delegates[..1], verified.key_policy(), &order.intent());
    assert_eq!(
        verified.verify_order(&active, &orders[2], 100, 12, &signed_classical),
        Err(Error::Policy)
    );
    assert_eq!(
        verified.verify_order(&active, &orders[2], 99, 12, &signed_order),
        Err(Error::Policy)
    );
    assert_eq!(
        verified.verify_order(&active, &orders[2], 101, 12, &signed_order),
        Err(Error::Policy)
    );
    assert_eq!(
        verified.verify_order(&active, &orders[2], 100, 13, &signed_order),
        Err(Error::Policy)
    );
    let change_action = Order {
        intent: Intent {
            action: Action::TradeIntent,
            ..orders[2].intent
        },
        ..orders[2]
    };
    assert_eq!(
        verified.verify_order(&active, &change_action, 100, 12, &signed_order),
        Err(Error::BadSignature)
    );
    let forbidden = Order {
        intent: Intent {
            action: Action::ChannelAcknowledgement,
            ..orders[2].intent
        },
        ..orders[2]
    };
    assert_eq!(
        verified.verify_order(&active, &forbidden, 100, 12, &signed_order),
        Err(Error::Policy)
    );
    let [classical, pq] = delegate_keys;
    let other = Session::new(
        Window {
            expires_us: 102,
            ..window
        },
        classical,
        pq,
    )
    .unwrap();
    let other_certificate = sign(&owners, &active, &other.intent());
    let other = other.verify(&active, &other_certificate).unwrap();
    assert_eq!(
        other.verify_order(&active, &orders[2], 100, 12, &signed_order),
        Err(Error::BadSignature)
    );
    let reused = Session::new(
        window,
        owners[0].public_key().clone(),
        owners[1].public_key().clone(),
    )
    .unwrap();
    let signed = sign(&owners, &active, &reused.intent());
    assert!(matches!(
        reused.verify(&active, &signed),
        Err(Error::Policy)
    ));
}
