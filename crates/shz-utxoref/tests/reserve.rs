use bitcoin::{Script, XOnlyPublicKey, secp256k1::Secp256k1, taproot::ControlBlock};
use k256::ecdsa::SigningKey;
use shz_utxoref::{
    reserve::{self, Exposure, KnownExposure, Utxo},
    settlement::{self, Descriptor, Path, PolicyV1},
    signing_target::{tap_branch_hash, tap_leaf_hash},
};

fn reserve_policy(start: u8, recovery_blocks: u16) -> (Descriptor, [SigningKey; 3]) {
    let keys =
        [start, start + 1, start + 2].map(|byte| SigningKey::from_slice(&[byte; 32]).unwrap());
    let [one, two, recovery] = keys
        .each_ref()
        .map(|key| hex::encode(key.verifying_key().to_encoded_point(true)));
    (
        Descriptor::V1(PolicyV1::P2wshReserve {
            party_keys: [two, one],
            recovery_key: recovery,
            recovery_csv_blocks: recovery_blocks,
        }),
        keys,
    )
}

fn pq_policy() -> Descriptor {
    Descriptor::V1(PolicyV1::P2mrSlhDsa {
        primary_key: [1; 32],
        recovery_key: [2; 32],
        recovery_csv_blocks: 144,
    })
}

#[test]
fn existing_taproot_commitment_and_both_spending_paths_remain_compatible() {
    let party_keys = [
        "6ff108799ba57ff60cd927b1d6cd110e938f8c2546aafa496019047f6bf37b28",
        "94046d75efcf1173660ef37bd2036e29641c7717ee64f93dc513cd468c779734",
    ]
    .map(|encoded| hex::decode(encoded).unwrap().try_into().unwrap());
    let descriptor = Descriptor::V1(PolicyV1::P2trUtxoref {
        party_keys,
        refund_csv_blocks: 144,
    });
    let json = serde_json::to_string(&descriptor).unwrap();
    assert_eq!(
        serde_json::from_str::<Descriptor>(&json).unwrap(),
        descriptor
    );
    assert!(serde_json::from_str::<Descriptor>(&json.replacen("\"1\"", "\"2\"", 1)).is_err());
    let compiled = descriptor.compile().unwrap();
    let output = compiled.funding_script().unwrap();
    assert_eq!(
        hex::encode(output),
        "5120b9e8d1bb16d684e2d08709a501a31c4a88f8bba4f6ae3cf4d1d1c9e891cf164d"
    );
    let key = XOnlyPublicKey::from_slice(&output[2..]).unwrap();
    for path in [Path::Primary, Path::Recovery] {
        let path = compiled.path(path);
        let control = ControlBlock::decode(path.control_block.as_deref().unwrap()).unwrap();
        assert!(control.verify_taproot_commitment(
            &Secp256k1::verification_only(),
            key,
            Script::from_bytes(&path.script)
        ));
    }
    assert_eq!(
        reserve::classify(output, KnownExposure::Unseen),
        Exposure::PublicKeyInOutput
    );
}

#[test]
fn migration_estimates_fees_and_signs_a_committed_p2wsh_recovery() {
    let (source, keys) = reserve_policy(1, 144);
    let (destination, _) = reserve_policy(4, 50);
    let compiled = source.compile().unwrap();
    let mut utxo = Utxo {
        txid: "45".repeat(32),
        vout: 4,
        value_sats: 50_000,
        script_pubkey: compiled.funding_script().unwrap().to_vec(),
        confirmations: 143,
        coinbase: false,
        encumbered: false,
        known_exposure: KnownExposure::Unseen,
        descriptor: Some(source.clone()),
    };
    assert!(matches!(
        reserve::plan_migration(&utxo, Path::Recovery, &destination, 3050, 1000),
        Err(reserve::Error::Immature)
    ));
    utxo.confirmations = 144;
    let (plan, mut tx) =
        reserve::plan_migration(&utxo, Path::Recovery, &destination, 3050, 1000).unwrap();
    assert_eq!(plan.fee_sats, (plan.estimated_vsize * 3050).div_ceil(1000));
    assert_eq!(plan.destination_sats + plan.fee_sats, 50_000);
    assert_eq!(tx.inputs[0].sequence, 144);
    assert_eq!(plan.exposure, Exposure::HashCommitted);
    assert!(matches!(
        reserve::plan_migration(&utxo, Path::Recovery, &destination, 3050, 1),
        Err(reserve::Error::Fee)
    ));
    tx.inputs[0].witness = compiled
        .sign_p2wsh(&tx, 0, Path::Recovery, &[&keys[2]])
        .unwrap();
    compiled.verify_p2wsh(&tx, 0, Path::Recovery).unwrap();
    assert!(tx.vsize() as u64 <= plan.estimated_vsize);
    tx.outputs[0].0 -= 1;
    assert!(matches!(
        compiled.verify_p2wsh(&tx, 0, Path::Recovery),
        Err(settlement::Error::Signature)
    ));
    tx.inputs[0].sequence |= 1 << 22;
    assert!(matches!(
        compiled.sign_p2wsh(&tx, 0, Path::Recovery, &[&keys[2]]),
        Err(settlement::Error::RecoveryLock)
    ));
    tx.inputs[0].sequence = 144;
    tx.outputs[0].1 = [&[0x52, 32], &[9; 32][..]].concat();
    assert!(matches!(
        compiled.sign_p2wsh(&tx, 0, Path::Recovery, &[&keys[2]]),
        Err(settlement::Error::Activation)
    ));
    assert!(matches!(
        reserve::plan_migration(&utxo, Path::Primary, &pq_policy(), 3050, 1000),
        Err(reserve::Error::Settlement(settlement::Error::Activation))
    ));
    assert!(matches!(
        reserve::plan_migration(&utxo, Path::Primary, &source, 3050, 1000),
        Err(reserve::Error::Destination)
    ));
    let (reuse, _) = reserve_policy(3, 12);
    assert!(matches!(
        reserve::plan_migration(&utxo, Path::Primary, &reuse, 3050, 1000),
        Err(reserve::Error::Destination)
    ));
    utxo.encumbered = true;
    assert!(matches!(
        reserve::plan_migration(&utxo, Path::Primary, &destination, 3050, 1000),
        Err(reserve::Error::Encumbered)
    ));
    utxo.known_exposure = KnownExposure::Seen;
    let row = &reserve::inventory(&[utxo.clone()]).unwrap()[0];
    assert!(row.descriptor_matched);
    assert_eq!(row.exposure, Exposure::PreviouslyExposed);
    assert!(matches!(
        reserve::inventory(&[utxo.clone(), utxo]),
        Err(reserve::Error::Outpoint)
    ));
}

#[test]
fn experimental_leaf_openings_use_depth_one_and_never_enter_standard_funding() {
    let compiled = pq_policy().compile().unwrap();
    let root = compiled.experimental_merkle_root().unwrap();
    assert!(matches!(
        compiled.funding_script(),
        Err(settlement::Error::Activation)
    ));
    assert_eq!(compiled.path(Path::Primary).script.last(), Some(&0xd3));
    for path in [Path::Primary, Path::Recovery] {
        let opening = compiled.path(path);
        let control = opening.control_block.as_ref().unwrap();
        assert_eq!(control.len(), 33);
        assert_eq!(control[0], 0xc1);
        assert_eq!(
            tap_branch_hash(
                &tap_leaf_hash(&opening.script),
                control[1..].try_into().unwrap()
            ),
            root
        );
    }
    #[cfg(feature = "experimental-p2mr")]
    {
        use shz_utxoref::settlement::experimental::RegtestDeployment;
        for (chain, online, output, sigs) in [
            ("main", false, true, true),
            ("signet", false, true, true),
            ("test", false, true, true),
            ("regtest", true, true, true),
            ("regtest", false, true, false),
            ("regtest", false, false, true),
        ] {
            assert!(matches!(
                RegtestDeployment::checked(chain, online, output, sigs),
                Err(settlement::Error::Activation)
            ));
        }
        let lab = RegtestDeployment::checked("regtest", false, true, true).unwrap();
        let spk = lab.funding_script(&compiled).unwrap();
        assert_eq!(&spk[..2], &[0x52, 32]);
        assert_eq!(
            reserve::classify(spk, KnownExposure::Unseen),
            Exposure::ExperimentalWitnessV2
        );
    }
}
