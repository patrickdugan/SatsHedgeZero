//! Align the pinned native reference with SHRINCS draft ab78e53e0973.
use crate::Error;
use shrincs::{
    Shrincs,
    adrs::Adrs,
    hash::{Hash, HashSuite, Sha256},
    params::{FXMSS_HEIGHT, N, SL_SIGNATURE_SIZE, WOTS_C_CHAINS_SIZE},
};

pub(crate) struct DraftSha256;

pub(crate) type NativeShrincs = Shrincs<DraftSha256>;

impl HashSuite for DraftSha256 {
    const NAME: &'static str = "SHRINCS SHA-256 draft ab78e53e0973";
    const SEED_PAD: usize = Sha256::SEED_PAD;

    fn digest(parts: &[&[u8]]) -> [u8; 32] {
        Sha256::digest(parts)
    }

    fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        Sha256::mac(key, parts)
    }

    fn h_grind(pk_seed: &[u8], adrs: &Adrs, digest: &[u8], counter: u16) -> Hash {
        // The September native reference used four zero bytes here. The
        // pinned Python reference uses eight, changing WOTS+C signatures.
        let full = Sha256::digest(&[
            pk_seed,
            &[0; 48],
            &adrs.as_bytes()[..10],
            digest,
            &[0; 8],
            &counter.to_be_bytes(),
        ]);
        full[..16].try_into().expect("16-byte SHRINCS hash")
    }
}

pub(crate) fn split_signature(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (size, contents) = bytes.split_at_checked(2).ok_or(Error::Malformed)?;
    let size = usize::from(u16::from_be_bytes(
        size.try_into().expect("two-byte length"),
    ));
    let (signature, remaining) = contents.split_at_checked(size).ok_or(Error::Malformed)?;
    let indicator = *signature.first().ok_or(Error::Malformed)?;
    let expected = if indicator == FXMSS_HEIGHT {
        SL_SIGNATURE_SIZE
    } else {
        let depth = usize::from(FXMSS_HEIGHT - indicator);
        let index_bytes = depth.min(u64::BITS as usize).div_ceil(8);
        // Indicator, randomizer, leaf index, WOTS+C counter and chains, and path.
        1 + N + index_bytes + 2 + WOTS_C_CHAINS_SIZE + depth * N
    };
    if size != expected {
        return Err(Error::Malformed);
    }
    Ok((signature, remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use shrincs::Structure;

    #[test]
    fn native_keygen_sign_and_verify_match_the_pinned_python_draft() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../research/shz_pq_signatures/receipts/shrincs-draft-kat.json"
        ))
        .unwrap();
        let seed = [vector["seed_byte"].as_u64().unwrap() as u8; 48];
        let entropy = [vector["entropy_byte"].as_u64().unwrap() as u8; 16];
        let message = vector["message"].as_str().unwrap().as_bytes();
        let context = vector["context"].as_str().unwrap().as_bytes();
        for case in vector["cases"].as_array().unwrap() {
            let shape = case["shape"].as_u64().unwrap() as u8;
            let depth = case["depth"].as_u64().unwrap() as u8;
            let counter = case["counter"].as_u64();
            let structure = Structure::from_bytes([shape, depth]).unwrap();
            let (key, public) = NativeShrincs::keygen(&seed, structure).unwrap();
            let public_hex: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(
                case["public_key"], public_hex,
                "{shape}/{depth}, slot {counter:?}"
            );
            let signature =
                NativeShrincs::sign(message, context, &key, counter, Some(&entropy)).unwrap();
            assert_eq!(case["signature_bytes"], signature.len());
            assert_eq!(
                case["signature_sha256"],
                format!("{:x}", Sha256::digest(&signature)),
                "{shape}/{depth}, slot {counter:?}",
            );
            assert!(NativeShrincs::verify(message, &signature, context, &public));
            assert!(!NativeShrincs::verify(
                b"another message",
                &signature,
                context,
                &public
            ));
        }
    }
}
