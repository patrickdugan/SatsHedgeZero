//! Feature-gated, independent SLH-DSA browser signing session.
use rand_core::{CryptoRng, RngCore};
use shz_pq_signatures::{Action, Algorithm, Envelope, Error, Intent, Policy, SigningKey};
use std::{num::NonZeroU32, sync::Mutex};
use zeroize::{Zeroize, Zeroizing};

const BACKUP_VERSION: &[u8] = b"SHZB\x01";
const MAX_IO: usize = 4 * 32 + 1 + 64 * 1024;
static BUFFER: Mutex<[u8; MAX_IO]> = Mutex::new([0; MAX_IO]);
static SESSION: Mutex<Option<Signer>> = Mutex::new(None);

struct Signer {
    key: SigningKey,
    policy: Policy,
}

impl Signer {
    fn restore(backup: &[u8]) -> Result<Self, Error> {
        let body = backup
            .strip_prefix(BACKUP_VERSION)
            .ok_or(Error::Malformed)?;
        let (&algorithm, rest) = body.split_first().ok_or(Error::Malformed)?;
        let (epoch, seeds) = rest.split_at_checked(8).ok_or(Error::Malformed)?;
        let epoch = u64::from_be_bytes(epoch.try_into().map_err(|_| Error::Malformed)?);
        let key = SigningKey::restore_slh(Algorithm::try_from(algorithm)?, epoch, seeds)?;
        let policy = Policy::all(epoch, vec![key.public_key().clone()])?;
        Ok(Self { key, policy })
    }

    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let (entropy, body) = read_word(input)?;
        let (deployment, body) = read_word(body)?;
        let (principal, body) = read_word(body)?;
        let (request_id, body) = read_word(body)?;
        let (&action, payload) = body.split_first().ok_or(Error::Malformed)?;
        let action = match action {
            1 => Action::TradeIntent,
            2 => Action::CancelIntent,
            3 => Action::BatchApproval,
            4 => Action::ChannelAcknowledgement,
            5 => Action::WalletLink,
            _ => return Err(Error::Malformed),
        };
        if matches!(
            action,
            Action::BatchApproval | Action::ChannelAcknowledgement | Action::WalletLink
        ) && payload != request_id
        {
            return Err(Error::Malformed);
        }
        let intent = Intent {
            deployment: *deployment,
            principal: *principal,
            request_id: *request_id,
            action,
            payload,
        };
        let signature = self
            .key
            .sign(&self.policy, &intent, &mut Entropy(Some(entropy)))?;
        Ok(Envelope::assemble(self.key.public_key().epoch(), vec![signature])?.encode())
    }
}

fn read_word(input: &[u8]) -> Result<(&[u8; 32], &[u8]), Error> {
    let (word, rest) = input.split_at_checked(32).ok_or(Error::Malformed)?;
    Ok((word.try_into().map_err(|_| Error::Malformed)?, rest))
}

/// The host supplies one fresh block from Web Crypto. FIPS 205 consumes just
/// `n` bytes for its hedged signing randomizer. A second request fails closed.
struct Entropy<'a>(Option<&'a [u8; 32]>);

impl CryptoRng for Entropy<'_> {}

impl RngCore for Entropy<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        self.try_fill_bytes(out).expect("SLH-DSA browser entropy")
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        let unavailable =
            || rand_core::Error::from(NonZeroU32::new(rand_core::Error::CUSTOM_START).unwrap());
        let entropy = self.0.take().ok_or_else(unavailable)?;
        out.copy_from_slice(entropy.get(..out.len()).ok_or_else(unavailable)?);
        Ok(())
    }
}

/// The ABI uses an unshared, single-threaded WASM memory and has no host imports.
/// The host writes the buffer only between calls. No Rust slice escapes the lock.
#[unsafe(no_mangle)]
pub extern "C" fn shz_pq_buf() -> *mut u8 {
    BUFFER.lock().unwrap().as_mut_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn shz_pq_capacity() -> usize {
    MAX_IO
}

fn exchange(
    len: usize,
    operation: impl FnOnce(&mut Option<Signer>, &[u8]) -> Result<Vec<u8>, Error>,
) -> usize {
    let mut buffer = BUFFER.lock().unwrap();
    let mut session = SESSION.lock().unwrap();
    let input = buffer
        .get(..len)
        .map(|input| Zeroizing::new(input.to_vec()));
    buffer.zeroize();
    let result = operation(
        &mut session,
        input.as_deref().map_or(&[], |bytes| bytes.as_slice()),
    );
    match result {
        Ok(output) if output.len() <= MAX_IO => {
            buffer[..output.len()].copy_from_slice(&output);
            output.len()
        }
        _ => 0,
    }
}

/// Restore a versioned seed backup. Return the public key record's byte length,
/// or zero on failure. Failure also clears any previous key in the session.
#[unsafe(no_mangle)]
pub extern "C" fn shz_pq_restore(len: usize) -> usize {
    exchange(len, |session, bytes| {
        *session = None;
        let signer = Signer::restore(bytes)?;
        let public = signer.key.public_key().encode();
        *session = Some(signer);
        Ok(public)
    })
}

/// Sign a browser-framed order or settlement action. Return the encoded envelope's
/// length in bytes. The input entropy is erased on success or failure.
#[unsafe(no_mangle)]
pub extern "C" fn shz_pq_sign(len: usize) -> usize {
    exchange(len, |session, bytes| {
        session.as_ref().ok_or(Error::Policy)?.sign(bytes)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn shz_pq_wipe() {
    BUFFER.lock().unwrap().zeroize();
}

#[unsafe(no_mangle)]
pub extern "C" fn shz_pq_clear() {
    *SESSION.lock().unwrap() = None;
    shz_pq_wipe();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_is_deterministic_and_signing_uses_the_loaded_epoch() {
        let mut backup = BACKUP_VERSION.to_vec();
        backup.push(Algorithm::SlhDsaShake128f as u8);
        backup.extend(19u64.to_be_bytes());
        backup.extend(1..=48u8);
        let a = Signer::restore(&backup).unwrap();
        let b = Signer::restore(&backup).unwrap();
        assert_eq!(a.key.public_key(), b.key.public_key());
        assert!(Signer::restore(&backup[..backup.len() - 1]).is_err());

        let msg = b"quoted perpetual intent";
        let mut input: Vec<u8> = [[4; 32], [1; 32], [2; 32], [3; 32]].concat();
        input.push(Action::TradeIntent as u8);
        input.extend_from_slice(msg);
        let encoded = a.sign(&input).unwrap();
        let envelope = Envelope::decode(&encoded).unwrap();
        let intent = Intent {
            deployment: [1; 32],
            principal: [2; 32],
            request_id: [3; 32],
            action: Action::TradeIntent,
            payload: msg,
        };
        b.policy.verify(&intent, &envelope).unwrap();
        assert!(
            b.policy
                .verify(
                    &Intent {
                        action: Action::CancelIntent,
                        ..intent
                    },
                    &envelope
                )
                .is_err()
        );
        assert!(a.sign(&input[..128]).is_err());
    }
}
