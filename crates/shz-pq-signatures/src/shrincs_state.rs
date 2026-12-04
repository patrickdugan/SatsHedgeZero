//! Experimental two-replica, store-then-sign lifecycle for the native SHRINCS reference.
use crate::{Algorithm, Error, Intent, Policy, ShrincsStructure, Signature, SigningKey, crypto};
use hmac::{Hmac, Mac};
use rand_core::CryptoRngCore;
use sha2::Sha256;
use shrincs::params::SEED_SIZE;
use std::{
    fs::{File, OpenOptions, TryLockError},
    io::{self, Read, Seek, Write},
    path::Path,
};
use zeroize::Zeroizing;

const STATE_DOMAIN: &[u8] = b"Lightninger SHRINCS reserved slots v1\0";
const RECORD_BYTES: usize = 8 + 32;
type StateMac = Hmac<Sha256>;

#[derive(Debug, thiserror::Error)]
pub enum ShrincsStateError {
    #[error("SHRINCS state I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("SHRINCS state journal is in use")]
    Locked,
    #[error("SHRINCS state journal has an invalid length, counter, or authentication tag")]
    InvalidJournal,
    #[error("SHRINCS state must be reopened after a failed reservation")]
    Poisoned,
    #[error(transparent)]
    Authorization(#[from] Error),
}

/// One live owner of two authenticated, append-only reservation journals.
///
/// The files must live in independent rollback domains and at least one must
/// retain every reservation once signing begins. An ordinary filesystem does
/// not supply this property on its own. If state is lost or uncertain, use
/// `SigningKey::sign` with a restored seed to sign statelessly.
pub struct ManagedShrincs<'a> {
    key: &'a SigningKey,
    primary: File,
    secondary: File,
    used: u64,
    budget: u64,
    poisoned: bool,
}

impl<'a> ManagedShrincs<'a> {
    /// Generate a fresh seed and create its two state files exclusively. The
    /// returned seed is for offline backup. There is no initializer from a seed.
    pub fn create(
        epoch: u64,
        structure: ShrincsStructure,
        primary_path: &Path,
        secondary_path: &Path,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(SigningKey, Zeroizing<[u8; SEED_SIZE]>), ShrincsStateError> {
        if structure.budget() == 0 {
            return Err(Error::KeyGeneration.into());
        }
        let mut seed = Zeroizing::new([0; SEED_SIZE]);
        rng.try_fill_bytes(seed.as_mut())
            .map_err(|_| Error::KeyGeneration)?;
        let key = SigningKey::restore_shrincs(epoch, &seed, structure)?;
        let secret = key.shrincs_secret()?;
        let mut primary = open_locked(primary_path, true)?;
        let mut secondary = open_locked(secondary_path, true)?;
        append(&mut primary, secret, 0)?;
        append(&mut secondary, secret, 0)?;
        Ok((key, seed))
    }

    /// Resume only with both existing live journals. Changing the authorization
    /// epoch leaves the journal identity and lifetime signing budget intact.
    pub fn open(
        key: &'a SigningKey,
        primary_path: &Path,
        secondary_path: &Path,
    ) -> Result<Self, ShrincsStateError> {
        let secret = key.shrincs_secret()?;
        let structure =
            ShrincsStructure::from_bytes([secret[64], secret[65]]).ok_or(Error::Malformed)?;
        let budget = structure.budget();
        let mut primary = open_locked(primary_path, false)?;
        let mut secondary = open_locked(secondary_path, false)?;
        let first = read_watermark(&mut primary, secret, budget)?;
        let second = read_watermark(&mut secondary, secret, budget)?;
        Ok(Self {
            key,
            primary,
            secondary,
            used: first.max(second),
            budget,
            poisoned: false,
        })
    }

    pub fn used_slots(&self) -> u64 {
        self.used
    }

    pub fn budget(&self) -> u64 {
        self.budget
    }

    /// Return the signature and its reserved slot, or `None` for the stateless
    /// fallback after exhaustion. Failed I/O prevents signing on this handle.
    pub fn sign(
        &mut self,
        policy: &Policy,
        intent: &Intent<'_>,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Signature, Option<u64>), ShrincsStateError> {
        let message = self.key.signing_message(policy, intent)?;
        let slot = self.reserve()?;
        let secret = self.key.shrincs_secret()?;
        let bytes = crypto::shrincs_signature(secret, &message, slot, rng)?;
        Ok((
            Signature {
                algorithm: Algorithm::ShrincsSha256,
                epoch: self.key.public_key().epoch(),
                bytes,
            },
            slot,
        ))
    }

    fn reserve(&mut self) -> Result<Option<u64>, ShrincsStateError> {
        if self.poisoned {
            return Err(ShrincsStateError::Poisoned);
        }
        if self.used == self.budget {
            return Ok(None);
        }
        let slot = self.used;
        let next = slot + 1;
        let secret = self.key.shrincs_secret()?;
        self.poisoned = true;
        append(&mut self.primary, secret, next)?;
        append(&mut self.secondary, secret, next)?;
        self.used = next;
        self.poisoned = false;
        Ok(Some(slot))
    }
}

fn open_locked(path: &Path, create: bool) -> Result<File, ShrincsStateError> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(create)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(ShrincsStateError::Locked),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

fn record_mac(secret: &shrincs::SecretKey, counter: &[u8]) -> StateMac {
    // The raw key is stable across application epoch changes and binds both
    // roots, the tree descriptor, and the signing seed.
    let mut mac = StateMac::new_from_slice(secret).expect("HMAC accepts this key size");
    mac.update(STATE_DOMAIN);
    mac.update(counter);
    mac
}

fn append(file: &mut File, secret: &shrincs::SecretKey, watermark: u64) -> io::Result<()> {
    let mut bytes = [0; RECORD_BYTES];
    let (counter, tag) = bytes.split_at_mut(8);
    counter.copy_from_slice(&watermark.to_be_bytes());
    tag.copy_from_slice(&record_mac(secret, counter).finalize().into_bytes());
    file.write_all(&bytes)?;
    file.sync_all()
}

fn read_watermark(
    file: &mut File,
    secret: &shrincs::SecretKey,
    budget: u64,
) -> Result<u64, ShrincsStateError> {
    let size = file.metadata()?.len();
    let rows = size / RECORD_BYTES as u64;
    if rows == 0 || rows > budget + 1 || size % RECORD_BYTES as u64 != 0 {
        return Err(ShrincsStateError::InvalidJournal);
    }
    file.rewind()?;
    let mut previous = 0;
    for row in 0..rows {
        let mut bytes = [0; RECORD_BYTES];
        file.read_exact(&mut bytes)?;
        let (counter, tag) = bytes.split_at(8);
        let n = u64::from_be_bytes(counter.try_into().expect("eight-byte watermark"));
        if (row == 0 && n != 0)
            || (row != 0 && n <= previous)
            || n > budget
            || record_mac(secret, counter).verify_slice(tag).is_err()
        {
            return Err(ShrincsStateError::InvalidJournal);
        }
        previous = n;
    }
    Ok(previous)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Envelope};
    use rand_core::{OsRng, RngCore};
    use shrincs::params::SL_SIGNATURE_SIZE;
    use std::{
        fs,
        process::{self, Command},
    };

    fn intent(request: u8) -> Intent<'static> {
        Intent {
            deployment: [1; 32],
            principal: [2; 32],
            request_id: [request; 32],
            action: Action::ChannelAcknowledgement,
            payload: b"channel update fixture",
        }
    }

    #[test]
    fn crash_after_primary_reservation() {
        let Some(directory) = std::env::var_os("SHZ_SHRINCS_CRASH_FIXTURE") else {
            return;
        };
        let directory = std::path::PathBuf::from(directory);
        let seed = fs::read(directory.join("synthetic-seed"))
            .unwrap()
            .try_into()
            .unwrap();
        let key = SigningKey::restore_shrincs(7, &seed, ShrincsStructure::unbalanced(2)).unwrap();
        let mut state =
            ManagedShrincs::open(&key, &directory.join("a"), &directory.join("b")).unwrap();
        let next = state.used_slots() + 1;
        append(&mut state.primary, key.shrincs_secret().unwrap(), next).unwrap();
        process::exit(73);
    }

    #[test]
    fn reservations_survive_crash_replay_concurrency_and_epoch_rotation() {
        let mut random_name = [0; 16];
        OsRng.try_fill_bytes(&mut random_name).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "shz-shrincs-{}-{:x}",
            process::id(),
            u128::from_ne_bytes(random_name)
        ));
        fs::create_dir(&directory).unwrap();
        let a = directory.join("a");
        let b = directory.join("b");
        let tree = ShrincsStructure::unbalanced(2);
        let (key, seed) = ManagedShrincs::create(7, tree, &a, &b, &mut OsRng).unwrap();
        let old_policy = Policy::all(7, vec![key.public_key().clone()]).unwrap();
        let mut signer = ManagedShrincs::open(&key, &a, &b).unwrap();
        assert!(matches!(
            ManagedShrincs::open(&key, &a, &b),
            Err(ShrincsStateError::Locked)
        ));
        assert_eq!(signer.budget(), 3);
        assert_eq!(signer.used_slots(), 0);
        let (first, slot) = signer.sign(&old_policy, &intent(0), &mut OsRng).unwrap();
        assert_eq!((slot, first.len()), (Some(0), 548));
        let first_envelope = Envelope::assemble(7, vec![first]).unwrap().encode();
        let first_envelope = Envelope::decode(&first_envelope).unwrap();
        old_policy.verify(&intent(0), &first_envelope).unwrap();
        assert_eq!(
            old_policy.verify(&intent(1), &first_envelope),
            Err(Error::BadSignature)
        );
        drop(signer);

        // The child exits after persisting only one replica and before it calls SHRINCS.
        fs::write(directory.join("synthetic-seed"), seed.as_slice()).unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "shrincs_state::tests::crash_after_primary_reservation",
            ])
            .env("SHZ_SHRINCS_CRASH_FIXTURE", &directory)
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(73), "{status:?}");
        assert_eq!(fs::metadata(&a).unwrap().len(), 3 * RECORD_BYTES as u64);
        assert_eq!(fs::metadata(&b).unwrap().len(), 2 * RECORD_BYTES as u64);
        fs::remove_file(directory.join("synthetic-seed")).unwrap();

        // Rotation changes the authorization domain while the same seed and tree keep their state.
        let key = SigningKey::restore_shrincs(8, &seed, tree).unwrap();
        let classic = SigningKey::generate(Algorithm::Bip340, 8, &mut OsRng).unwrap();
        let policy = Policy::all(
            8,
            vec![classic.public_key().clone(), key.public_key().clone()],
        )
        .unwrap();
        let mut signer = ManagedShrincs::open(&key, &a, &b).unwrap();
        assert_eq!(signer.used_slots(), 2);
        assert!(matches!(
            signer.sign(&old_policy, &intent(2), &mut OsRng),
            Err(ShrincsStateError::Authorization(Error::Epoch))
        ));
        assert_eq!(signer.used_slots(), 2);
        let (last, slot) = signer.sign(&policy, &intent(2), &mut OsRng).unwrap();
        assert_eq!((slot, last.len()), (Some(2), 564));
        let bip = classic.sign(&policy, &intent(2), &mut OsRng).unwrap();
        let encoded = Envelope::assemble(8, vec![last, bip]).unwrap().encode();
        let decoded = Envelope::decode(&encoded).unwrap();
        policy.verify(&intent(2), &decoded).unwrap();
        assert_eq!(
            policy.verify(&intent(3), &decoded),
            Err(Error::BadSignature)
        );
        assert!(Envelope::decode(&encoded[..encoded.len() - 1]).is_err());

        let (fallback, slot) = signer.sign(&policy, &intent(3), &mut OsRng).unwrap();
        assert_eq!((slot, fallback.len()), (None, SL_SIGNATURE_SIZE));
        let bip = classic.sign(&policy, &intent(3), &mut OsRng).unwrap();
        let encoded = Envelope::assemble(8, vec![fallback, bip]).unwrap().encode();
        policy
            .verify(&intent(3), &Envelope::decode(&encoded).unwrap())
            .unwrap();
        drop(signer);
        assert_eq!(ManagedShrincs::open(&key, &a, &b).unwrap().used_slots(), 3);

        let mut damaged = fs::read(&b).unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        fs::write(&b, damaged).unwrap();
        assert!(matches!(
            ManagedShrincs::open(&key, &a, &b),
            Err(ShrincsStateError::InvalidJournal)
        ));
        fs::remove_file(&a).unwrap();
        fs::remove_file(&b).unwrap();
        assert!(ManagedShrincs::open(&key, &a, &b).is_err());
        let restored = key.sign(&policy, &intent(4), &mut OsRng).unwrap();
        assert_eq!(restored.len(), SL_SIGNATURE_SIZE);
        let bip = classic.sign(&policy, &intent(4), &mut OsRng).unwrap();
        policy
            .verify(
                &intent(4),
                &Envelope::assemble(8, vec![restored, bip]).unwrap(),
            )
            .unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
