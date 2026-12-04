//! Immutable signing decisions and terminal close decisions, persisted before use.
//!
//! The directory is a trusted application store. An externally retained recovery
//! pin is still required when restoring backups; copying an old entire store can
//! defeat any disk-only monotonicity scheme. POSIX fsync semantics are required.
use crate::{ChannelDomain, ChannelError, ChannelState, Hash};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MARKER: &[u8] = b"SHZ/PQ06/SigningFence/v1\n";
const CLOSE_DOMAIN: &[u8] = b"SHZ/PQ06/CloseDecision/v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StoredClose {
    pub state_sha256: Hash,
    pub earliest_height: u32,
}

#[derive(Clone)]
pub struct SigningFence {
    root: PathBuf,
}

impl SigningFence {
    /// Create a fresh store once, alongside fresh lab keys. Existing paths fail.
    pub fn create_new(root: impl AsRef<Path>) -> Result<Self, ChannelError> {
        let root = root.as_ref();
        fs::create_dir(root).map_err(|_| ChannelError::SigningStore)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700))
                .map_err(|_| ChannelError::SigningStore)?;
        }
        let mut marker = new_file(&root.join("FORMAT"))?;
        marker
            .write_all(MARKER)
            .and_then(|()| marker.sync_all())
            .map_err(|_| ChannelError::SigningStore)?;
        sync_directory(root)?;
        if let Some(parent) = root.parent() {
            sync_directory(parent)?;
        }
        Self::open_existing(root)
    }
    /// Reopen the existing store. A missing/corrupt directory cannot reset it.
    pub fn open_existing(root: impl AsRef<Path>) -> Result<Self, ChannelError> {
        let root = root.as_ref();
        let meta = fs::symlink_metadata(root).map_err(|_| ChannelError::SigningStore)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(ChannelError::SigningStore);
        }
        let marker = root.join("FORMAT");
        require_regular(&marker)?;
        let mut bytes = Vec::new();
        File::open(marker)
            .map_err(|_| ChannelError::SigningStore)?
            .take(MARKER.len() as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ChannelError::SigningStore)?;
        if bytes != MARKER {
            return Err(ChannelError::SigningStore);
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }
    pub(crate) fn reserve(&self, state: &ChannelState) -> Result<(), ChannelError> {
        let _lock = self.lock_store()?;
        if self.read_close(&state.domain)?.is_some() {
            return Err(ChannelError::Closing);
        }
        let path = self.decision_path(&state.domain, state.sequence);
        let digest = state.digest();
        if let Some(prior) = read_fixed::<32>(&path)? {
            if prior != digest {
                return Err(ChannelError::Equivocation);
            }
            // A previous attempt can have written all bytes before an fsync error.
            sync_file(&path)?;
            sync_directory(&self.root)?;
            return Ok(());
        }
        self.write_decision(&path, &digest)
    }

    /// Inspect both decisions under the same lock used by signers and closers.
    /// A complete next proposal can outlive an older external recovery pin.
    pub(crate) fn status_after(
        &self,
        state: &ChannelState,
    ) -> Result<(Option<Hash>, Option<StoredClose>), ChannelError> {
        let _lock = self.lock_store()?;
        Ok((self.read_next(state)?, self.read_close(&state.domain)?))
    }

    /// Atomically choose close instead of signing a successor. The close record
    /// blocks every later signing reservation in this domain, across handles.
    pub(crate) fn reserve_close(
        &self,
        state: &ChannelState,
        earliest_height: u32,
    ) -> Result<(), ChannelError> {
        let _lock = self.lock_store()?;
        if self.read_next(state)?.is_some() {
            return Err(ChannelError::PendingState);
        }
        let requested = StoredClose {
            state_sha256: state.digest(),
            earliest_height,
        };
        let path = self.close_path(&state.domain);
        if let Some(prior) = self.read_close(&state.domain)? {
            if prior != requested {
                return Err(ChannelError::Recovery);
            }
            sync_file(&path)?;
            sync_directory(&self.root)?;
            return Ok(());
        }
        let mut encoded = requested.state_sha256.to_vec();
        encoded.extend_from_slice(&earliest_height.to_be_bytes());
        encoded.extend_from_slice(&close_checksum(&encoded));
        self.write_decision(&path, &encoded)
    }

    fn read_next(&self, state: &ChannelState) -> Result<Option<Hash>, ChannelError> {
        match state.sequence.checked_add(1) {
            Some(sequence) => read_fixed(&self.decision_path(&state.domain, sequence)),
            None => Ok(None),
        }
    }

    fn read_close(&self, domain: &ChannelDomain) -> Result<Option<StoredClose>, ChannelError> {
        let Some(bytes) = read_fixed::<68>(&self.close_path(domain))? else {
            return Ok(None);
        };
        if bytes[36..] != close_checksum(&bytes[..36]) {
            return Err(ChannelError::SigningStore);
        }
        Ok(Some(StoredClose {
            state_sha256: bytes[..32]
                .try_into()
                .map_err(|_| ChannelError::SigningStore)?,
            earliest_height: u32::from_be_bytes(
                bytes[32..36]
                    .try_into()
                    .map_err(|_| ChannelError::SigningStore)?,
            ),
        }))
    }

    fn decision_path(&self, domain: &ChannelDomain, sequence: u64) -> PathBuf {
        self.root.join(format!(
            "{}-{sequence:020}.decision",
            hex::encode(domain_hash(domain))
        ))
    }

    fn close_path(&self, domain: &ChannelDomain) -> PathBuf {
        self.root
            .join(format!("{}.closing", hex::encode(domain_hash(domain))))
    }

    fn lock_store(&self) -> Result<File, ChannelError> {
        // Recheck the store before interpreting a missing decision as absence.
        Self::open_existing(&self.root)?;
        let marker =
            File::open(self.root.join("FORMAT")).map_err(|_| ChannelError::SigningStore)?;
        marker.lock().map_err(|_| ChannelError::SigningStore)?;
        Ok(marker)
    }

    fn write_decision(&self, path: &Path, bytes: &[u8]) -> Result<(), ChannelError> {
        let mut file = new_file(path)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| ChannelError::SigningStore)?;
        sync_directory(&self.root)
    }
}

fn close_checksum(bytes: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(CLOSE_DOMAIN);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn domain_hash(domain: &ChannelDomain) -> Hash {
    let mut encoded = b"SHZ/PQ06/SigningSlot/v1\0".to_vec();
    for part in [
        domain.chain_genesis,
        domain.deployment,
        domain.channel_id,
        domain.peer_keys[0],
        domain.peer_keys[1],
    ] {
        encoded.extend_from_slice(&part);
    }
    Sha256::digest(encoded).into()
}

fn read_fixed<const N: usize>(path: &Path) -> Result<Option<[u8; N]>, ChannelError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ChannelError::SigningStore),
        Ok(meta) if !meta.is_file() || meta.file_type().is_symlink() => {
            return Err(ChannelError::SigningStore);
        }
        Ok(_) => (),
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| ChannelError::SigningStore)?
        .take(N as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ChannelError::SigningStore)?;
    let exact = bytes.try_into().map_err(|_| ChannelError::SigningStore)?;
    Ok(Some(exact))
}

fn sync_file(path: &Path) -> Result<(), ChannelError> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| ChannelError::SigningStore)
}

fn require_regular(path: &Path) -> Result<(), ChannelError> {
    let meta = fs::symlink_metadata(path).map_err(|_| ChannelError::SigningStore)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(ChannelError::SigningStore);
    }
    Ok(())
}

fn new_file(path: &Path) -> Result<File, ChannelError> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|_| ChannelError::SigningStore)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), ChannelError> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|_| ChannelError::SigningStore)
}
#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), ChannelError> {
    Err(ChannelError::SigningStore)
}
