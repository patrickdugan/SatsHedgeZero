//! Trading-key certificates for wallet authentication at the venue.
use super::Key;
use serde::{Deserialize, Serialize};
use shz_dlc::{Bip340Signature, tagged_hash};

/// The message both the wallet (inside its proof) and the trading key authorize.
pub fn link_hash(
    network: &Key,
    kind: &str,
    wallet: &[u8],
    trade_key: &Key,
    nonce: &Key,
    expires_us: u64,
) -> Key {
    let mut payload = Vec::new();
    payload.extend_from_slice(network);
    payload.push(kind.len() as u8);
    payload.extend_from_slice(kind.as_bytes());
    payload.push(wallet.len() as u8);
    payload.extend_from_slice(wallet);
    payload.extend_from_slice(trade_key);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&expires_us.to_le_bytes());
    tagged_hash(b"SHZ/VENUE/WALLET-LINK/V1", &payload)
}

/// The venue checks the external wallet's Nostr or LUD-04 proof before recording a claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalletIdentity {
    Nostr(Key),
    Lnurl(Vec<u8>),
}

impl WalletIdentity {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Nostr(_) => "nostr",
            Self::Lnurl(_) => "lnurl",
        }
    }

    pub fn key(&self) -> &[u8] {
        match self {
            Self::Nostr(key) => key,
            Self::Lnurl(key) => key,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WalletLinkClaim {
    pub owner: Key,
    pub wallet: WalletIdentity,
    pub nonce: Key,
    pub issued_us: u64,
    pub expires_us: u64,
    pub signature: Bip340Signature,
}

impl WalletLinkClaim {
    pub fn digest(&self, network: &Key) -> Key {
        link_hash(
            network,
            self.wallet.kind(),
            self.wallet.key(),
            &self.owner,
            &self.nonce,
            self.expires_us,
        )
    }
}

#[cfg(feature = "pq-authorization")]
pub fn wallet_link_intent<'a>(
    deployment: Key,
    owner: Key,
    digest: &'a Key,
) -> shz_pq_signatures::Intent<'a> {
    shz_pq_signatures::Intent {
        deployment,
        principal: owner,
        request_id: *digest,
        action: shz_pq_signatures::Action::WalletLink,
        payload: digest,
    }
}
