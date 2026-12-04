//! The trading-key halves of a wallet certificate are checked before append and on replay.
use super::super::wallet_link::{WalletIdentity, WalletLinkClaim, wallet_link_intent};
use super::{DurableTieredRouter, Event, State, TierReject};

impl State {
    pub(super) fn check_pq_wallet_link(
        &self,
        claim: &WalletLinkClaim,
        authorization: &str,
    ) -> Result<(), TierReject> {
        let policy = self
            .pq_orders
            .get(&claim.owner)
            .ok_or(TierReject::Signature)?;
        if claim.issued_us >= claim.expires_us {
            return Err(TierReject::Clock);
        }
        if let Some(prior) = self.pq_wallet_links.get(&claim.owner)
            && (claim.wallet != prior.wallet || claim.expires_us <= prior.expires_us)
        {
            return Err(TierReject::Replay);
        }
        let wallet_key_valid = match &claim.wallet {
            WalletIdentity::Nostr(key) => shz_dlc::lift_x_even(key).is_ok(),
            WalletIdentity::Lnurl(key) => {
                key.len() == 33 && k256::PublicKey::from_sec1_bytes(key).is_ok()
            }
        };
        if !wallet_key_valid {
            return Err(TierReject::Signature);
        }
        let message = claim.digest(&self.router.config().scope.network);
        shz_dlc::bip340_verify(&claim.owner, &message, &claim.signature)
            .map_err(|_| TierReject::Signature)?;
        policy
            .verify_intent(
                &wallet_link_intent(self.config, claim.owner, &message),
                authorization,
            )
            .map_err(|_| TierReject::Signature)
    }
}

impl DurableTieredRouter {
    /// Preserve only the latest certificate per trading key in the replayed view.
    pub fn pq_wallet_links(&self) -> super::D<impl Iterator<Item = &WalletLinkClaim>> {
        self.ready()?;
        Ok(self.state.pq_wallet_links.values())
    }

    pub fn record_pq_wallet_link(
        &mut self,
        claim: WalletLinkClaim,
        authorization: &str,
    ) -> super::D<()> {
        self.record(Event::PqWalletLink {
            claim,
            authorization: authorization.to_owned(),
        })?;
        Ok(())
    }
}
