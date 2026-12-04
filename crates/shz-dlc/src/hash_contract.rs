//! Oracle commitments and inverse-payoff partitions for the Hash Discreet Contract.

use std::collections::BTreeSet;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shz_margin::{
    CompressedCetRange, InverseContractSpec, MarginError, compress_cet_ranges_bounded,
};
use thiserror::Error;
use zeroize::Zeroizing;

pub type Hash = [u8; 32];
pub const MEMBERS: usize = 5;
pub const QUORUM: usize = 4;
pub const MAX_CETS: usize = 65_536;
pub const TIME_LOCK_THRESHOLD: u32 = 500_000_000;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid or mismatched oracle event")]
    Event,
    #[error("invalid dyadic outcome prefix")]
    Prefix,
    #[error("incomplete, mispriced or overlapping CET partition")]
    Partition,
    #[error("invalid or unpinned oracle commitment manifest")]
    Manifest,
    #[error("price is outside the positive integer event domain")]
    Price,
    #[error("release is before event maturity")]
    Early,
    #[error("invalid opening or fewer than four distinct matching openings")]
    Opening,
    #[error(transparent)]
    Margin(#[from] MarginError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub deployment: Hash,
    pub id: Hash,
    pub roster_epoch: u64,
    pub price_bits: u8,
    pub maturity_height: u32,
}

impl Event {
    pub fn validate(&self) -> Result<(), Error> {
        if self.deployment == [0; 32]
            || self.id == [0; 32]
            || self.roster_epoch == 0
            || !(4..=30).contains(&self.price_bits)
            || !(1..TIME_LOCK_THRESHOLD).contains(&self.maturity_height)
        {
            return Err(Error::Event);
        }
        Ok(())
    }

    fn validate_price(&self, price: u64) -> Result<(), Error> {
        self.validate()?;
        if price == 0 || price >= 1u64 << self.price_bits {
            return Err(Error::Price);
        }
        Ok(())
    }

    pub fn encode(&self) -> [u8; 77] {
        let mut bytes = [0; 77];
        bytes[..32].copy_from_slice(&self.deployment);
        bytes[32..64].copy_from_slice(&self.id);
        bytes[64..72].copy_from_slice(&self.roster_epoch.to_be_bytes());
        bytes[72] = self.price_bits;
        bytes[73..].copy_from_slice(&self.maturity_height.to_be_bytes());
        bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prefix {
    pub start: u64,
    pub depth: u8,
}

impl Prefix {
    pub fn bounds(&self, width: u8) -> Result<(u64, u64), Error> {
        if !(4..=30).contains(&width)
            || !(1..=width).contains(&self.depth)
            || self.start >= 1u64 << width
        {
            return Err(Error::Prefix);
        }
        let count = 1u64 << (width - self.depth);
        if !self.start.is_multiple_of(count) {
            return Err(Error::Prefix);
        }
        Ok((self.start, self.start + count - 1))
    }

    pub fn for_range(range: &CompressedCetRange, width: u8) -> Result<Self, Error> {
        let depth = u8::try_from(range.prefix_bits.len()).map_err(|_| Error::Prefix)?;
        let prefix = Self {
            start: range.min_price_usd,
            depth,
        };
        let (_, end) = prefix.bounds(width)?;
        let bits = range.prefix_bits.iter().try_fold(0u64, |bits, digit| {
            if *digit > 1 {
                return Err(Error::Prefix);
            }
            Ok((bits << 1) | u64::from(*digit))
        })?;
        if end != range.max_price_usd || prefix.start >> (width - depth) != bits {
            return Err(Error::Prefix);
        }
        Ok(prefix)
    }

    fn encode(&self) -> [u8; 9] {
        let mut bytes = [0; 9];
        bytes[..8].copy_from_slice(&self.start.to_be_bytes());
        bytes[8] = self.depth;
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub prefix: Prefix,
    pub locks: [Hash; MEMBERS],
}

pub struct Manifest {
    event: Event,
    entries: Vec<Entry>,
    root: Hash,
}

impl Manifest {
    pub fn new(event: Event, mut entries: Vec<Entry>) -> Result<Self, Error> {
        event.validate()?;
        if entries.is_empty() || entries.len() > MAX_CETS {
            return Err(Error::Manifest);
        }
        entries.sort_unstable_by_key(|entry| entry.prefix);
        if entries
            .windows(2)
            .any(|pair| pair[0].prefix == pair[1].prefix)
        {
            return Err(Error::Manifest);
        }
        let mut used = BTreeSet::new();
        let mut hasher = Sha256::new();
        hasher.update(b"SHZ/HashDLC/manifest/v1\0");
        hasher.update(event.encode());
        hasher.update((entries.len() as u32).to_be_bytes());
        for entry in &entries {
            entry.prefix.bounds(event.price_bits)?;
            hasher.update(entry.prefix.encode());
            for lock in &entry.locks {
                if *lock == [0; 32] || !used.insert(*lock) {
                    return Err(Error::Manifest);
                }
                hasher.update(lock);
            }
        }
        Ok(Self {
            event,
            entries,
            root: hasher.finalize().into(),
        })
    }

    pub fn event(&self) -> Event {
        self.event
    }
    pub fn root(&self) -> Hash {
        self.root
    }
    pub fn canonical_len(&self) -> usize {
        b"SHZ/HashDLC/manifest/v1\0".len()
            + self.event.encode().len()
            + 4
            + self.entries.len() * (9 + MEMBERS * 32)
    }
    /// A member signs the manifest announcement only after checking its own column.
    pub fn verify_member(&self, key: &OpeningKey) -> Result<(), Error> {
        let index = usize::from(key.member() - 1);
        for entry in &self.entries {
            if key.commitment(&self.event, entry.prefix)? != entry.locks[index] {
                return Err(Error::Manifest);
            }
        }
        Ok(())
    }
    pub fn entry(&self, prefix: Prefix) -> Result<&Entry, Error> {
        let index = self
            .entries
            .binary_search_by_key(&prefix, |entry| entry.prefix)
            .map_err(|_| Error::Manifest)?;
        Ok(&self.entries[index])
    }

    pub fn check_openings(
        &self,
        prefix: Prefix,
        price: u64,
        block_height: u32,
        openings: &[Option<Hash>; MEMBERS],
    ) -> Result<(), Error> {
        check_openings(
            &self.event,
            self.entry(prefix)?,
            price,
            block_height,
            openings,
        )
    }
}

pub fn check_openings(
    event: &Event,
    entry: &Entry,
    price: u64,
    block_height: u32,
    openings: &[Option<Hash>; MEMBERS],
) -> Result<(), Error> {
    event.validate_price(price)?;
    if block_height < event.maturity_height {
        return Err(Error::Early);
    }
    let (start, end) = entry.prefix.bounds(event.price_bits)?;
    if !(start..=end).contains(&price) {
        return Err(Error::Prefix);
    }
    let mut count = 0;
    for (opening, expected) in openings.iter().zip(&entry.locks) {
        if let Some(opening) = opening {
            if &hash_opening(opening) != expected {
                return Err(Error::Opening);
            }
            count += 1;
        }
    }
    if count < QUORUM {
        return Err(Error::Opening);
    }
    Ok(())
}

pub struct OpeningKey {
    member: u8,
    secret: Zeroizing<Hash>,
}

impl OpeningKey {
    pub fn new(member: u8, secret: Hash) -> Result<Self, Error> {
        if !(1..=MEMBERS as u8).contains(&member) || secret == [0; 32] {
            return Err(Error::Opening);
        }
        Ok(Self {
            member,
            secret: Zeroizing::new(secret),
        })
    }

    pub fn member(&self) -> u8 {
        self.member
    }

    pub fn commitment(&self, event: &Event, prefix: Prefix) -> Result<Hash, Error> {
        Ok(hash_opening(&self.derive(event, prefix)?))
    }

    /// The caller supplies the member's durably approved event outcome.
    pub fn release(
        &self,
        event: &Event,
        prefix: Prefix,
        price: u64,
        height: u32,
    ) -> Result<Hash, Error> {
        event.validate_price(price)?;
        if height < event.maturity_height {
            return Err(Error::Early);
        }
        let (start, end) = prefix.bounds(event.price_bits)?;
        if !(start..=end).contains(&price) {
            return Err(Error::Prefix);
        }
        self.derive(event, prefix)
    }

    fn derive(&self, event: &Event, prefix: Prefix) -> Result<Hash, Error> {
        event.validate()?;
        prefix.bounds(event.price_bits)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&*self.secret).expect("32-byte HMAC key");
        mac.update(b"SHZ/HashDLC/opening/v1\0");
        mac.update(&event.encode());
        mac.update(&[self.member]);
        mac.update(&prefix.encode());
        Ok(mac.finalize().into_bytes().into())
    }
}

fn hash_opening(opening: &Hash) -> Hash {
    Sha256::digest(opening).into()
}

pub struct Partition {
    event: Event,
    contract: InverseContractSpec,
    max_error_sats: u64,
    ranges: Vec<CompressedCetRange>,
}

impl Partition {
    pub fn compress(
        event: Event,
        contract: InverseContractSpec,
        max_error_sats: u64,
    ) -> Result<Self, Error> {
        validate_economics(&event, &contract)?;
        let ranges =
            compress_cet_ranges_bounded(&contract, event.price_bits, max_error_sats, MAX_CETS)?;
        Self::checked(event, contract, max_error_sats, ranges)
    }

    pub fn checked(
        event: Event,
        contract: InverseContractSpec,
        max_error_sats: u64,
        ranges: Vec<CompressedCetRange>,
    ) -> Result<Self, Error> {
        validate_economics(&event, &contract)?;
        if ranges.len() < 2 || ranges.len() > MAX_CETS {
            return Err(Error::Partition);
        }
        let mut next = 0;
        for range in &ranges {
            Prefix::for_range(range, event.price_bits)?;
            if range.min_price_usd != next {
                return Err(Error::Partition);
            }
            let low = contract.payout_at_price(range.min_price_usd).long_sats;
            let high = contract.payout_at_price(range.max_price_usd).long_sats;
            let midpoint = ((u128::from(low) + u128::from(high)) / 2) as u64;
            let payout = &range.payout;
            if payout.long_sats != midpoint
                || payout.short_sats != contract.total_collateral_sats() - midpoint
                || payout.protocol_fee_sats != 0
                || (high - low).div_ceil(2) > max_error_sats
            {
                return Err(Error::Partition);
            }
            next = range.max_price_usd + 1;
        }
        if next != 1u64 << event.price_bits {
            return Err(Error::Partition);
        }
        Ok(Self {
            event,
            contract,
            max_error_sats,
            ranges,
        })
    }

    pub fn event(&self) -> Event {
        self.event
    }
    pub fn contract(&self) -> &InverseContractSpec {
        &self.contract
    }
    pub fn max_error_sats(&self) -> u64 {
        self.max_error_sats
    }
    pub fn ranges(&self) -> &[CompressedCetRange] {
        &self.ranges
    }
    pub fn index(&self, price: u64) -> Result<usize, Error> {
        self.event.validate_price(price)?;
        Ok(self
            .ranges
            .partition_point(|range| range.max_price_usd < price))
    }
}

fn validate_economics(event: &Event, contract: &InverseContractSpec) -> Result<(), Error> {
    event.validate()?;
    contract.validate_v0()?;
    if contract.entry_price_usd >= 1u64 << event.price_bits {
        return Err(Error::Price);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shz_margin::{CollateralAsset, ZeroFeePolicy};

    fn event() -> Event {
        Event {
            deployment: [1; 32],
            id: [2; 32],
            roster_epoch: 1,
            price_bits: 8,
            maturity_height: 200,
        }
    }

    #[test]
    fn distinct_prefixes_and_events_have_independent_openings() {
        let event = event();
        let prefix = Prefix {
            start: 64,
            depth: 2,
        };
        let sibling = Prefix { start: 0, depth: 2 };
        let keys = [1, 2, 3, 4, 5].map(|member| OpeningKey::new(member, [member; 32]).unwrap());
        let entries = [prefix, sibling].map(|prefix| Entry {
            prefix,
            locks: keys
                .each_ref()
                .map(|key| key.commitment(&event, prefix).unwrap()),
        });
        let manifest = Manifest::new(event, entries.to_vec()).unwrap();
        let reversed = Manifest::new(event, entries.iter().rev().cloned().collect()).unwrap();
        assert_eq!(manifest.root(), reversed.root());
        assert!(manifest.verify_member(&keys[0]).is_ok());
        assert!(
            manifest
                .verify_member(&OpeningKey::new(1, [99; 32]).unwrap())
                .is_err()
        );
        let mut opens = keys
            .each_ref()
            .map(|key| Some(key.release(&event, prefix, 72, 200).unwrap()));
        opens[0] = None;
        assert!(manifest.check_openings(prefix, 72, 200, &opens).is_ok());
        assert!(matches!(
            manifest.check_openings(prefix, 72, 199, &opens),
            Err(Error::Early)
        ));
        assert!(matches!(
            manifest.check_openings(sibling, 40, 200, &opens),
            Err(Error::Opening)
        ));
        assert!(matches!(
            manifest.check_openings(prefix, 40, 200, &opens),
            Err(Error::Prefix)
        ));
        let other = Event {
            id: [3; 32],
            ..event
        };
        assert_ne!(
            keys[1].commitment(&other, prefix).unwrap(),
            entries[0].locks[1]
        );
        opens[3] = None;
        assert!(matches!(
            manifest.check_openings(prefix, 72, 200, &opens),
            Err(Error::Opening)
        ));
        let mut repeated = entries;
        repeated[1].locks[1] = repeated[0].locks[1];
        assert!(matches!(
            Manifest::new(event, repeated.to_vec()),
            Err(Error::Manifest)
        ));
    }

    #[test]
    fn payout_validation_reuses_the_inverse_partition_and_rejects_tampering() {
        let event = event();
        let contract = InverseContractSpec {
            usd_notional: 2,
            entry_price_usd: 128,
            long_margin_sats: 300_000,
            short_margin_sats: 500_000,
            collateral: CollateralAsset::VanillaBtc,
            fee_policy: ZeroFeePolicy::ZERO,
        };
        let partition = Partition::compress(event, contract.clone(), 10_000).unwrap();
        for price in 1..256 {
            let range = &partition.ranges()[partition.index(price).unwrap()];
            let payout = contract.payout_at_price(price);
            assert!(range.payout.long_sats.abs_diff(payout.long_sats) <= 10_000);
            assert_eq!(range.payout.long_sats + range.payout.short_sats, 800_000);
        }
        assert!(partition.index(256).is_err());
        let mut ranges = partition.ranges().to_vec();
        ranges[0].payout.long_sats += 1;
        ranges[0].payout.short_sats -= 1;
        assert!(matches!(
            Partition::checked(event, contract.clone(), 10_000, ranges),
            Err(Error::Partition)
        ));
        assert!(matches!(
            compress_cet_ranges_bounded(&contract, 8, 10_000, 1),
            Err(MarginError::CetLimit)
        ));
    }
}
