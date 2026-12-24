//! `shz-whir-receipt` — Zero-CUDA, `#![forbid(unsafe_code)]`, pure-MIT production
//! wire-envelope codec (`SHZW01`), VK pin registry, and fail-closed receipt verifier
//! for SatsHedgeZero's Spartan-WHIR SPARK proof pipeline.
//!
//! # Security & Process Boundary
//! - Mirrors the strict bounded parser and exit-code discipline of `FM06` (`EspressoVM`
//!   native Flock boundary): `0 = accepted`, `2 = parser_rejected`, `3 = crypto_rejected`,
//!   `4 = statement_rejected`.
//! - Carries zero CUDA, Plonky3, or `spartan-whir` dependencies so the root `SatsHedgeZero`
//!   workspace (`shz-cli`, `shz-venue`, CI) can parse, pin, and audit WHIR receipts
//!   headlessly without pulling in heavy prover crates.
//! - Keeps off-chain proof verification strictly distinct from on-chain Bitcoin L1 custody
//!   authorization (`custody_authorized = false`, `bitvm3_onchain_verified = false`,
//!   `mainnet_funded_verdict_binding = false`).
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const SHZW01_MAGIC: &[u8; 8] = b"SHZW01\0\0";
pub const SHZW01_VERSION: u16 = 1;
pub const SHZW01_HEADER_PREFIX_LEN: usize = 80;
pub const SHZW01_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap
pub const SHZW01_MAX_PUBLIC_INPUTS_BYTES: usize = 256 * 1024; // 256 KiB hard cap
pub const SHZW01_MAX_RELATION_ID_LEN: usize = 128;
pub const SHZW01_MAX_PROFILE_ID_LEN: usize = 64;
pub const SHZ_WHIR_RECEIPT_SCHEMA: &str = "shz-whir-proof-receipt/v1";

/// Canonical exit-code taxonomy matching `FM06` (`EspressoVM` native Flock boundary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum VerifyExitCode {
    Accepted = 0,
    ParserRejected = 2,
    CryptoRejected = 3,
    StatementRejected = 4,
}

impl VerifyExitCode {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    pub const fn status_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::ParserRejected => "parser_rejected",
            Self::CryptoRejected => "crypto_rejected",
            Self::StatementRejected => "statement_rejected",
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ShzWhirReceiptError {
    #[error("SHZW01 parser rejected: {0}")]
    ParserRejected(String),
    #[error("SHZW01 cryptographic check rejected: {0}")]
    CryptoRejected(String),
    #[error("SHZW01 statement/policy check rejected: {0}")]
    StatementRejected(String),
}

impl ShzWhirReceiptError {
    pub const fn exit_code(&self) -> VerifyExitCode {
        match self {
            Self::ParserRejected(_) => VerifyExitCode::ParserRejected,
            Self::CryptoRejected(_) => VerifyExitCode::CryptoRejected,
            Self::StatementRejected(_) => VerifyExitCode::StatementRejected,
        }
    }
}

/// Supported production & research WHIR security profiles for SatsHedgeZero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WhirSecurityProfileId {
    #[serde(rename = "r1_f6_4_p16")]
    R1F64P16,
    #[serde(rename = "r2_f6_4_p24")]
    R2F64P24,
    #[serde(rename = "r3_f6_4_p24")]
    R3F64P24,
    #[serde(rename = "r1_f6_4_p16_unique")]
    R1F64P16Unique,
    #[serde(rename = "r2_f6_4_p24_unique")]
    R2F64P24Unique,
    #[serde(rename = "r3_f6_4_p24_unique")]
    R3F64P24Unique,
    #[serde(rename = "recommended")]
    Recommended,
}

impl WhirSecurityProfileId {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "r1_f6_4_p16" | "gc-tuned" | "r1-f6-4-p16" => Some(Self::R1F64P16),
            "r2_f6_4_p24" | "r2-f6-4-p24" => Some(Self::R2F64P24),
            "r3_f6_4_p24" | "r3-f6-4-p24" => Some(Self::R3F64P24),
            "r1_f6_4_p16_unique" | "r1-f6-4-p16-unique" => Some(Self::R1F64P16Unique),
            "r2_f6_4_p24_unique" | "r2-f6-4-p24-unique" => Some(Self::R2F64P24Unique),
            "r3_f6_4_p24_unique" | "r3-f6-4-p24-unique" => Some(Self::R3F64P24Unique),
            "recommended" => Some(Self::Recommended),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R1F64P16 => "r1_f6_4_p16",
            Self::R2F64P24 => "r2_f6_4_p24",
            Self::R3F64P24 => "r3_f6_4_p24",
            Self::R1F64P16Unique => "r1_f6_4_p16_unique",
            Self::R2F64P24Unique => "r2_f6_4_p24_unique",
            Self::R3F64P24Unique => "r3_f6_4_p24_unique",
            Self::Recommended => "recommended",
        }
    }

    pub const fn soundness_assumption(self) -> &'static str {
        match self {
            Self::R1F64P16Unique | Self::R2F64P24Unique | Self::R3F64P24Unique => "UniqueDecoding",
            _ => "JohnsonBound",
        }
    }

    pub const fn classical_security_bits(self) -> u32 {
        116
    }

    pub const fn pow_bits(self) -> u32 {
        match self {
            Self::R1F64P16 | Self::R1F64P16Unique => 16,
            Self::R2F64P24
            | Self::R3F64P24
            | Self::R2F64P24Unique
            | Self::R3F64P24Unique => 24,
            Self::Recommended => 20,
        }
    }
}

/// Strictly bounded canonical `SHZW01` wire envelope wrapping a Spartan-WHIR SPARK proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shzw01Envelope {
    pub version: u16,
    pub flags: u16,
    pub vk_sha256: [u8; 32],
    pub statement_sha256: [u8; 32],
    pub relation_id: String,
    pub profile_id: String,
    pub public_inputs_bytes: Vec<u8>,
    pub proof_bytes: Vec<u8>,
}

fn is_valid_ascii_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| b.is_ascii_graphic())
}

impl Shzw01Envelope {
    pub fn new(
        vk_sha256: [u8; 32],
        statement_sha256: [u8; 32],
        relation_id: impl Into<String>,
        profile: WhirSecurityProfileId,
        public_inputs_bytes: Vec<u8>,
        proof_bytes: Vec<u8>,
    ) -> Result<Self, ShzWhirReceiptError> {
        let env = Self {
            version: SHZW01_VERSION,
            flags: 0,
            vk_sha256,
            statement_sha256,
            relation_id: relation_id.into(),
            profile_id: profile.as_str().to_owned(),
            public_inputs_bytes,
            proof_bytes,
        };
        env.validate_fields()?;
        Ok(env)
    }

    fn validate_fields(&self) -> Result<(), ShzWhirReceiptError> {
        if self.version != SHZW01_VERSION {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "unsupported SHZW01 version {}",
                self.version
            )));
        }
        if self.flags != 0 {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "unsupported non-zero SHZW01 flags 0x{:04x}",
                self.flags
            )));
        }
        if !is_valid_ascii_id(&self.relation_id, SHZW01_MAX_RELATION_ID_LEN) {
            return Err(ShzWhirReceiptError::ParserRejected(
                "invalid relation_id (must be 1..=128 ASCII graphic chars)".to_owned(),
            ));
        }
        if !is_valid_ascii_id(&self.profile_id, SHZW01_MAX_PROFILE_ID_LEN)
            || WhirSecurityProfileId::parse(&self.profile_id)
                .map(|p| p.as_str() != self.profile_id)
                .unwrap_or(true)
        {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "invalid or non-canonical profile_id '{}'",
                self.profile_id
            )));
        }
        if self.public_inputs_bytes.is_empty()
            || self.public_inputs_bytes.len() > SHZW01_MAX_PUBLIC_INPUTS_BYTES
        {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "public_inputs_bytes length {} out of bounds (1..={})",
                self.public_inputs_bytes.len(),
                SHZW01_MAX_PUBLIC_INPUTS_BYTES
            )));
        }
        if self.proof_bytes.is_empty() || self.proof_bytes.len() > SHZW01_MAX_FRAME_BYTES {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "proof_bytes length {} out of bounds (1..={})",
                self.proof_bytes.len(),
                SHZW01_MAX_FRAME_BYTES
            )));
        }
        Ok(())
    }

    /// Encode into strict bounded canonical `SHZW01` wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ShzWhirReceiptError> {
        self.validate_fields()?;
        let body_len = 2usize
            + 2
            + 32
            + 32
            + 2
            + self.relation_id.len()
            + 2
            + self.profile_id.len()
            + 4
            + self.public_inputs_bytes.len()
            + 4
            + self.proof_bytes.len();
        let total_len = 12usize
            .checked_add(body_len)
            .ok_or_else(|| ShzWhirReceiptError::ParserRejected("frame size overflow".to_owned()))?;
        if total_len > SHZW01_MAX_FRAME_BYTES {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "encoded SHZW01 frame {} exceeds {} B cap",
                total_len, SHZW01_MAX_FRAME_BYTES
            )));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(SHZW01_MAGIC);
        out.extend_from_slice(&(body_len as u32).to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.vk_sha256);
        out.extend_from_slice(&self.statement_sha256);
        out.extend_from_slice(&(self.relation_id.len() as u16).to_le_bytes());
        out.extend_from_slice(self.relation_id.as_bytes());
        out.extend_from_slice(&(self.profile_id.len() as u16).to_le_bytes());
        out.extend_from_slice(self.profile_id.as_bytes());
        out.extend_from_slice(&(self.public_inputs_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.public_inputs_bytes);
        out.extend_from_slice(&(self.proof_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.proof_bytes);
        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }

    /// Decode strictly from untrusted bytes with zero unbounded allocations and
    /// mandatory canonical roundtrip equality.
    pub fn decode(raw: &[u8]) -> Result<Self, ShzWhirReceiptError> {
        if raw.len() > SHZW01_MAX_FRAME_BYTES {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "frame length {} exceeds max {}",
                raw.len(),
                SHZW01_MAX_FRAME_BYTES
            )));
        }
        if raw.len() < SHZW01_HEADER_PREFIX_LEN + 12 {
            return Err(ShzWhirReceiptError::ParserRejected(
                "frame shorter than minimum SHZW01 header".to_owned(),
            ));
        }
        if &raw[0..8] != SHZW01_MAGIC {
            return Err(ShzWhirReceiptError::ParserRejected(
                "bad SHZW01 magic header".to_owned(),
            ));
        }
        let declared_body = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        if declared_body != raw.len() - 12 {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "declared body len {} != actual {}",
                declared_body,
                raw.len() - 12
            )));
        }

        let mut pos = 12usize;
        let read_exact = |pos: &mut usize, n: usize| -> Result<&[u8], ShzWhirReceiptError> {
            let end = pos
                .checked_add(n)
                .ok_or_else(|| ShzWhirReceiptError::ParserRejected("cursor overflow".to_owned()))?;
            if end > raw.len() {
                return Err(ShzWhirReceiptError::ParserRejected(
                    "unexpected EOF in SHZW01 frame".to_owned(),
                ));
            }
            let slice = &raw[*pos..end];
            *pos = end;
            Ok(slice)
        };

        let version = u16::from_le_bytes(read_exact(&mut pos, 2)?.try_into().unwrap());
        let flags = u16::from_le_bytes(read_exact(&mut pos, 2)?.try_into().unwrap());
        let vk_sha256: [u8; 32] = read_exact(&mut pos, 32)?.try_into().unwrap();
        let statement_sha256: [u8; 32] = read_exact(&mut pos, 32)?.try_into().unwrap();

        let rel_len = u16::from_le_bytes(read_exact(&mut pos, 2)?.try_into().unwrap()) as usize;
        if rel_len == 0 || rel_len > SHZW01_MAX_RELATION_ID_LEN {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "relation_id length {} out of bounds",
                rel_len
            )));
        }
        let relation_id = std::str::from_utf8(read_exact(&mut pos, rel_len)?)
            .map_err(|_| ShzWhirReceiptError::ParserRejected("relation_id not UTF-8".to_owned()))?
            .to_owned();

        let prof_len = u16::from_le_bytes(read_exact(&mut pos, 2)?.try_into().unwrap()) as usize;
        if prof_len == 0 || prof_len > SHZW01_MAX_PROFILE_ID_LEN {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "profile_id length {} out of bounds",
                prof_len
            )));
        }
        let profile_id = std::str::from_utf8(read_exact(&mut pos, prof_len)?)
            .map_err(|_| ShzWhirReceiptError::ParserRejected("profile_id not UTF-8".to_owned()))?
            .to_owned();

        let pub_len = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
        if pub_len == 0 || pub_len > SHZW01_MAX_PUBLIC_INPUTS_BYTES {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "public_inputs_bytes len {} out of bounds",
                pub_len
            )));
        }
        let public_inputs_bytes = read_exact(&mut pos, pub_len)?.to_vec();

        let proof_len = u32::from_le_bytes(read_exact(&mut pos, 4)?.try_into().unwrap()) as usize;
        if proof_len == 0 || proof_len > SHZW01_MAX_FRAME_BYTES {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "proof_bytes len {} out of bounds",
                proof_len
            )));
        }
        let proof_bytes = read_exact(&mut pos, proof_len)?.to_vec();

        if pos != raw.len() {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "trailing bytes in SHZW01 frame: consumed {} of {}",
                pos,
                raw.len()
            )));
        }

        let env = Self {
            version,
            flags,
            vk_sha256,
            statement_sha256,
            relation_id,
            profile_id,
            public_inputs_bytes,
            proof_bytes,
        };
        env.validate_fields()?;
        if env.encode()? != raw {
            return Err(ShzWhirReceiptError::ParserRejected(
                "SHZW01 non-canonical encoding".to_owned(),
            ));
        }
        Ok(env)
    }

    pub fn vk_sha256_hex(&self) -> String {
        hex::encode(self.vk_sha256)
    }

    pub fn statement_sha256_hex(&self) -> String {
        hex::encode(self.statement_sha256)
    }

    pub fn profile(&self) -> Result<WhirSecurityProfileId, ShzWhirReceiptError> {
        WhirSecurityProfileId::parse(&self.profile_id).ok_or_else(|| {
            ShzWhirReceiptError::ParserRejected(format!("unknown profile '{}'", self.profile_id))
        })
    }
}

/// Explicit honesty flags separating off-chain WHIR proof readiness from L1 Bitcoin custody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhirHonestyFlags {
    pub native_statement_verified: bool,
    pub offchain_whir_proof_verified: bool,
    pub vk_authenticated: bool,
    pub pure_cpu_verifier_zero_cuda: bool,
    pub bitvm3_onchain_verified: bool,
    pub custody_authorized: bool,
    pub mainnet_funded_verdict_binding: bool,
}

/// Canonical machine-readable WHIR verification receipt consumable by `shz-cli`,
/// `shz-venue`, and downstream BitVM / Espresso adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShzWhirReceiptV1 {
    pub schema: String,
    pub status: String,
    pub backend: String,
    pub relation_id: String,
    pub profile_id: String,
    pub soundness_assumption: String,
    pub classical_security_bits: u32,
    pub vk_sha256: String,
    pub statement_sha256: String,
    pub envelope_sha256: String,
    pub envelope_bytes: u64,
    pub proof_bytes: u64,
    pub public_inputs_bytes: u64,
    pub honest_verdict: String,
    pub negative_controls_checked: u32,
    pub negative_controls_rejected: u32,
    pub honesty: WhirHonestyFlags,
}

impl ShzWhirReceiptV1 {
    /// Fail-closed audit of a WHIR verification receipt against expected pinned statement & VK.
    pub fn audit_against_pins(
        &self,
        expected_relation_id: &str,
        expected_vk_sha256: Option<&str>,
        expected_statement_sha256: &str,
    ) -> Result<(), ShzWhirReceiptError> {
        if self.schema != SHZ_WHIR_RECEIPT_SCHEMA {
            return Err(ShzWhirReceiptError::ParserRejected(format!(
                "unexpected receipt schema '{}'",
                self.schema
            )));
        }
        if self.status != "accepted" || self.honest_verdict != "accepted" {
            return Err(ShzWhirReceiptError::CryptoRejected(format!(
                "receipt verdict not accepted (status='{}', honest_verdict='{}')",
                self.status, self.honest_verdict
            )));
        }
        if self.relation_id != expected_relation_id {
            return Err(ShzWhirReceiptError::StatementRejected(format!(
                "relation_id '{}' != expected '{}'",
                self.relation_id, expected_relation_id
            )));
        }
        let prof = WhirSecurityProfileId::parse(&self.profile_id).ok_or_else(|| {
            ShzWhirReceiptError::ParserRejected(format!("unknown profile_id '{}'", self.profile_id))
        })?;
        if self.soundness_assumption != prof.soundness_assumption()
            || self.classical_security_bits != prof.classical_security_bits()
        {
            return Err(ShzWhirReceiptError::StatementRejected(
                "receipt security metadata disagrees with canonical profile".to_owned(),
            ));
        }
        if let Some(pin) = expected_vk_sha256
            && self.vk_sha256 != pin
        {
            return Err(ShzWhirReceiptError::CryptoRejected(format!(
                "vk_sha256 '{}' != expected pin '{}'",
                self.vk_sha256, pin
            )));
        }
        if self.statement_sha256 != expected_statement_sha256 {
            return Err(ShzWhirReceiptError::StatementRejected(format!(
                "statement_sha256 '{}' != expected '{}'",
                self.statement_sha256, expected_statement_sha256
            )));
        }
        if !self.honesty.native_statement_verified
            || !self.honesty.offchain_whir_proof_verified
            || !self.honesty.vk_authenticated
            || !self.honesty.pure_cpu_verifier_zero_cuda
        {
            return Err(ShzWhirReceiptError::CryptoRejected(
                "receipt missing mandatory off-chain verification flags".to_owned(),
            ));
        }
        // Fail closed on unsubstantiated mainnet/custody overclaims:
        if self.honesty.custody_authorized || self.honesty.mainnet_funded_verdict_binding {
            return Err(ShzWhirReceiptError::StatementRejected(
                "off-chain WHIR receipt cannot authorize L1 custody or funded verdict binding"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Execute 16 deterministic malformed `SHZW01` wire-frame negative controls against a valid frame,
/// verifying EVERY mutation fails closed as `ParserRejected` (exit code 2).
pub fn run_shzw01_parser_controls(valid_frame: &[u8]) -> Result<usize, ShzWhirReceiptError> {
    let parsed = Shzw01Envelope::decode(valid_frame)?;
    if parsed.encode()? != valid_frame {
        return Err(ShzWhirReceiptError::ParserRejected(
            "baseline frame failed canonical roundtrip".to_owned(),
        ));
    }

    let mut rejected = 0usize;
    let expect_parser_reject = |label: &str, bytes: &[u8], count: &mut usize| -> Result<(), ShzWhirReceiptError> {
        match Shzw01Envelope::decode(bytes) {
            Err(ShzWhirReceiptError::ParserRejected(_)) => {
                *count += 1;
                Ok(())
            }
            Ok(_) => Err(ShzWhirReceiptError::ParserRejected(format!(
                "parser control '{label}' unexpectedly accepted!"
            ))),
            Err(other) => Err(ShzWhirReceiptError::ParserRejected(format!(
                "parser control '{label}' returned non-parser error: {other}"
            ))),
        }
    };

    // 1. Truncated header (< 8 bytes)
    expect_parser_reject("truncated_magic", &valid_frame[..7], &mut rejected)?;
    // 2. Truncated tail (-1 byte)
    expect_parser_reject("truncated_tail", &valid_frame[..valid_frame.len() - 1], &mut rejected)?;
    // 3. Unannounced trailing byte
    let mut trail = valid_frame.to_vec();
    trail.push(0);
    expect_parser_reject("unannounced_trailing_byte", &trail, &mut rejected)?;
    // 4. Bad magic
    let mut bad_magic = valid_frame.to_vec();
    bad_magic[0] ^= 0xFF;
    expect_parser_reject("bad_magic", &bad_magic, &mut rejected)?;
    // 5. Corrupted declared body length
    let mut bad_len = valid_frame.to_vec();
    bad_len[8..12].fill(0xFF);
    expect_parser_reject("bad_body_len", &bad_len, &mut rejected)?;
    // 6. Unsupported version (2)
    let mut bad_ver = valid_frame.to_vec();
    bad_ver[12..14].copy_from_slice(&2u16.to_le_bytes());
    expect_parser_reject("unsupported_version", &bad_ver, &mut rejected)?;
    // 7. Unsupported non-zero flags
    let mut bad_flags = valid_frame.to_vec();
    bad_flags[14..16].copy_from_slice(&1u16.to_le_bytes());
    expect_parser_reject("non_zero_flags", &bad_flags, &mut rejected)?;
    // 8. Length-announced trailing byte
    let mut extra = valid_frame.to_vec();
    extra.push(0);
    let new_body = (extra.len() - 12) as u32;
    extra[8..12].copy_from_slice(&new_body.to_le_bytes());
    expect_parser_reject("length_announced_trailing_byte", &extra, &mut rejected)?;
    // 9. Oversized frame (> 4 MiB)
    let oversized = vec![0u8; SHZW01_MAX_FRAME_BYTES + 1];
    expect_parser_reject("oversized_frame", &oversized, &mut rejected)?;
    // 10. Zero-length relation_id
    let mut zero_rel = valid_frame.to_vec();
    zero_rel[80..82].copy_from_slice(&0u16.to_le_bytes());
    expect_parser_reject("zero_relation_len", &zero_rel, &mut rejected)?;
    // 11. Non-ASCII graphic byte inside relation_id
    let mut bad_rel_char = valid_frame.to_vec();
    bad_rel_char[82] = b' ';
    expect_parser_reject("space_in_relation_id", &bad_rel_char, &mut rejected)?;
    // 12. Unknown profile_id (valid length/framing, bogus profile)
    let mut bad_prof_env = parsed.clone();
    bad_prof_env.profile_id = "bogus_profile_x9".to_owned();
    let mut bad_prof_raw = Vec::new();
    let prof_body = 2 + 2 + 32 + 32 + 2 + bad_prof_env.relation_id.len() + 2 + bad_prof_env.profile_id.len()
        + 4 + bad_prof_env.public_inputs_bytes.len() + 4 + bad_prof_env.proof_bytes.len();
    bad_prof_raw.extend_from_slice(SHZW01_MAGIC);
    bad_prof_raw.extend_from_slice(&(prof_body as u32).to_le_bytes());
    bad_prof_raw.extend_from_slice(&1u16.to_le_bytes());
    bad_prof_raw.extend_from_slice(&0u16.to_le_bytes());
    bad_prof_raw.extend_from_slice(&bad_prof_env.vk_sha256);
    bad_prof_raw.extend_from_slice(&bad_prof_env.statement_sha256);
    bad_prof_raw.extend_from_slice(&(bad_prof_env.relation_id.len() as u16).to_le_bytes());
    bad_prof_raw.extend_from_slice(bad_prof_env.relation_id.as_bytes());
    bad_prof_raw.extend_from_slice(&(bad_prof_env.profile_id.len() as u16).to_le_bytes());
    bad_prof_raw.extend_from_slice(bad_prof_env.profile_id.as_bytes());
    bad_prof_raw.extend_from_slice(&(bad_prof_env.public_inputs_bytes.len() as u32).to_le_bytes());
    bad_prof_raw.extend_from_slice(&bad_prof_env.public_inputs_bytes);
    bad_prof_raw.extend_from_slice(&(bad_prof_env.proof_bytes.len() as u32).to_le_bytes());
    bad_prof_raw.extend_from_slice(&bad_prof_env.proof_bytes);
    expect_parser_reject("unknown_profile_id", &bad_prof_raw, &mut rejected)?;
    // 13. Non-canonical profile alias ("gc-tuned" instead of "r1_f6_4_p16")
    let mut alias_raw = Vec::new();
    let alias_prof = "gc-tuned";
    let alias_body = 2 + 2 + 32 + 32 + 2 + parsed.relation_id.len() + 2 + alias_prof.len()
        + 4 + parsed.public_inputs_bytes.len() + 4 + parsed.proof_bytes.len();
    alias_raw.extend_from_slice(SHZW01_MAGIC);
    alias_raw.extend_from_slice(&(alias_body as u32).to_le_bytes());
    alias_raw.extend_from_slice(&1u16.to_le_bytes());
    alias_raw.extend_from_slice(&0u16.to_le_bytes());
    alias_raw.extend_from_slice(&parsed.vk_sha256);
    alias_raw.extend_from_slice(&parsed.statement_sha256);
    alias_raw.extend_from_slice(&(parsed.relation_id.len() as u16).to_le_bytes());
    alias_raw.extend_from_slice(parsed.relation_id.as_bytes());
    alias_raw.extend_from_slice(&(alias_prof.len() as u16).to_le_bytes());
    alias_raw.extend_from_slice(alias_prof.as_bytes());
    alias_raw.extend_from_slice(&(parsed.public_inputs_bytes.len() as u32).to_le_bytes());
    alias_raw.extend_from_slice(&parsed.public_inputs_bytes);
    alias_raw.extend_from_slice(&(parsed.proof_bytes.len() as u32).to_le_bytes());
    alias_raw.extend_from_slice(&parsed.proof_bytes);
    expect_parser_reject("non_canonical_profile_alias", &alias_raw, &mut rejected)?;
    // 14. Empty public_inputs_bytes
    let mut empty_pub = Vec::new();
    let ep_body = 2 + 2 + 32 + 32 + 2 + parsed.relation_id.len() + 2 + parsed.profile_id.len()
        + 4 + 4 + parsed.proof_bytes.len();
    empty_pub.extend_from_slice(SHZW01_MAGIC);
    empty_pub.extend_from_slice(&(ep_body as u32).to_le_bytes());
    empty_pub.extend_from_slice(&1u16.to_le_bytes());
    empty_pub.extend_from_slice(&0u16.to_le_bytes());
    empty_pub.extend_from_slice(&parsed.vk_sha256);
    empty_pub.extend_from_slice(&parsed.statement_sha256);
    empty_pub.extend_from_slice(&(parsed.relation_id.len() as u16).to_le_bytes());
    empty_pub.extend_from_slice(parsed.relation_id.as_bytes());
    empty_pub.extend_from_slice(&(parsed.profile_id.len() as u16).to_le_bytes());
    empty_pub.extend_from_slice(parsed.profile_id.as_bytes());
    empty_pub.extend_from_slice(&0u32.to_le_bytes());
    empty_pub.extend_from_slice(&(parsed.proof_bytes.len() as u32).to_le_bytes());
    empty_pub.extend_from_slice(&parsed.proof_bytes);
    expect_parser_reject("empty_public_inputs", &empty_pub, &mut rejected)?;
    // 15. Empty proof_bytes
    let mut empty_proof = Vec::new();
    let epr_body = 2 + 2 + 32 + 32 + 2 + parsed.relation_id.len() + 2 + parsed.profile_id.len()
        + 4 + parsed.public_inputs_bytes.len() + 4;
    empty_proof.extend_from_slice(SHZW01_MAGIC);
    empty_proof.extend_from_slice(&(epr_body as u32).to_le_bytes());
    empty_proof.extend_from_slice(&1u16.to_le_bytes());
    empty_proof.extend_from_slice(&0u16.to_le_bytes());
    empty_proof.extend_from_slice(&parsed.vk_sha256);
    empty_proof.extend_from_slice(&parsed.statement_sha256);
    empty_proof.extend_from_slice(&(parsed.relation_id.len() as u16).to_le_bytes());
    empty_proof.extend_from_slice(parsed.relation_id.as_bytes());
    empty_proof.extend_from_slice(&(parsed.profile_id.len() as u16).to_le_bytes());
    empty_proof.extend_from_slice(parsed.profile_id.as_bytes());
    empty_proof.extend_from_slice(&(parsed.public_inputs_bytes.len() as u32).to_le_bytes());
    empty_proof.extend_from_slice(&parsed.public_inputs_bytes);
    empty_proof.extend_from_slice(&0u32.to_le_bytes());
    expect_parser_reject("empty_proof_bytes", &empty_proof, &mut rejected)?;
    // 16. Proof length exceeds actual remaining bytes
    let mut trunc_proof = valid_frame.to_vec();
    let proof_len_off = 80 + 2 + parsed.relation_id.len() + 2 + parsed.profile_id.len() + 4 + parsed.public_inputs_bytes.len();
    let bogus_proof_len = (parsed.proof_bytes.len() + 10) as u32;
    trunc_proof[proof_len_off..proof_len_off + 4].copy_from_slice(&bogus_proof_len.to_le_bytes());
    expect_parser_reject("truncated_proof_len_mismatch", &trunc_proof, &mut rejected)?;

    Ok(rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_envelope() -> Shzw01Envelope {
        Shzw01Envelope::new(
            sha256_bytes(b"vk-sample"),
            sha256_bytes(b"stmt-sample"),
            "shz/espresso-release/v1",
            WhirSecurityProfileId::R2F64P24,
            vec![1, 2, 3, 4, 5, 6, 7, 8],
            vec![9, 8, 7, 6, 5, 4, 3, 2, 1],
        )
        .expect("valid sample envelope")
    }

    #[test]
    fn shzw01_roundtrip_and_16_parser_controls() {
        let env = sample_envelope();
        let bytes = env.encode().expect("encode");
        let decoded = Shzw01Envelope::decode(&bytes).expect("decode");
        assert_eq!(decoded, env);
        let rejected = run_shzw01_parser_controls(&bytes).expect("all 16 parser controls pass");
        assert_eq!(rejected, 16);
    }

    #[test]
    fn receipt_audit_accepts_honest_and_rejects_tamper_or_overclaim() {
        let env = sample_envelope();
        let frame = env.encode().unwrap();
        let receipt = ShzWhirReceiptV1 {
            schema: SHZ_WHIR_RECEIPT_SCHEMA.to_owned(),
            status: "accepted".to_owned(),
            backend: "gpu".to_owned(),
            relation_id: env.relation_id.clone(),
            profile_id: env.profile_id.clone(),
            soundness_assumption: "JohnsonBound".to_owned(),
            classical_security_bits: 116,
            vk_sha256: env.vk_sha256_hex(),
            statement_sha256: env.statement_sha256_hex(),
            envelope_sha256: sha256_hex(&frame),
            envelope_bytes: frame.len() as u64,
            proof_bytes: env.proof_bytes.len() as u64,
            public_inputs_bytes: env.public_inputs_bytes.len() as u64,
            honest_verdict: "accepted".to_owned(),
            negative_controls_checked: 16,
            negative_controls_rejected: 16,
            honesty: WhirHonestyFlags {
                native_statement_verified: true,
                offchain_whir_proof_verified: true,
                vk_authenticated: true,
                pure_cpu_verifier_zero_cuda: true,
                bitvm3_onchain_verified: false,
                custody_authorized: false,
                mainnet_funded_verdict_binding: false,
            },
        };
        receipt
            .audit_against_pins(
                &env.relation_id,
                Some(&env.vk_sha256_hex()),
                &env.statement_sha256_hex(),
            )
            .expect("honest receipt accepted");

        // Wrong VK pin -> CryptoRejected (exit 3)
        let err = receipt
            .audit_against_pins(&env.relation_id, Some("00".repeat(32).as_str()), &env.statement_sha256_hex())
            .unwrap_err();
        assert_eq!(err.exit_code(), VerifyExitCode::CryptoRejected);

        // Wrong statement -> StatementRejected (exit 4)
        let err = receipt
            .audit_against_pins(&env.relation_id, Some(&env.vk_sha256_hex()), &"ff".repeat(32))
            .unwrap_err();
        assert_eq!(err.exit_code(), VerifyExitCode::StatementRejected);

        // Fraudulent custody_authorized = true -> StatementRejected (exit 4)
        let mut overclaim = receipt.clone();
        overclaim.honesty.custody_authorized = true;
        let err = overclaim
            .audit_against_pins(&env.relation_id, None, &env.statement_sha256_hex())
            .unwrap_err();
        assert_eq!(err.exit_code(), VerifyExitCode::StatementRejected);
    }
}

