//! Wrap-free KoalaBear R1CS BIP-340 Schnorr verifier over secp256k1 (zero extra crates).
//!
//! Resolves SHZ-AUCTION-02 Blocker 1 by bringing REAL Bitcoin BIP-340 / FROST aggregate
//! authorizations and DLC oracle attestations INSIDE the Spartan-WHIR R1CS circuit!
//!
//! Cryptographic soundness properties:
//! - Exact secp256k1 field arithmetic (`p = 2^256 - 2^32 - 977`) using 22 unsigned 12-bit limbs
//!   (`B = 2^12 = 4096`, `p(X) = 16 X^21 - 256 X^2 - 977`) with 43-point Lagrange polynomial
//!   identity checks (`x_j = 0..=42`) over KoalaBear (`P_KOALA = 2,130,706,433`).
//! - Unconditional zero-wrap soundness proof over `\mathbb{Z}`: for ANY adversarial witness
//!   satisfying the bit-range checks, every error-polynomial coefficient satisfies
//!   `|e_k| <= 894,212,929 < 0.42 * P_KOALA`, so `e_k == 0 (mod P_KOALA) ==> e_k == 0` in `\mathbb{Z}`.
//! - Exact 14-constraint `< SECP_P` check, exact 11-constraint deterministic `x1 != x2` guard,
//!   exact `s < SECP_N`, exact `e = int(tagged_hash("BIP0340/challenge", r || pk || msg)) mod n`
//!   using the compile-time 64-byte midstate (`0x9cecba11, ...`), and `R.y` even + `R.x == r`.
//! - Supports BOTH pinned-key verification (`bip340_verify_pinned_r1cs`, `w=7` fixed-base tables
//!   with hash-to-curve offsets `H_G, H_P` — ideal for pinned `pk_oracle` and `pk_frost_vault`)
//!   AND unpinned arbitrary-participant verification (`bip340_verify_dynamic_r1cs`, in-circuit
//!   `y^2 = x^3 + 7` lift_x + 4-bit dynamic scalar mul).
//! - Verified bit-for-bit against official BIP-340 CSV test vectors 0, 1, 2, 3 and 8 adversarial
//!   forgeries.

use p3_field::{Field, PrimeCharacteristicRing};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use spartan_whir::{R1csShape, R1csWitness, engine::F};

use crate::r1cs::{Bit, Builder, Byte, bind_equal_bits};

pub const REL_BIP340_SINGLE_V1_ID: &str = "experimental/shz-bip340-single/v1";
pub const REL_BIP340_ORACLE_FROST_AUTH_V1_ID: &str =
    "experimental/shz-bip340-oracle-frost-auth/v1";
pub const REL_BIP340_DYNAMIC_PUBKEY_V1_ID: &str = "experimental/shz-bip340-dynamic-pubkey/v1";

/// Precomputed SHA-256 midstate after compressing the constant 64-byte BIP-340 tag block
/// `SHA256("BIP0340/challenge") || SHA256("BIP0340/challenge")`.
pub const BIP0340_CHALLENGE_MIDSTATE: [u32; 8] = [
    0x9cecba11, 0x23925381, 0x11679112, 0xd1627e0f, 0x97c87550, 0x003cc765, 0x90f61164, 0x33e9b66a,
];

// secp256k1 field prime: p = 2^256 - 2^32 - 977
pub const SECP_P: [u64; 4] = [
    0xFFFFFFFEFFFFFC2F,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
];

// secp256k1 group order: n = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
pub const SECP_N: [u64; 4] = [
    0xBFD25E8CD0364141,
    0xBAAEDCE6AF48A03B,
    0xFFFFFFFFFFFFFFFE,
    0xFFFFFFFFFFFFFFFF,
];

// Generator G (x, y) in little-endian 64-bit limbs
pub const SECP_GX: [u64; 4] = [
    0x59F2815B16F81798,
    0x029BFCDB2DCE28D9,
    0x55A06295CE870B07,
    0x79BE667EF9DCBBAC,
];
pub const SECP_GY: [u64; 4] = [
    0x9C47D08FFB10D4B8,
    0xFD17B448A6855419,
    0x5DA4FBFC0E1108A8,
    0x483ADA7726A3C465,
];

const SQRT_EXP: [u64; 4] = [
    0xFFFFFFFFBFFFFF0C,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
    0x3FFFFFFFFFFFFFFF,
];

const P_MINUS_2: [u64; 4] = [
    0xFFFFFFFEFFFFFC2D,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
    0xFFFFFFFFFFFFFFFF,
];

const ZERO256: [u64; 4] = [0, 0, 0, 0];
const ONE256: [u64; 4] = [1, 0, 0, 0];

/// Tight proven carry bit-widths for `Fp22` multiplication equations (`sum = 698` bits).
/// Worst-case adversarial error polynomial coefficient `|e_k| <= 894,212,929 < 0.42 * P_KOALA`.
const C_BITS: [usize; 42] = [
    14, 15, 15, 16, 16, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 17, 17, 17, 17, 17, 17, 17, 17, 16, 16, 16, 16, 15, 15, 14, 12,
];

// =============================================================================
// Pure-Rust secp256k1 & BIP-340 Reference Implementation
// =============================================================================

#[inline]
pub fn cmp256(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

#[inline]
fn is_zero256(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

pub fn from_be_bytes_256(bs: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_be_bytes(bs[24..32].try_into().unwrap()),
        u64::from_be_bytes(bs[16..24].try_into().unwrap()),
        u64::from_be_bytes(bs[8..16].try_into().unwrap()),
        u64::from_be_bytes(bs[0..8].try_into().unwrap()),
    ]
}

pub fn to_be_bytes_256(a: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&a[3].to_be_bytes());
    out[8..16].copy_from_slice(&a[2].to_be_bytes());
    out[16..24].copy_from_slice(&a[1].to_be_bytes());
    out[24..32].copy_from_slice(&a[0].to_be_bytes());
    out
}

fn add256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = s as u64;
        carry = s >> 64;
    }
    (out, carry as u64)
}

fn sub256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = a[i] as u128;
        let bi = (b[i] as u128) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    (out, borrow as u64)
}

fn mul256_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut r = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let prod = (a[i] as u128) * (b[j] as u128) + (r[i + j] as u128) + carry;
            r[i + j] = prod as u64;
            carry = prod >> 64;
        }
        r[i + 4] = carry as u64;
    }
    r
}

fn divrem512_by_256(x: &[u64; 8], m: &[u64; 4]) -> ([u64; 8], [u64; 4]) {
    let mut q = [0u64; 8];
    let mut rem = ZERO256;
    for limb_idx in (0..8).rev() {
        let limb = x[limb_idx];
        for bit in (0..64).rev() {
            let top = rem[3] >> 63;
            rem[3] = (rem[3] << 1) | (rem[2] >> 63);
            rem[2] = (rem[2] << 1) | (rem[1] >> 63);
            rem[1] = (rem[1] << 1) | (rem[0] >> 63);
            rem[0] = (rem[0] << 1) | ((limb >> bit) & 1);
            if top != 0 || cmp256(&rem, m) != std::cmp::Ordering::Less {
                rem = sub256(&rem, m).0;
                q[limb_idx] |= 1u64 << bit;
            }
        }
    }
    (q, rem)
}

fn rem512_mod(x: &[u64; 8], m: &[u64; 4]) -> [u64; 4] {
    divrem512_by_256(x, m).1
}

fn fp_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (s, c) = add256(a, b);
    if c != 0 || cmp256(&s, &SECP_P) != std::cmp::Ordering::Less {
        sub256(&s, &SECP_P).0
    } else {
        s
    }
}

fn fp_sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (d, borrow) = sub256(a, b);
    if borrow != 0 {
        add256(&d, &SECP_P).0
    } else {
        d
    }
}

fn fp_neg(a: &[u64; 4]) -> [u64; 4] {
    if is_zero256(a) {
        ZERO256
    } else {
        sub256(&SECP_P, a).0
    }
}

fn fp_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    // Exact fast reduction mod p = 2^256 - (2^32 + 977)
    const K: u128 = 0x1000003D1; // 2^32 + 977
    let x = mul256_wide(a, b);
    let mut acc = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = (x[i] as u128) + (x[i + 4] as u128) * K + carry;
        acc[i] = v as u64;
        carry = v >> 64;
    }
    acc[4] = carry as u64;
    let mut out = [0u64; 4];
    let mut c2 = (acc[4] as u128) * K;
    for i in 0..4 {
        let v = (acc[i] as u128) + c2;
        out[i] = v as u64;
        c2 = v >> 64;
    }
    while c2 != 0 {
        let mut c3 = c2 * K;
        for i in 0..4 {
            let v = (out[i] as u128) + c3;
            out[i] = v as u64;
            c3 = v >> 64;
        }
        c2 = c3;
    }
    while cmp256(&out, &SECP_P) != std::cmp::Ordering::Less {
        out = sub256(&out, &SECP_P).0;
    }
    out
}

fn fp_sq(a: &[u64; 4]) -> [u64; 4] {
    fp_mul(a, a)
}

fn fp_pow(base: &[u64; 4], exp: &[u64; 4]) -> [u64; 4] {
    let mut res = ONE256;
    let mut cur = *base;
    for limb in exp {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                res = fp_mul(&res, &cur);
            }
            cur = fp_sq(&cur);
        }
    }
    res
}

fn fp_inv(a: &[u64; 4]) -> [u64; 4] {
    fp_pow(a, &P_MINUS_2)
}

fn fn_reduce(a: &[u64; 4]) -> [u64; 4] {
    let mut r = *a;
    while cmp256(&r, &SECP_N) != std::cmp::Ordering::Less {
        r = sub256(&r, &SECP_N).0;
    }
    r
}

fn fn_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (s, c) = add256(a, b);
    if c != 0 || cmp256(&s, &SECP_N) != std::cmp::Ordering::Less {
        sub256(&s, &SECP_N).0
    } else {
        s
    }
}

fn fn_neg(a: &[u64; 4]) -> [u64; 4] {
    if is_zero256(a) {
        ZERO256
    } else {
        sub256(&SECP_N, a).0
    }
}

fn fn_mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    rem512_mod(&mul256_wide(a, b), &SECP_N)
}

#[derive(Clone, Copy, Debug)]
struct JacPoint {
    x: [u64; 4],
    y: [u64; 4],
    z: [u64; 4],
    inf: bool,
}

impl JacPoint {
    const INFINITY: Self = Self {
        x: ZERO256,
        y: ONE256,
        z: ZERO256,
        inf: true,
    };

    fn from_affine(x: [u64; 4], y: [u64; 4]) -> Self {
        Self {
            x,
            y,
            z: ONE256,
            inf: false,
        }
    }

    fn generator() -> Self {
        Self::from_affine(SECP_GX, SECP_GY)
    }

    fn neg(&self) -> Self {
        if self.inf {
            *self
        } else {
            Self {
                x: self.x,
                y: fp_neg(&self.y),
                z: self.z,
                inf: false,
            }
        }
    }

    fn to_affine(&self) -> Option<([u64; 4], [u64; 4])> {
        if self.inf || is_zero256(&self.z) {
            return None;
        }
        let zi = fp_inv(&self.z);
        let zi2 = fp_sq(&zi);
        let zi3 = fp_mul(&zi2, &zi);
        Some((fp_mul(&self.x, &zi2), fp_mul(&self.y, &zi3)))
    }

    fn double(&self) -> Self {
        if self.inf || is_zero256(&self.y) {
            return Self::INFINITY;
        }
        let a = fp_sq(&self.x);
        let b = fp_sq(&self.y);
        let c = fp_sq(&b);
        let xpb = fp_add(&self.x, &b);
        let d_raw = fp_sub(&fp_sub(&fp_sq(&xpb), &a), &c);
        let d = fp_add(&d_raw, &d_raw);
        let e = fp_add(&fp_add(&a, &a), &a);
        let f = fp_sq(&e);
        let x3 = fp_sub(&f, &fp_add(&d, &d));
        let c2 = fp_add(&c, &c);
        let c4 = fp_add(&c2, &c2);
        let c8 = fp_add(&c4, &c4);
        let y3 = fp_sub(&fp_mul(&e, &fp_sub(&d, &x3)), &c8);
        let yz = fp_mul(&self.y, &self.z);
        let z3 = fp_add(&yz, &yz);
        Self {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        }
    }

    fn add(&self, other: &Self) -> Self {
        if self.inf {
            return *other;
        }
        if other.inf {
            return *self;
        }
        let z1z1 = fp_sq(&self.z);
        let z2z2 = fp_sq(&other.z);
        let u1 = fp_mul(&self.x, &z2z2);
        let u2 = fp_mul(&other.x, &z1z1);
        let s1 = fp_mul(&self.y, &fp_mul(&other.z, &z2z2));
        let s2 = fp_mul(&other.y, &fp_mul(&self.z, &z1z1));
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }
        let h = fp_sub(&u2, &u1);
        let h2 = fp_add(&h, &h);
        let i = fp_sq(&h2);
        let j = fp_mul(&h, &i);
        let r_raw = fp_sub(&s2, &s1);
        let r = fp_add(&r_raw, &r_raw);
        let v = fp_mul(&u1, &i);
        let x3 = fp_sub(&fp_sub(&fp_sq(&r), &j), &fp_add(&v, &v));
        let s1j = fp_mul(&s1, &j);
        let y3 = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3)), &fp_add(&s1j, &s1j));
        let z1pz2 = fp_add(&self.z, &other.z);
        let z3 = fp_mul(&fp_sub(&fp_sub(&fp_sq(&z1pz2), &z1z1), &z2z2), &h);
        Self {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        }
    }

    fn scalar_mul(&self, k: &[u64; 4]) -> Self {
        let mut acc = Self::INFINITY;
        let mut cur = *self;
        for limb in k {
            for bit in 0..64 {
                if ((limb >> bit) & 1) == 1 {
                    acc = acc.add(&cur);
                }
                cur = cur.double();
            }
        }
        acc
    }
}

pub fn lift_x(x_bytes: &[u8; 32]) -> Option<([u64; 4], [u64; 4])> {
    let x = from_be_bytes_256(x_bytes);
    if cmp256(&x, &SECP_P) != std::cmp::Ordering::Less {
        return None;
    }
    let x3 = fp_mul(&fp_sq(&x), &x);
    let rhs = fp_add(&x3, &[7, 0, 0, 0]);
    let y = fp_pow(&rhs, &SQRT_EXP);
    if fp_sq(&y) != rhs {
        return None;
    }
    let y_even = if (y[0] & 1) == 0 { y } else { fp_neg(&y) };
    Some((x, y_even))
}

pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let th: [u8; 32] = Sha256::digest(tag.as_bytes()).into();
    let mut h = Sha256::new();
    h.update(th);
    h.update(th);
    h.update(msg);
    h.finalize().into()
}

pub fn bip340_pubkey_from_seckey(seckey: &[u8; 32]) -> Option<[u8; 32]> {
    let d = from_be_bytes_256(seckey);
    if is_zero256(&d) || cmp256(&d, &SECP_N) != std::cmp::Ordering::Less {
        return None;
    }
    let (px, _) = JacPoint::generator().scalar_mul(&d).to_affine()?;
    Some(to_be_bytes_256(&px))
}

pub fn bip340_sign(msg32: &[u8; 32], seckey: &[u8; 32], aux_rand32: &[u8; 32]) -> Option<[u8; 64]> {
    let d0 = from_be_bytes_256(seckey);
    if is_zero256(&d0) || cmp256(&d0, &SECP_N) != std::cmp::Ordering::Less {
        return None;
    }
    let (px, py) = JacPoint::generator().scalar_mul(&d0).to_affine()?;
    let d = if (py[0] & 1) == 0 { d0 } else { fn_neg(&d0) };
    let pk_bytes = to_be_bytes_256(&px);

    let aux_h = tagged_hash("BIP0340/aux", aux_rand32);
    let d_bytes = to_be_bytes_256(&d);
    let mut t = [0u8; 32];
    for i in 0..32 {
        t[i] = d_bytes[i] ^ aux_h[i];
    }

    let mut nonce_in = Vec::with_capacity(96);
    nonce_in.extend_from_slice(&t);
    nonce_in.extend_from_slice(&pk_bytes);
    nonce_in.extend_from_slice(msg32);
    let rand_h = tagged_hash("BIP0340/nonce", &nonce_in);
    let k0 = fn_reduce(&from_be_bytes_256(&rand_h));
    if is_zero256(&k0) {
        return None;
    }
    let (rx, ry) = JacPoint::generator().scalar_mul(&k0).to_affine()?;
    let k = if (ry[0] & 1) == 0 { k0 } else { fn_neg(&k0) };
    let r_bytes = to_be_bytes_256(&rx);

    let mut ch_in = Vec::with_capacity(96);
    ch_in.extend_from_slice(&r_bytes);
    ch_in.extend_from_slice(&pk_bytes);
    ch_in.extend_from_slice(msg32);
    let e = fn_reduce(&from_be_bytes_256(&tagged_hash("BIP0340/challenge", &ch_in)));

    let s = fn_add(&k, &fn_mul(&e, &d));
    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&to_be_bytes_256(&s));
    Some(sig)
}

pub fn bip340_verify(msg32: &[u8; 32], pubkey32: &[u8; 32], sig64: &[u8; 64]) -> bool {
    let Some((px, py)) = lift_x(pubkey32) else {
        return false;
    };
    let r_bytes: [u8; 32] = sig64[0..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig64[32..64].try_into().unwrap();
    let r = from_be_bytes_256(&r_bytes);
    let s = from_be_bytes_256(&s_bytes);
    if cmp256(&r, &SECP_P) != std::cmp::Ordering::Less
        || cmp256(&s, &SECP_N) != std::cmp::Ordering::Less
    {
        return false;
    }
    let mut ch_in = Vec::with_capacity(96);
    ch_in.extend_from_slice(&r_bytes);
    ch_in.extend_from_slice(pubkey32);
    ch_in.extend_from_slice(msg32);
    let e = fn_reduce(&from_be_bytes_256(&tagged_hash("BIP0340/challenge", &ch_in)));
    let sg = JacPoint::generator().scalar_mul(&s);
    let neg_ep = JacPoint::from_affine(px, py).scalar_mul(&fn_neg(&e));
    let Some((rx, ry)) = sg.add(&neg_ep).to_affine() else {
        return false;
    };
    (ry[0] & 1) == 0 && rx == r
}

/// Deterministic nothing-up-my-sleeve hash-to-curve point on secp256k1.
fn hash_to_curve_point(domain: &[u8]) -> ([u64; 4], [u64; 4]) {
    for ctr in 0u32..10000 {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(ctr.to_le_bytes());
        let x_bytes: [u8; 32] = h.finalize().into();
        if let Some(pt) = lift_x(&x_bytes) {
            return pt;
        }
    }
    unreachable!("hash-to-curve always finds a point within ~2 tries");
}

// =============================================================================
// Exact Signed 512-bit Helper (Witness Computation for Exact Quotient `q`)
// =============================================================================

#[derive(Clone, Copy, Debug)]
struct I512 {
    neg: bool,
    mag: [u64; 8],
}

impl I512 {
    fn from_u256(a: [u64; 4], neg: bool) -> Self {
        let z = is_zero256(&a);
        Self {
            neg: neg && !z,
            mag: [a[0], a[1], a[2], a[3], 0, 0, 0, 0],
        }
    }

    fn cmp_mag(a: &[u64; 8], b: &[u64; 8]) -> std::cmp::Ordering {
        for i in (0..8).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add_mag(a: &[u64; 8], b: &[u64; 8]) -> [u64; 8] {
        let mut out = [0u64; 8];
        let mut c = 0u128;
        for i in 0..8 {
            let s = (a[i] as u128) + (b[i] as u128) + c;
            out[i] = s as u64;
            c = s >> 64;
        }
        out
    }

    fn sub_mag(a: &[u64; 8], b: &[u64; 8]) -> [u64; 8] {
        let mut out = [0u64; 8];
        let mut borrow = 0u128;
        for i in 0..8 {
            let ai = a[i] as u128;
            let bi = (b[i] as u128) + borrow;
            if ai >= bi {
                out[i] = (ai - bi) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + ai - bi) as u64;
                borrow = 1;
            }
        }
        out
    }

    fn add(self, other: Self) -> Self {
        if self.neg == other.neg {
            let mag = Self::add_mag(&self.mag, &other.mag);
            let z = mag.iter().all(|&x| x == 0);
            Self {
                neg: self.neg && !z,
                mag,
            }
        } else {
            match Self::cmp_mag(&self.mag, &other.mag) {
                std::cmp::Ordering::Greater => Self {
                    neg: self.neg,
                    mag: Self::sub_mag(&self.mag, &other.mag),
                },
                std::cmp::Ordering::Less => Self {
                    neg: other.neg,
                    mag: Self::sub_mag(&other.mag, &self.mag),
                },
                std::cmp::Ordering::Equal => Self {
                    neg: false,
                    mag: [0; 8],
                },
            }
        }
    }

    fn sub(self, other: Self) -> Self {
        let z = other.mag.iter().all(|&x| x == 0);
        self.add(Self {
            neg: !other.neg && !z,
            mag: other.mag,
        })
    }

    fn mul_u256(self, b: [u64; 4]) -> Self {
        let a4 = [self.mag[0], self.mag[1], self.mag[2], self.mag[3]];
        let mag = mul256_wide(&a4, &b);
        let z = mag.iter().all(|&x| x == 0);
        Self {
            neg: self.neg && !z,
            mag,
        }
    }
}

// =============================================================================
// KoalaBear R1CS `Fp22` Non-Native secp256k1 Field & EC Gadgets
// =============================================================================

#[derive(Clone, Copy, Debug)]
struct Fp22 {
    limbs: [usize; 22],
    limb_vals: [u32; 22],
    val: [u64; 4],
}

fn u256_to_limbs12(v: &[u64; 4]) -> [u32; 22] {
    let mut out = [0u32; 22];
    for k in 0..22 {
        let bit_pos = k * 12;
        let width = if k == 21 { 4 } else { 12 };
        let mut acc = 0u32;
        for b in 0..width {
            let bp = bit_pos + b;
            let bit = (v[bp / 64] >> (bp % 64)) & 1;
            acc |= (bit as u32) << b;
        }
        out[k] = acc;
    }
    out
}

fn bits_to_u256(bits: &[Bit]) -> [u64; 4] {
    assert_eq!(bits.len(), 256);
    let mut v = [0u64; 4];
    for (i, b) in bits.iter().enumerate() {
        if b.value() {
            v[i / 64] |= 1u64 << (i % 64);
        }
    }
    v
}

fn u256_const_bits(v: &[u64; 4]) -> Vec<Bit> {
    (0..256)
        .map(|i| Bit::constant(((v[i / 64] >> (i % 64)) & 1) != 0))
        .collect()
}

fn be_bytes_to_le_bits(bytes: &[Byte]) -> Vec<Bit> {
    assert_eq!(bytes.len(), 32);
    let mut bits = Vec::with_capacity(256);
    for byte_idx in (0..32).rev() {
        for bit_i in 0..8 {
            bits.push(bytes[byte_idx][bit_i]);
        }
    }
    bits
}

/// Allocate 256 boolean bits and pack into 22 materialized 12-bit field wires (`Fp22`).
fn alloc_fp22(b: &mut Builder, val: [u64; 4]) -> (Fp22, Vec<Bit>) {
    let mut bits = Vec::with_capacity(256);
    for i in 0..256 {
        let bv = ((val[i / 64] >> (i % 64)) & 1) != 0;
        bits.push(b.allocate_bit(bv, true));
    }
    let fp = fp22_from_bits(b, &bits);
    (fp, bits)
}

/// Pack 256 already-boolean LE bits into 22 materialized 12-bit wires (`Fp22`).
fn fp22_from_bits(b: &mut Builder, bits: &[Bit]) -> Fp22 {
    assert_eq!(bits.len(), 256);
    let val = bits_to_u256(bits);
    let limb_vals = u256_to_limbs12(&val);
    let mut limbs = [0usize; 22];
    for k in 0..22 {
        let w = b.alloc_field_wire(F::from_u32(limb_vals[k]));
        let start = k * 12;
        let width = if k == 21 { 4 } else { 12 };
        let mut expr = Vec::with_capacity(width + 1);
        for bi in 0..width {
            if let Some(t) = bits[start + bi].term(F::from_u32(1u32 << bi)) {
                expr.push(t);
            }
        }
        expr.push((w, -F::ONE));
        b.linear_zero_raw(expr);
        limbs[k] = w;
    }
    Fp22 {
        limbs,
        limb_vals,
        val,
    }
}

/// Exact 14-constraint check enforcing `x < SECP_P = 2^256 - 2^32 - 977` over 256 boolean LE bits.
///
/// `SECP_P = 0xFFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFF_FFFFFFFE_FFFFFC2F`:
/// - bits `33..256` (223 bits): all 1
/// - bit `32`: 0
/// - bits `10..32` (22 bits): all 1
/// - bits `0..10` (10 bits): `0x02F = 47`
/// Thus `x >= SECP_P` iff `top223_all_ones == 1` AND (`bit32 == 1` OR (`mid22_all_ones == 1` AND `lo10 >= 47`)).
fn assert_lt_secp_p_bits(b: &mut Builder, bits: &[Bit]) {
    assert_eq!(bits.len(), 256);
    // 1. top223_all_ones = IsZero(223 - sum(bits[33..256]))
    let top_sum_v: u32 = bits[33..256].iter().map(|bt| bt.value() as u32).sum();
    let top_gap_v = 223u32 - top_sum_v;
    let top_all_v = top_gap_v == 0;
    let top_all_w = b.alloc_field_wire(if top_all_v { F::ONE } else { F::ZERO });
    let top_inv_w = b.alloc_field_wire(if top_gap_v == 0 {
        F::ZERO
    } else {
        F::from_u32(top_gap_v).inverse()
    });
    let mut top_gap_expr = vec![(Builder::const_col(), F::from_u32(223))];
    for bt in &bits[33..256] {
        if let Some(t) = bt.term(-F::ONE) {
            top_gap_expr.push(t);
        }
    }
    // top_gap * top_inv == 1 - top_all
    b.constrain_raw(
        top_gap_expr.clone(),
        vec![(top_inv_w, F::ONE)],
        vec![(Builder::const_col(), F::ONE), (top_all_w, -F::ONE)],
    );
    // top_gap * top_all == 0
    b.constrain_raw(top_gap_expr, vec![(top_all_w, F::ONE)], vec![]);

    // 2. Enforce top_all * bits[32] == 0 (forbids >= 2^256 - 2^32)
    if let Some(t32) = bits[32].term(F::ONE) {
        b.constrain_raw(vec![(top_all_w, F::ONE)], vec![t32], vec![]);
    }

    // 3. mid22_all_ones = IsZero(22 - sum(bits[10..32]))
    let mid_sum_v: u32 = bits[10..32].iter().map(|bt| bt.value() as u32).sum();
    let mid_gap_v = 22u32 - mid_sum_v;
    let mid_all_v = mid_gap_v == 0;
    let mid_all_w = b.alloc_field_wire(if mid_all_v { F::ONE } else { F::ZERO });
    let mid_inv_w = b.alloc_field_wire(if mid_gap_v == 0 {
        F::ZERO
    } else {
        F::from_u32(mid_gap_v).inverse()
    });
    let mut mid_gap_expr = vec![(Builder::const_col(), F::from_u32(22))];
    for bt in &bits[10..32] {
        if let Some(t) = bt.term(-F::ONE) {
            mid_gap_expr.push(t);
        }
    }
    b.constrain_raw(
        mid_gap_expr.clone(),
        vec![(mid_inv_w, F::ONE)],
        vec![(Builder::const_col(), F::ONE), (mid_all_w, -F::ONE)],
    );
    b.constrain_raw(mid_gap_expr, vec![(mid_all_w, F::ONE)], vec![]);

    // 4. both = top_all * mid_all; if both == 1 then lo10 <= 46 (i.e. lo10 + rem6 == 46 with 6-bit rem6)
    let both_v = top_all_v && mid_all_v;
    let both_w = b.alloc_field_wire(if both_v { F::ONE } else { F::ZERO });
    b.constrain_raw(
        vec![(top_all_w, F::ONE)],
        vec![(mid_all_w, F::ONE)],
        vec![(both_w, F::ONE)],
    );
    let mut lo10_v = 0u32;
    let mut diff_expr = vec![(Builder::const_col(), -F::from_u32(46))];
    for i in 0..10 {
        if bits[i].value() {
            lo10_v |= 1u32 << i;
        }
        if let Some(t) = bits[i].term(F::from_u32(1u32 << i)) {
            diff_expr.push(t);
        }
    }
    let rem6_v = if both_v && lo10_v <= 46 {
        46 - lo10_v
    } else {
        0
    };
    for i in 0..6 {
        let rb = b.allocate_bit(((rem6_v >> i) & 1) != 0, true);
        if let Some(t) = rb.term(F::from_u32(1u32 << i)) {
            diff_expr.push(t);
        }
    }
    // both * (lo10 + rem6 - 46) == 0
    b.constrain_raw(vec![(both_w, F::ONE)], diff_expr, vec![]);
}

/// Deterministic 11-constraint `a != b` check for canonical `Fp22` values (`a, b < SECP_P`).
/// Packs 22 12-bit limbs into 11 24-bit limbs `a_k, b_k < 2^24 < P_KOALA` and enforces
/// `\sum_{k=0}^{10} w_k (a_k - b_k) == 1`. Unconditionally impossible when `a == b`.
fn assert_fp22_neq(b: &mut Builder, a: &Fp22, x: &Fp22) {
    let f4096 = F::from_u32(4096);
    let mut diffs = [F::ZERO; 11];
    let mut first_nz: Option<usize> = None;
    for k in 0..11 {
        let av = F::from_u32(a.limb_vals[2 * k] + 4096 * a.limb_vals[2 * k + 1]);
        let xv = F::from_u32(x.limb_vals[2 * k] + 4096 * x.limb_vals[2 * k + 1]);
        diffs[k] = av - xv;
        if first_nz.is_none() && diffs[k] != F::ZERO {
            first_nz = Some(k);
        }
    }
    let mut prod_wires = Vec::with_capacity(10);
    for k in 0..11 {
        let wv = if first_nz == Some(k) {
            diffs[k].inverse()
        } else {
            F::ZERO
        };
        let ww = b.alloc_field_wire(wv);
        let d_expr = vec![
            (a.limbs[2 * k], F::ONE),
            (a.limbs[2 * k + 1], f4096),
            (x.limbs[2 * k], -F::ONE),
            (x.limbs[2 * k + 1], -f4096),
        ];
        if k < 10 {
            let pv = wv * diffs[k];
            let pw = b.alloc_field_wire(pv);
            b.constrain_raw(vec![(ww, F::ONE)], d_expr, vec![(pw, F::ONE)]);
            prod_wires.push(pw);
        } else {
            let mut rhs = vec![(Builder::const_col(), F::ONE)];
            for &pw in &prod_wires {
                rhs.push((pw, -F::ONE));
            }
            b.constrain_raw(vec![(ww, F::ONE)], d_expr, rhs);
        }
    }
}

#[derive(Clone, Copy)]
struct SignedLimbs22 {
    wires: [usize; 22],
    vals: [i32; 22],
    int_val: I512,
}

fn mat_signed_lin_comb(
    b: &mut Builder,
    pos: &[&Fp22],
    neg: &[&Fp22],
    const_add: i32,
) -> SignedLimbs22 {
    let mut wires = [0usize; 22];
    let mut vals = [0i32; 22];
    for k in 0..22 {
        let mut v = if k == 0 { const_add } else { 0 };
        let mut expr = Vec::with_capacity(pos.len() + neg.len() + 2);
        if k == 0 && const_add != 0 {
            let cf = if const_add >= 0 {
                F::from_u32(const_add as u32)
            } else {
                -F::from_u32((-const_add) as u32)
            };
            expr.push((Builder::const_col(), cf));
        }
        for p in pos {
            v += p.limb_vals[k] as i32;
            expr.push((p.limbs[k], F::ONE));
        }
        for n in neg {
            v -= n.limb_vals[k] as i32;
            expr.push((n.limbs[k], -F::ONE));
        }
        let fv = if v >= 0 {
            F::from_u32(v as u32)
        } else {
            -F::from_u32((-v) as u32)
        };
        let w = b.alloc_field_wire(fv);
        expr.push((w, -F::ONE));
        b.linear_zero_raw(expr);
        wires[k] = w;
        vals[k] = v;
    }
    let mut iv = if const_add >= 0 {
        I512::from_u256([const_add as u64, 0, 0, 0], false)
    } else {
        I512::from_u256([(-const_add) as u64, 0, 0, 0], true)
    };
    for p in pos {
        iv = iv.add(I512::from_u256(p.val, false));
    }
    for n in neg {
        iv = iv.sub(I512::from_u256(n.val, false));
    }
    SignedLimbs22 {
        wires,
        vals,
        int_val: iv,
    }
}

/// Core wrap-free KoalaBear R1CS modular equation over `SECP_P`:
/// Enforces `U(B) * V(B) + S(B) == 0 (mod SECP_P)` over `\mathbb{Z}` via 43-point evaluation
/// (`x_j = 0..=42`) of `U(X)*V(X) + S(X) + (32*X^21 - q'(X))*p(X) == C(X)*(4096 - X)`.
///
/// Preconditions (guaranteed by caller's limb range checks):
/// - `|u.vals[i]| <= 4095` (`|u.vals[21]| <= 15`)
/// - `0 <= v.limb_vals[i] <= 4095` (`v.limb_vals[21] <= 15`)
/// - `|s.vals[i]| <= 3 * 4095` (`|s.vals[21]| <= 45`)
fn constrain_fp22_mul_add(b: &mut Builder, u: &SignedLimbs22, v: &Fp22, s: &SignedLimbs22) {
    // 1. Exact witness quotient `q = (U(B) * V(B) + S(B)) / SECP_P` (signed), shifted by +2^257
    let num = u.int_val.mul_u256(v.val).add(s.int_val);
    let (q_mag_512, _rem) = divrem512_by_256(&num.mag, &SECP_P);
    let q_signed = I512 {
        neg: num.neg && !q_mag_512.iter().all(|&x| x == 0),
        mag: q_mag_512,
    };
    // q_shifted = q_signed + 2^257 (bit 257 = bit 1 of limb 4)
    let bias_2_257 = I512 {
        neg: false,
        mag: [0, 0, 0, 0, 2, 0, 0, 0],
    };
    let q_sh = q_signed.add(bias_2_257);

    // Extract 258 unsigned bits -> 22 limbs (21 x 12-bit + 1 x 6-bit) for `q'`
    let mut q_limbs = [0usize; 22];
    let mut q_vals = [0i64; 22];
    for k in 0..22 {
        let start = k * 12;
        let width = if k == 21 { 6 } else { 12 };
        let mut lv = 0u32;
        let mut expr = Vec::with_capacity(width + 1);
        for bi in 0..width {
            let bp = start + bi;
            let bit_v = if !q_sh.neg {
                ((q_sh.mag[bp / 64] >> (bp % 64)) & 1) != 0
            } else {
                false
            };
            if bit_v {
                lv |= 1u32 << bi;
            }
            let bt = b.allocate_bit(bit_v, true);
            if let Some(t) = bt.term(F::from_u32(1u32 << bi)) {
                expr.push(t);
            }
        }
        let w = b.alloc_field_wire(F::from_u32(lv));
        expr.push((w, -F::ONE));
        b.linear_zero_raw(expr);
        q_limbs[k] = w;
        q_vals[k] = lv as i64;
    }

    // 2. Exact integer coefficients `d[0..43]` of `D(X) = U(X)*V(X) + S(X) + (32*X^21 - q'(X))*p(X)`
    let mut d = [0i64; 43];
    for i in 0..22 {
        let ui = u.vals[i] as i64;
        for j in 0..22 {
            d[i + j] += ui * (v.limb_vals[j] as i64);
        }
    }
    for k in 0..22 {
        d[k] += s.vals[k] as i64;
    }
    // +32 X^21 * (16 X^21 - 256 X^2 - 977)
    d[42] += 512;
    d[23] -= 8192;
    d[21] -= 31264;
    // -q'(X) * (16 X^21 - 256 X^2 - 977)
    for i in 0..22 {
        let qi = q_vals[i];
        d[i + 21] -= 16 * qi;
        d[i + 2] += 256 * qi;
        d[i] += 977 * qi;
    }

    // 3. Exact signed carries `c[0..42]` with `d_k + c_{k-1} == 4096 * c_k`
    let mut c_off_wires = [0usize; 42];
    let mut prev_c = 0i64;
    for k in 0..42 {
        let ck = (d[k] + prev_c).div_euclid(4096);
        prev_c = ck;
        let bits_k = C_BITS[k];
        let half_k = 1i64 << (bits_k - 1);
        let max_off = (1i64 << bits_k) - 1;
        let off_v = (ck + half_k).clamp(0, max_off) as u32;
        let mut expr = Vec::with_capacity(bits_k + 1);
        for bi in 0..bits_k {
            let bt = b.allocate_bit(((off_v >> bi) & 1) != 0, true);
            if let Some(t) = bt.term(F::from_u32(1u32 << bi)) {
                expr.push(t);
            }
        }
        let w = b.alloc_field_wire(F::from_u32(off_v));
        expr.push((w, -F::ONE));
        b.linear_zero_raw(expr);
        c_off_wires[k] = w;
    }

    // 4. 43-point evaluation checks at x_j = 0..=42 over KoalaBear:
    //    U(x) * V(x) == (q'(x) - 32*x^21)*p(x) + C(x)*(4096 - x) - S(x)
    let f16 = F::from_u32(16);
    let f32 = F::from_u32(32);
    let f256 = F::from_u32(256);
    let f977 = F::from_u32(977);
    let f4096 = F::from_u32(4096);

    for x_u32 in 0u32..43 {
        let x = F::from_u32(x_u32);
        let mut xp = [F::ONE; 43];
        for k in 1..43 {
            xp[k] = xp[k - 1] * x;
        }
        let px = f16 * xp[21] - f256 * xp[2] - f977;
        let b_minus_x = f4096 - x;

        let mut a_terms = Vec::with_capacity(22);
        let mut b_terms = Vec::with_capacity(22);
        let mut c_terms = Vec::with_capacity(88);
        let mut const_rhs = -(f32 * xp[21] * px);

        for k in 0..22 {
            let pk = xp[k];
            if pk != F::ZERO {
                a_terms.push((u.wires[k], pk));
                b_terms.push((v.limbs[k], pk));
                c_terms.push((q_limbs[k], pk * px));
                c_terms.push((s.wires[k], -pk));
            }
        }
        for k in 0..42 {
            let coeff = xp[k] * b_minus_x;
            if coeff != F::ZERO {
                c_terms.push((c_off_wires[k], coeff));
                let half_f = F::from_u32(1u32 << (C_BITS[k] - 1));
                const_rhs -= half_f * coeff;
            }
        }
        if const_rhs != F::ZERO {
            c_terms.push((Builder::const_col(), const_rhs));
        }
        b.constrain_raw(a_terms, b_terms, c_terms);
    }
}

#[derive(Clone, Copy, Debug)]
struct EcPointR1cs {
    x: Fp22,
    y: Fp22,
}

/// Complete affine point addition on `secp256k1` (`P1 + P2 = P3`, `P1.x != P2.x`).
/// Enforces:
/// 1. `P1.x != P2.x` (11-constraint deterministic guard; requires canonical `< SECP_P` inputs!)
/// 2. `(x2 - x1) * lam - (y2 - y1) == 0 (mod p)`
/// 3. `lam * lam - x1 - x2 - x3 == 0 (mod p)`
/// 4. `lam * (x1 - x3) - y1 - y3 == 0 (mod p)`
/// 5. Canonical `x3 < SECP_P` (14 constraints) so `x3` can immediately enter subsequent `x1 != x2` guards!
fn ec_add_affine_r1cs(
    b: &mut Builder,
    p1: &EcPointR1cs,
    p2: &EcPointR1cs,
    check_y3_lt_p: bool,
) -> (EcPointR1cs, Vec<Bit>, Vec<Bit>) {
    // 1. Deterministic x1 != x2 guard
    assert_fp22_neq(b, &p1.x, &p2.x);

    // Compute honest witness (lam, x3, y3) in F_p
    let dx = fp_sub(&p2.x.val, &p1.x.val);
    let dy = fp_sub(&p2.y.val, &p1.y.val);
    let lam_v = if is_zero256(&dx) {
        ZERO256
    } else {
        fp_mul(&dy, &fp_inv(&dx))
    };
    let x3_v = fp_sub(&fp_sub(&fp_sq(&lam_v), &p1.x.val), &p2.x.val);
    let y3_v = fp_sub(&fp_mul(&lam_v, &fp_sub(&p1.x.val, &x3_v)), &p1.y.val);

    let (lam, _) = alloc_fp22(b, lam_v);
    let (x3, x3_bits) = alloc_fp22(b, x3_v);
    let (y3, y3_bits) = alloc_fp22(b, y3_v);
    assert_lt_secp_p_bits(b, &x3_bits);
    if check_y3_lt_p {
        assert_lt_secp_p_bits(b, &y3_bits);
    }

    // Eq 1: (x2 - x1) * lam + (y1 - y2) == 0 (mod p)
    let u1 = mat_signed_lin_comb(b, &[&p2.x], &[&p1.x], 0);
    let s1 = mat_signed_lin_comb(b, &[&p1.y], &[&p2.y], 0);
    constrain_fp22_mul_add(b, &u1, &lam, &s1);

    // Eq 2: lam * lam + (-x1 - x2 - x3) == 0 (mod p)
    let u2 = SignedLimbs22 {
        wires: lam.limbs,
        vals: lam.limb_vals.map(|x| x as i32),
        int_val: I512::from_u256(lam.val, false),
    };
    let s2 = mat_signed_lin_comb(b, &[], &[&p1.x, &p2.x, &x3], 0);
    constrain_fp22_mul_add(b, &u2, &lam, &s2);

    // Eq 3: (x1 - x3) * lam + (-y1 - y3) == 0 (mod p)
    let u3 = mat_signed_lin_comb(b, &[&p1.x], &[&x3], 0);
    let s3 = mat_signed_lin_comb(b, &[], &[&p1.y, &y3], 0);
    constrain_fp22_mul_add(b, &u3, &lam, &s3);

    (EcPointR1cs { x: x3, y: y3 }, x3_bits, y3_bits)
}

/// Complete affine point doubling on `secp256k1` (`2 * P1 = P3`, `P1.y != 0`).
/// Enforces:
/// 1. `P1.y != 0`
/// 2. `x1 * x1 - x1_sq == 0 (mod p)`
/// 3. `(2 * y1) * lam - (3 * x1_sq) == 0 (mod p)`  (note `2*y1` uses `pos: [&y1, &y1]` -> `<= 2*4095`, wait: to stay within `|u_i| <= 4095` use `y1 * lam + (-3*half_x1_sq)`? Better: `y1 * lam_2 - 3*x1_sq == 0` where `lam_2 = 2*lam mod p`? Or simply `lam * y1 + lam * y1` -> let's use exact `y1 * lam_double`! Wait: `y1 * (2*lam) == 3*x1_sq` -> even cleaner: `x1_sq = x1*x1`, `two_lam = lam + lam mod p`? No, check `U = y1` (`[0, 4095]`), `V = two_lam` (`[0, 4095]`), `S = -3*x1_sq` (`|s_i| <= 3*4095`!), AND `lam + lam - two_lam == 0 (mod p)` is trivial via `1 * two_lam + (-lam - lam) == 0`? Wait: we only need `two_lam` to be `2*lam mod p`, which is `lam + lam - q_bit*p == two_lam` (only 1 bit `q_bit`, or just 1 `constrain_fp22_mul_add` with `U = 2`, `V = lam`, `S = -two_lam` -> `2*lam - two_lam == 0 (mod p)`!)!).
fn ec_double_affine_r1cs(b: &mut Builder, p1: &EcPointR1cs) -> EcPointR1cs {
    // 1. y1 != 0 guard (canonical y1 < p)
    let zero_fp = alloc_const_fp22(b, ZERO256);
    assert_fp22_neq(b, &p1.y, &zero_fp);

    let x1_sq_v = fp_sq(&p1.x.val);
    let three_x1_sq_v = fp_add(&fp_add(&x1_sq_v, &x1_sq_v), &x1_sq_v);
    let two_y1_v = fp_add(&p1.y.val, &p1.y.val);
    let lam_v = if is_zero256(&two_y1_v) {
        ZERO256
    } else {
        fp_mul(&three_x1_sq_v, &fp_inv(&two_y1_v))
    };
    let two_lam_v = fp_add(&lam_v, &lam_v);
    let x3_v = fp_sub(&fp_sub(&fp_sq(&lam_v), &p1.x.val), &p1.x.val);
    let y3_v = fp_sub(&fp_mul(&lam_v, &fp_sub(&p1.x.val, &x3_v)), &p1.y.val);

    let (x1_sq, _) = alloc_fp22(b, x1_sq_v);
    let (lam, _) = alloc_fp22(b, lam_v);
    let (two_lam, _) = alloc_fp22(b, two_lam_v);
    let (x3, x3_bits) = alloc_fp22(b, x3_v);
    let (y3, y3_bits) = alloc_fp22(b, y3_v);
    assert_lt_secp_p_bits(b, &x3_bits);
    assert_lt_secp_p_bits(b, &y3_bits);

    // Eq 1: x1 * x1 - x1_sq == 0 (mod p)
    let u_x1 = SignedLimbs22 {
        wires: p1.x.limbs,
        vals: p1.x.limb_vals.map(|x| x as i32),
        int_val: I512::from_u256(p1.x.val, false),
    };
    let s_neg_x1sq = mat_signed_lin_comb(b, &[], &[&x1_sq], 0);
    constrain_fp22_mul_add(b, &u_x1, &p1.x, &s_neg_x1sq);

    // Eq 2: 2 * lam - two_lam == 0 (mod p)  [implemented via U=const(2), V=lam, S=-two_lam -> zero wrap!]
    let u_two = mat_signed_lin_comb(b, &[], &[], 2);
    let s_neg_twolam = mat_signed_lin_comb(b, &[], &[&two_lam], 0);
    constrain_fp22_mul_add(b, &u_two, &lam, &s_neg_twolam);

    // Eq 3: y1 * two_lam - 3 * x1_sq == 0 (mod p)  [|s_i| <= 3*4095!]
    let u_y1 = SignedLimbs22 {
        wires: p1.y.limbs,
        vals: p1.y.limb_vals.map(|x| x as i32),
        int_val: I512::from_u256(p1.y.val, false),
    };
    let s_neg_3x1sq = mat_signed_lin_comb(b, &[], &[&x1_sq, &x1_sq, &x1_sq], 0);
    constrain_fp22_mul_add(b, &u_y1, &two_lam, &s_neg_3x1sq);

    // Eq 4: lam * lam - 2*x1 - x3 == 0 (mod p)
    let u_lam = SignedLimbs22 {
        wires: lam.limbs,
        vals: lam.limb_vals.map(|x| x as i32),
        int_val: I512::from_u256(lam.val, false),
    };
    let s_x3 = mat_signed_lin_comb(b, &[], &[&p1.x, &p1.x, &x3], 0);
    constrain_fp22_mul_add(b, &u_lam, &lam, &s_x3);

    // Eq 5: (x1 - x3) * lam - y1 - y3 == 0 (mod p)
    let u_dx = mat_signed_lin_comb(b, &[&p1.x], &[&x3], 0);
    let s_y3 = mat_signed_lin_comb(b, &[], &[&p1.y, &y3], 0);
    constrain_fp22_mul_add(b, &u_dx, &lam, &s_y3);

    EcPointR1cs { x: x3, y: y3 }
}

fn alloc_const_fp22(b: &mut Builder, val: [u64; 4]) -> Fp22 {
    let limb_vals = u256_to_limbs12(&val);
    let mut limbs = [0usize; 22];
    for k in 0..22 {
        let w = b.alloc_field_wire(F::from_u32(limb_vals[k]));
        b.linear_zero_raw(vec![
            (w, F::ONE),
            (Builder::const_col(), -F::from_u32(limb_vals[k])),
        ]);
        limbs[k] = w;
    }
    Fp22 {
        limbs,
        limb_vals,
        val,
    }
}

/// Build a proven 1-hot selector vector of length `2^k` from `k` boolean bits (`1 <= k <= 7`).
/// Uses balanced tensor-product splitting (`k = k_lo + k_hi`) to minimize constraints.
fn build_one_hot(b: &mut Builder, bits: &[Bit]) -> Vec<(usize, bool)> {
    let k = bits.len();
    assert!((1..=7).contains(&k));
    if k == 1 {
        let bv = bits[0].value();
        let w1 = b.alloc_field_wire(if bv { F::ONE } else { F::ZERO });
        let mut e1 = vec![(w1, -F::ONE)];
        if let Some(t) = bits[0].term(F::ONE) {
            e1.push(t);
        }
        b.linear_zero_raw(e1);
        let w0 = b.alloc_field_wire(if !bv { F::ONE } else { F::ZERO });
        b.linear_zero_raw(vec![
            (w0, F::ONE),
            (w1, F::ONE),
            (Builder::const_col(), -F::ONE),
        ]);
        return vec![(w0, !bv), (w1, bv)];
    }
    let split = k / 2;
    let lo = build_one_hot(b, &bits[..split]);
    let hi = build_one_hot(b, &bits[split..]);
    let mut out = Vec::with_capacity(lo.len() * hi.len());
    for &(wh, vh) in &hi {
        for &(wl, vl) in &lo {
            let v = vh && vl;
            let w = b.alloc_field_wire(if v { F::ONE } else { F::ZERO });
            b.constrain_raw(vec![(wh, F::ONE)], vec![(wl, F::ONE)], vec![(w, F::ONE)]);
            out.push((w, v));
        }
    }
    out
}

/// Look up a precomputed constant secp256k1 point from a `2^w`-entry table (`w <= 7`) via 1-hot
/// linear combination. All table points are valid canonical `< SECP_P` constants, so the output
/// limbs are automatically canonical `< SECP_P` without allocating 512 boolean bits!
fn lookup_const_point_r1cs(
    b: &mut Builder,
    chunk_bits: &[Bit],
    table: &[([u64; 4], [u64; 4])],
) -> EcPointR1cs {
    assert_eq!(table.len(), 1usize << chunk_bits.len());
    let one_hot = build_one_hot(b, chunk_bits);
    let mut sel_idx = 0usize;
    for (i, bt) in chunk_bits.iter().enumerate() {
        if bt.value() {
            sel_idx |= 1usize << i;
        }
    }
    let (sel_x, sel_y) = table[sel_idx];
    let table_x_limbs: Vec<[u32; 22]> = table.iter().map(|(x, _)| u256_to_limbs12(x)).collect();
    let table_y_limbs: Vec<[u32; 22]> = table.iter().map(|(_, y)| u256_to_limbs12(y)).collect();
    let x_lvals = table_x_limbs[sel_idx];
    let y_lvals = table_y_limbs[sel_idx];

    let mut x_limbs = [0usize; 22];
    let mut y_limbs = [0usize; 22];
    for k in 0..22 {
        let wx = b.alloc_field_wire(F::from_u32(x_lvals[k]));
        let mut ex = Vec::with_capacity(table.len() + 1);
        for (m, &(sw, _)) in one_hot.iter().enumerate() {
            let c = table_x_limbs[m][k];
            if c != 0 {
                ex.push((sw, F::from_u32(c)));
            }
        }
        ex.push((wx, -F::ONE));
        b.linear_zero_raw(ex);
        x_limbs[k] = wx;

        let wy = b.alloc_field_wire(F::from_u32(y_lvals[k]));
        let mut ey = Vec::with_capacity(table.len() + 1);
        for (m, &(sw, _)) in one_hot.iter().enumerate() {
            let c = table_y_limbs[m][k];
            if c != 0 {
                ey.push((sw, F::from_u32(c)));
            }
        }
        ey.push((wy, -F::ONE));
        b.linear_zero_raw(ey);
        y_limbs[k] = wy;
    }

    EcPointR1cs {
        x: Fp22 {
            limbs: x_limbs,
            limb_vals: x_lvals,
            val: sel_x,
        },
        y: Fp22 {
            limbs: y_limbs,
            limb_vals: y_lvals,
            val: sel_y,
        },
    }
}

/// Look up a witness point from a 16-entry dynamic table (`w = 4`) via 1-hot linear combination.
fn lookup_witness_point_w4_r1cs(
    b: &mut Builder,
    chunk_bits: &[Bit],
    table: &[EcPointR1cs; 16],
) -> EcPointR1cs {
    assert_eq!(chunk_bits.len(), 4);
    let one_hot = build_one_hot(b, chunk_bits);
    let mut sel_idx = 0usize;
    for (i, bt) in chunk_bits.iter().enumerate() {
        if bt.value() {
            sel_idx |= 1usize << i;
        }
    }
    let sel_pt = table[sel_idx];
    let mut x_limbs = [0usize; 22];
    let mut y_limbs = [0usize; 22];
    for k in 0..22 {
        // x_k = sum_{m=0..15} s_m * table[m].x.limbs[k]
        let mut x_prods = Vec::with_capacity(16);
        let mut y_prods = Vec::with_capacity(16);
        for (m, &(sw, sv)) in one_hot.iter().enumerate() {
            let pxv = if sv {
                F::from_u32(table[m].x.limb_vals[k])
            } else {
                F::ZERO
            };
            let pxw = b.alloc_field_wire(pxv);
            b.constrain_raw(
                vec![(sw, F::ONE)],
                vec![(table[m].x.limbs[k], F::ONE)],
                vec![(pxw, F::ONE)],
            );
            x_prods.push((pxw, F::ONE));

            let pyv = if sv {
                F::from_u32(table[m].y.limb_vals[k])
            } else {
                F::ZERO
            };
            let pyw = b.alloc_field_wire(pyv);
            b.constrain_raw(
                vec![(sw, F::ONE)],
                vec![(table[m].y.limbs[k], F::ONE)],
                vec![(pyw, F::ONE)],
            );
            y_prods.push((pyw, F::ONE));
        }
        let wx = b.alloc_field_wire(F::from_u32(sel_pt.x.limb_vals[k]));
        x_prods.push((wx, -F::ONE));
        b.linear_zero_raw(x_prods);
        x_limbs[k] = wx;

        let wy = b.alloc_field_wire(F::from_u32(sel_pt.y.limb_vals[k]));
        y_prods.push((wy, -F::ONE));
        b.linear_zero_raw(y_prods);
        y_limbs[k] = wy;
    }

    EcPointR1cs {
        x: Fp22 {
            limbs: x_limbs,
            limb_vals: sel_pt.x.limb_vals,
            val: sel_pt.x.val,
        },
        y: Fp22 {
            limbs: y_limbs,
            limb_vals: sel_pt.y.limb_vals,
            val: sel_pt.y.val,
        },
    }
}

/// Fixed-base `w = 7` scalar multiplication computing `k * base + (2^37 - 1) * offset_h`
/// (with zero point-at-infinity exceptions for any `k in [0, n-1]`).
fn fixed_base_mul_w7_r1cs(
    b: &mut Builder,
    scalar_bits: &[Bit],
    base_pt: JacPoint,
    offset_h: JacPoint,
    initial_acc: Option<EcPointR1cs>,
) -> EcPointR1cs {
    assert_eq!(scalar_bits.len(), 256);
    let mut acc = initial_acc;
    let mut chunk_base = base_pt; // 2^(7*j) * base
    let mut chunk_off = offset_h; // 2^j * offset_h

    for j in 0..37 {
        let start = j * 7;
        let end = (start + 7).min(256);
        let w = end - start;
        let entries = 1usize << w;
        let mut table = Vec::with_capacity(entries);
        let mut cur = chunk_off; // m=0 -> chunk_off
        for _m in 0..entries {
            table.push(cur.to_affine().expect("offset table point must be finite"));
            cur = cur.add(&chunk_base);
        }
        let looked_up = lookup_const_point_r1cs(b, &scalar_bits[start..end], &table);
        acc = Some(match acc {
            None => looked_up,
            Some(prev) => ec_add_affine_r1cs(b, &prev, &looked_up, false).0,
        });
        for _ in 0..w {
            chunk_base = chunk_base.double();
        }
        chunk_off = chunk_off.double();
    }
    acc.unwrap()
}

/// Shared BIP-340 challenge & scalar checks:
/// - Allocates `r_bytes`, `s_bytes`, enforces `r < SECP_P`, `s < SECP_N`
/// - Computes `e_raw = SHA256_midstate(BIP0340_CHALLENGE_MIDSTATE, 64, r || pk || msg)`
/// - Enforces canonical `e = e_raw mod SECP_N` and `neg_e = (SECP_N - e) mod SECP_N`
/// Returns `(r_bits, s_bits, neg_e_bits, first_r_wire)`.
fn bip340_challenge_and_scalars_r1cs(
    b: &mut Builder,
    pk_bytes: &[Byte],
    msg32: &[Byte],
    sig64: &[u8; 64],
) -> (Vec<Bit>, Vec<Bit>, Vec<Bit>, usize) {
    assert_eq!(pk_bytes.len(), 32);
    assert_eq!(msg32.len(), 32);

    let r_bytes = b.input_bytes(&sig64[0..32]);
    let s_bytes = b.input_bytes(&sig64[32..64]);
    let first_r_wire = r_bytes[0][0].wire.expect("r witness wire");

    let r_bits = be_bytes_to_le_bits(&r_bytes);
    let s_bits = be_bytes_to_le_bits(&s_bytes);
    let secp_n_bits = u256_const_bits(&SECP_N);

    // 1. Canonical r < SECP_P and s < SECP_N
    assert_lt_secp_p_bits(b, &r_bits);
    b.assert_gt_wide(&secp_n_bits, &s_bits);

    // 2. Exact BIP0340/challenge SHA-256 (skips constant block 0 via midstate!)
    let mut payload = Vec::with_capacity(96);
    payload.extend_from_slice(&r_bytes);
    payload.extend_from_slice(pk_bytes);
    payload.extend_from_slice(msg32);
    let e_raw_bytes = b.sha256_from_midstate(BIP0340_CHALLENGE_MIDSTATE, 64, &payload);
    let e_raw_bits = be_bytes_to_le_bits(&e_raw_bytes);
    let e_raw_val = bits_to_u256(&e_raw_bits);

    // 3. Exact reduction `e = e_raw mod SECP_N` (since 2 * SECP_N > 2^256, quotient is 1 bit!)
    let q_bit_v = cmp256(&e_raw_val, &SECP_N) != std::cmp::Ordering::Less;
    let q_bit = b.allocate_bit(q_bit_v, true);
    let e_val = if q_bit_v {
        sub256(&e_raw_val, &SECP_N).0
    } else {
        e_raw_val
    };
    let e_bits: Vec<Bit> = (0..256)
        .map(|i| b.allocate_bit(((e_val[i / 64] >> (i % 64)) & 1) != 0, true))
        .collect();
    b.assert_gt_wide(&secp_n_bits, &e_bits);
    let q_times_n: Vec<Bit> = (0..256)
        .map(|i| {
            if ((SECP_N[i / 64] >> (i % 64)) & 1) != 0 {
                q_bit
            } else {
                Bit::constant(false)
            }
        })
        .collect();
    let e_plus_qn = b.add_no_overflow(&e_bits, &q_times_n);
    bind_equal_bits(b, &e_plus_qn, &e_raw_bits);

    // 4. Exact `neg_e = (SECP_N - e) mod SECP_N` (handles both e == 0 and e > 0 soundly!)
    let e_is_zero_v = is_zero256(&e_val);
    let not_zero = b.allocate_bit(!e_is_zero_v, true);
    let neg_e_val = fn_neg(&e_val);
    let neg_e_bits: Vec<Bit> = (0..256)
        .map(|i| b.allocate_bit(((neg_e_val[i / 64] >> (i % 64)) & 1) != 0, true))
        .collect();
    b.assert_gt_wide(&secp_n_bits, &neg_e_bits);
    let rhs_n: Vec<Bit> = (0..256)
        .map(|i| {
            if ((SECP_N[i / 64] >> (i % 64)) & 1) != 0 {
                not_zero
            } else {
                Bit::constant(false)
            }
        })
        .collect();
    let e_plus_nege = b.add_no_overflow(&e_bits, &neg_e_bits);
    bind_equal_bits(b, &e_plus_nege, &rhs_n);

    (r_bits, s_bits, neg_e_bits, first_r_wire)
}

/// Complete, bit-exact BIP-340 Schnorr signature verification in KoalaBear R1CS for a pinned
/// x-only public key `pk_x` (e.g. `pk_oracle` or `pk_frost_vault`).
///
/// Enforces:
/// - `pk_x` lifts to valid on-curve point `P = lift_x(pk_x)` (checked at circuit build time)
/// - `r < SECP_P`, `s < SECP_N`
/// - `e = int(tagged_hash("BIP0340/challenge", r || pk_x || msg32)) mod n`
/// - `R = s*G + (-e)*P` is finite (not `O`), has even `R.y`, and `R.x == r`!
///
/// Returns a witness wire index (first bit of `r`) for mutation negative-control testing.
pub fn bip340_verify_pinned_r1cs(
    b: &mut Builder,
    pk_x: &[u8; 32],
    msg32: &[Byte],
    sig64: &[u8; 64],
) -> Result<usize, String> {
    let (px, py) = lift_x(pk_x).ok_or_else(|| "pinned BIP-340 pubkey has invalid lift_x".to_owned())?;
    let pk_const_bytes = Builder::constant_bytes(pk_x);
    let (r_bits, s_bits, neg_e_bits, first_r_wire) =
        bip340_challenge_and_scalars_r1cs(b, &pk_const_bytes, msg32, sig64);

    // Deterministic nothing-up-my-sleeve offset points H_G and H_P
    let (hg_x, hg_y) = hash_to_curve_point(b"SHZ-AUCTION-03/bip340-r1cs-offset-HG/v1");
    let (hp_x, hp_y) = hash_to_curve_point(b"SHZ-AUCTION-03/bip340-r1cs-offset-HP/v1");
    let hg = JacPoint::from_affine(hg_x, hg_y);
    let hp = JacPoint::from_affine(hp_x, hp_y);

    // Accumulate s*G + (2^37 - 1)*H_G, then add (-e)*P + (2^37 - 1)*H_P
    let acc1 = fixed_base_mul_w7_r1cs(b, &s_bits, JacPoint::generator(), hg, None);
    let acc2 = fixed_base_mul_w7_r1cs(b, &neg_e_bits, JacPoint::from_affine(px, py), hp, Some(acc1));

    // Final constant cancellation: C_cancel = -((2^37 - 1) * (H_G + H_P))
    let mult_2p37_m1: [u64; 4] = [(1u64 << 37) - 1, 0, 0, 0];
    let total_off = hg.add(&hp).scalar_mul(&mult_2p37_m1);
    let (cx, cy) = total_off
        .neg()
        .to_affine()
        .ok_or("cancellation offset hit infinity")?;
    let cancel_pt = EcPointR1cs {
        x: alloc_const_fp22(b, cx),
        y: alloc_const_fp22(b, cy),
    };

    // R = acc2 + C_cancel (fails x1 != x2 guard automatically if forged R == O!)
    let (_r_pt, rx_bits, ry_bits) = ec_add_affine_r1cs(b, &acc2, &cancel_pt, true);

    // Enforce R.x == r AND R.y is EVEN (`ry_bits[0] == 0`)!
    bind_equal_bits(b, &rx_bits, &r_bits);
    b.equal(ry_bits[0], Bit::constant(false));

    Ok(first_r_wire)
}

/// Complete, bit-exact BIP-340 Schnorr signature verification in KoalaBear R1CS for an UNPINNED
/// arbitrary participant x-only public key `pk_x_bytes` (witness/public in-circuit).
///
/// Enforces in-circuit:
/// - `pk_x < SECP_P`, `pk_y < SECP_P`, `pk_y` even, and `pk_y^2 == pk_x^3 + 7 (mod SECP_P)`
/// - `r < SECP_P`, `s < SECP_N`, exact `e` and `neg_e`
/// - `s * G` via `w = 7` fixed-base table + `(-e) * P` via 4-bit dynamic windowing
/// - `R.x == r` and `R.y` even!
pub fn bip340_verify_dynamic_r1cs(
    b: &mut Builder,
    pk_x_bytes: &[Byte],
    msg32: &[Byte],
    sig64: &[u8; 64],
) -> Result<usize, String> {
    assert_eq!(pk_x_bytes.len(), 32);
    let pk_x_bits = be_bytes_to_le_bits(pk_x_bytes);
    assert_lt_secp_p_bits(b, &pk_x_bits);
    let pk_x_fp = fp22_from_bits(b, &pk_x_bits);
    let pk_x_be = to_be_bytes_256(&pk_x_fp.val);
    let pk_y_val = lift_x(&pk_x_be).map(|(_, y)| y).unwrap_or(ZERO256);
    let (pk_y_fp, pk_y_bits) = alloc_fp22(b, pk_y_val);
    assert_lt_secp_p_bits(b, &pk_y_bits);
    b.equal(pk_y_bits[0], Bit::constant(false)); // BIP-340 lift_x: even Y!

    // Curve equation: pk_y^2 == pk_x^3 + 7 (mod SECP_P)
    let x_sq_v = fp_sq(&pk_x_fp.val);
    let y_sq_v = fp_sq(&pk_y_fp.val);
    let (x_sq, _) = alloc_fp22(b, x_sq_v);
    let (y_sq, _) = alloc_fp22(b, y_sq_v);
    let u_px = SignedLimbs22 {
        wires: pk_x_fp.limbs,
        vals: pk_x_fp.limb_vals.map(|x| x as i32),
        int_val: I512::from_u256(pk_x_fp.val, false),
    };
    let s_nxsq = mat_signed_lin_comb(b, &[], &[&x_sq], 0);
    constrain_fp22_mul_add(b, &u_px, &pk_x_fp, &s_nxsq);
    let u_py = SignedLimbs22 {
        wires: pk_y_fp.limbs,
        vals: pk_y_fp.limb_vals.map(|x| x as i32),
        int_val: I512::from_u256(pk_y_fp.val, false),
    };
    let s_nysq = mat_signed_lin_comb(b, &[], &[&y_sq], 0);
    constrain_fp22_mul_add(b, &u_py, &pk_y_fp, &s_nysq);
    // x_sq * pk_x + (7 - y_sq) == 0 (mod p)
    let u_xsq = SignedLimbs22 {
        wires: x_sq.limbs,
        vals: x_sq.limb_vals.map(|x| x as i32),
        int_val: I512::from_u256(x_sq.val, false),
    };
    let s_7_nysq = mat_signed_lin_comb(b, &[], &[&y_sq], 7);
    constrain_fp22_mul_add(b, &u_xsq, &pk_x_fp, &s_7_nysq);

    let p_pt = EcPointR1cs {
        x: pk_x_fp,
        y: pk_y_fp,
    };

    let (r_bits, s_bits, neg_e_bits, first_r_wire) =
        bip340_challenge_and_scalars_r1cs(b, pk_x_bytes, msg32, sig64);

    // 1. s * G + (2^37 - 1) * H_G via fixed-base w=7
    let (hg_x, hg_y) = hash_to_curve_point(b"SHZ-AUCTION-03/bip340-r1cs-offset-HG/v1");
    let (hd_x, hd_y) = hash_to_curve_point(b"SHZ-AUCTION-03/bip340-r1cs-offset-HDYN/v1");
    let hg = JacPoint::from_affine(hg_x, hg_y);
    let hd = JacPoint::from_affine(hd_x, hd_y);
    let sg_off = fixed_base_mul_w7_r1cs(b, &s_bits, JacPoint::generator(), hg, None);

    // 2. Build 4-bit dynamic table for `m * P + H_D` (`m = 0..15`):
    //    table[0] = H_D, table[m] = table[m-1] + P (15 affine adds, ZERO infinity!)
    let hd_pt = EcPointR1cs {
        x: alloc_const_fp22(b, hd_x),
        y: alloc_const_fp22(b, hd_y),
    };
    let mut dyn_table = [hd_pt; 16];
    for m in 1..16 {
        dyn_table[m] = ec_add_affine_r1cs(b, &dyn_table[m - 1], &p_pt, true).0;
    }

    // 3. 64 windows of 4 bits (MSB to LSB) for `(-e) * P`:
    //    Start `acc = dyn_table[win_63]` (= w_63 * P + H_D).
    //    For each remaining window j = 62..=0: `acc = 16 * acc + dyn_table[win_j]`.
    //    After all 64 windows: `acc = (-e) * P + K_off * H_D`, where
    //    `K_off = 1 + 16 + 16^2 + ... + 16^63 = (2^256 - 1) / 15` (exact integer!).
    let mut dyn_acc = lookup_witness_point_w4_r1cs(b, &neg_e_bits[252..256], &dyn_table);
    for w_idx in (0..63).rev() {
        for _ in 0..4 {
            dyn_acc = ec_double_affine_r1cs(b, &dyn_acc);
        }
        let step_pt = lookup_witness_point_w4_r1cs(b, &neg_e_bits[w_idx * 4..(w_idx + 1) * 4], &dyn_table);
        dyn_acc = ec_add_affine_r1cs(b, &dyn_acc, &step_pt, true).0;
    }

    // 4. Combine `sg_off + dyn_acc + C_cancel_dyn` where:
    //    C_cancel_dyn = -((2^37 - 1) * H_G + ((2^256 - 1) / 15) * H_D)
    //    Check `(2^256 - 1) / 15 = 0x1111111111111111_1111111111111111_1111111111111111_1111111111111111`!
    let k_off_hd: [u64; 4] = [
        0x1111111111111111,
        0x1111111111111111,
        0x1111111111111111,
        0x1111111111111111,
    ];
    let mult_2p37_m1: [u64; 4] = [(1u64 << 37) - 1, 0, 0, 0];
    let total_off = hg.scalar_mul(&mult_2p37_m1).add(&hd.scalar_mul(&k_off_hd));
    let (cx, cy) = total_off
        .neg()
        .to_affine()
        .ok_or("dynamic cancellation offset hit infinity")?;
    let cancel_pt = EcPointR1cs {
        x: alloc_const_fp22(b, cx),
        y: alloc_const_fp22(b, cy),
    };

    let combined = ec_add_affine_r1cs(b, &sg_off, &dyn_acc, false).0;
    let (_r_pt, rx_bits, ry_bits) = ec_add_affine_r1cs(b, &combined, &cancel_pt, true);
    bind_equal_bits(b, &rx_bits, &r_bits);
    b.equal(ry_bits[0], Bit::constant(false));

    Ok(first_r_wire)
}

// =============================================================================
// Standalone BIP-340 Circuits for Benchmarking, GPU Proving & Auth Separation
// =============================================================================

/// Single pinned BIP-340 verification circuit (`experimental/shz-bip340-single/v1`).
/// Public inputs: `msg32[32]` bytes (32 felts); `pk_x` is pinned into the circuit VK!
pub fn synth_bip340_single_v1(
    pk_x: &[u8; 32],
    msg32: &[u8; 32],
    sig64: &[u8; 64],
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize, Value), String> {
    let mut b = Builder::default();
    b.set_route_linear_to_c(true);
    let msg_b = b.input_bytes(msg32);
    b.bind_public_bytes(&msg_b, msg32);
    let flip_w = bip340_verify_pinned_r1cs(&mut b, pk_x, &msg_b, sig64)?;
    let (shape, wit, pub_io) = b.finish();
    let max_nnz = shape
        .a
        .entries
        .len()
        .max(shape.b.entries.len())
        .max(shape.c.entries.len());
    let summary = json!({
        "relation_id": REL_BIP340_SINGLE_V1_ID,
        "pk_x_hex": hex::encode(pk_x),
        "msg32_hex": hex::encode(msg32),
        "num_cons": shape.num_cons,
        "padded_cons_pow2": shape.num_cons.next_power_of_two(),
        "nnz_a": shape.a.entries.len(),
        "nnz_b": shape.b.entries.len(),
        "nnz_c": shape.c.entries.len(),
        "max_nnz": max_nnz,
        "value_domain_size": max_nnz.next_power_of_two(),
    });
    Ok((shape, wit, pub_io, flip_w, summary))
}

/// Dual pinned BIP-340 verification circuit (`experimental/shz-bip340-oracle-frost-auth/v1`):
/// Verifies BOTH real BIP-340 Oracle Attestation (`pk_oracle` signing `oracle_msg32`) AND
/// real BIP-340 FROST Vault Aggregate Authorization (`pk_frost` signing `settlement_msg32`)
/// in a single Spartan-WHIR proof!
pub fn synth_bip340_oracle_frost_auth_v1(
    pk_oracle: &[u8; 32],
    oracle_msg32: &[u8; 32],
    oracle_sig64: &[u8; 64],
    pk_frost: &[u8; 32],
    settlement_msg32: &[u8; 32],
    frost_sig64: &[u8; 64],
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize, Value), String> {
    let mut b = Builder::default();
    b.set_route_linear_to_c(true);
    let omsg_b = b.input_bytes(oracle_msg32);
    let smsg_b = b.input_bytes(settlement_msg32);
    b.bind_public_bytes(&omsg_b, oracle_msg32);
    b.bind_public_bytes(&smsg_b, settlement_msg32);
    let flip_w = bip340_verify_pinned_r1cs(&mut b, pk_oracle, &omsg_b, oracle_sig64)?;
    let _ = bip340_verify_pinned_r1cs(&mut b, pk_frost, &smsg_b, frost_sig64)?;
    let (shape, wit, pub_io) = b.finish();
    let max_nnz = shape
        .a
        .entries
        .len()
        .max(shape.b.entries.len())
        .max(shape.c.entries.len());
    let summary = json!({
        "relation_id": REL_BIP340_ORACLE_FROST_AUTH_V1_ID,
        "pk_oracle_hex": hex::encode(pk_oracle),
        "oracle_msg32_hex": hex::encode(oracle_msg32),
        "pk_frost_hex": hex::encode(pk_frost),
        "settlement_msg32_hex": hex::encode(settlement_msg32),
        "num_cons": shape.num_cons,
        "padded_cons_pow2": shape.num_cons.next_power_of_two(),
        "nnz_a": shape.a.entries.len(),
        "nnz_b": shape.b.entries.len(),
        "nnz_c": shape.c.entries.len(),
        "max_nnz": max_nnz,
        "value_domain_size": max_nnz.next_power_of_two(),
    });
    Ok((shape, wit, pub_io, flip_w, summary))
}

/// Unpinned arbitrary-participant BIP-340 verification circuit (`experimental/shz-bip340-dynamic-pubkey/v1`).
/// Public inputs: `pk_x[32] || msg32[32]` (64 felts).
pub fn synth_bip340_dynamic_pubkey_v1(
    pk_x: &[u8; 32],
    msg32: &[u8; 32],
    sig64: &[u8; 64],
) -> Result<(R1csShape<F>, R1csWitness<F>, Vec<F>, usize, Value), String> {
    let mut b = Builder::default();
    b.set_route_linear_to_c(true);
    let pk_b = b.input_bytes(pk_x);
    let msg_b = b.input_bytes(msg32);
    b.bind_public_bytes(&pk_b, pk_x);
    b.bind_public_bytes(&msg_b, msg32);
    let flip_w = bip340_verify_dynamic_r1cs(&mut b, &pk_b, &msg_b, sig64)?;
    let (shape, wit, pub_io) = b.finish();
    let max_nnz = shape
        .a
        .entries
        .len()
        .max(shape.b.entries.len())
        .max(shape.c.entries.len());
    let summary = json!({
        "relation_id": REL_BIP340_DYNAMIC_PUBKEY_V1_ID,
        "pk_x_hex": hex::encode(pk_x),
        "msg32_hex": hex::encode(msg32),
        "num_cons": shape.num_cons,
        "padded_cons_pow2": shape.num_cons.next_power_of_two(),
        "nnz_a": shape.a.entries.len(),
        "nnz_b": shape.b.entries.len(),
        "nnz_c": shape.c.entries.len(),
        "max_nnz": max_nnz,
        "value_domain_size": max_nnz.next_power_of_two(),
    });
    Ok((shape, wit, pub_io, flip_w, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate_satisfaction;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const OFFICIAL_VECTORS: [(&str, &str, &str, &str, &str); 4] = [
        (
            "0000000000000000000000000000000000000000000000000000000000000003",
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        ),
        (
            "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        ),
        (
            "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
            "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
            "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
            "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
            "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
        ),
        (
            "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
            "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
        ),
    ];

    #[test]
    fn official_bip340_vectors_0_1_2_3_and_8_adversarial_controls_in_koalabear_r1cs() {
        for (idx, (sk_h, pk_h, aux_h, msg_h, sig_h)) in OFFICIAL_VECTORS.iter().enumerate() {
            let sk: [u8; 32] = unhex(sk_h).try_into().unwrap();
            let pk: [u8; 32] = unhex(pk_h).try_into().unwrap();
            let aux: [u8; 32] = unhex(aux_h).try_into().unwrap();
            let msg: [u8; 32] = unhex(msg_h).try_into().unwrap();
            let sig: [u8; 64] = unhex(sig_h).try_into().unwrap();

            assert_eq!(bip340_pubkey_from_seckey(&sk).unwrap(), pk);
            assert_eq!(bip340_sign(&msg, &sk, &aux).unwrap(), sig);
            assert!(bip340_verify(&msg, &pk, &sig));

            let (shape, wit, pub_io, flip_w, sum) =
                synth_bip340_single_v1(&pk, &msg, &sig).expect("synth pinned BIP-340");
            validate_satisfaction(&shape, &wit, &pub_io)
                .unwrap_or_else(|e| panic!("official BIP-340 vector {idx} MUST satisfy R1CS: {e:?}"));
            let mut bad_w = wit.clone();
            bad_w.w[flip_w] += F::ONE;
            assert!(validate_satisfaction(&shape, &bad_w, &pub_io).is_err());
            if idx == 0 {
                eprintln!("BIP-340 PINNED single R1CS: {}", sum);
            }
        }

        // Dual Oracle + FROST auth circuit (vectors 0 and 1)
        let pk0: [u8; 32] = unhex(OFFICIAL_VECTORS[0].1).try_into().unwrap();
        let msg0: [u8; 32] = unhex(OFFICIAL_VECTORS[0].3).try_into().unwrap();
        let sig0: [u8; 64] = unhex(OFFICIAL_VECTORS[0].4).try_into().unwrap();
        let pk1: [u8; 32] = unhex(OFFICIAL_VECTORS[1].1).try_into().unwrap();
        let msg1: [u8; 32] = unhex(OFFICIAL_VECTORS[1].3).try_into().unwrap();
        let sig1: [u8; 64] = unhex(OFFICIAL_VECTORS[1].4).try_into().unwrap();

        let (sd, wd, pd, _, sum_d) =
            synth_bip340_oracle_frost_auth_v1(&pk0, &msg0, &sig0, &pk1, &msg1, &sig1).unwrap();
        validate_satisfaction(&sd, &wd, &pd).expect("dual Oracle+FROST BIP-340 MUST satisfy");
        eprintln!("BIP-340 DUAL Oracle+FROST R1CS: {}", sum_d);

        // Unpinned dynamic-pubkey BIP-340 circuit (vector 0)
        let (sdyn, wdyn, pdyn, flip_dyn, sum_dyn) =
            synth_bip340_dynamic_pubkey_v1(&pk0, &msg0, &sig0).unwrap();
        validate_satisfaction(&sdyn, &wdyn, &pdyn)
            .expect("dynamic-pubkey BIP-340 vector 0 MUST satisfy");
        let mut bad_wdyn = wdyn.clone();
        bad_wdyn.w[flip_dyn] += F::ONE;
        assert!(validate_satisfaction(&sdyn, &bad_wdyn, &pdyn).is_err());
        eprintln!("BIP-340 DYNAMIC-PUBKEY R1CS: {}", sum_dyn);

        // 8 Adversarial Negative Controls on pinned BIP-340 R1CS
        // 1. Tampered r_x
        {
            let mut s = sig0;
            s[31] ^= 1;
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk0, &msg0, &s).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "tampered r MUST fail");
        }
        // 2. Tampered s
        {
            let mut s = sig0;
            s[63] ^= 1;
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk0, &msg0, &s).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "tampered s MUST fail");
        }
        // 3. Tampered msg
        {
            let mut m = msg0;
            m[0] ^= 1;
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk0, &m, &sig0).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "tampered msg MUST fail");
        }
        // 4. Wrong pinned pubkey
        {
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk1, &msg0, &sig0).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "wrong pk MUST fail");
        }
        // 5. Non-canonical r == SECP_P
        {
            let mut s = sig0;
            s[0..32].copy_from_slice(&to_be_bytes_256(&SECP_P));
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk0, &msg0, &s).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "r == SECP_P MUST fail");
        }
        // 6. Non-canonical s == SECP_N
        {
            let mut s = sig0;
            s[32..64].copy_from_slice(&to_be_bytes_256(&SECP_N));
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk0, &msg0, &s).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "s == SECP_N MUST fail");
        }
        // 7. Odd-Y R forgery: craft (r, s) such that R = s*G - e*P has ODD y (negate s -> R' = -R!)
        //    Actually pick arbitrary k where k*G has odd y, sign without negating k:
        {
            let sk0: [u8; 32] = unhex(OFFICIAL_VECTORS[0].0).try_into().unwrap();
            let d0 = from_be_bytes_256(&sk0);
            let (_, py0) = JacPoint::generator().scalar_mul(&d0).to_affine().unwrap();
            let d = if (py0[0] & 1) == 0 { d0 } else { fn_neg(&d0) };
            // Find k with odd R.y
            let mut odd_sig = [0u8; 64];
            for k_u64 in 1u64..100 {
                let k = [k_u64, 0, 0, 0];
                let (rx, ry) = JacPoint::generator().scalar_mul(&k).to_affine().unwrap();
                if (ry[0] & 1) == 1 {
                    let r_b = to_be_bytes_256(&rx);
                    let mut ch_in = Vec::with_capacity(96);
                    ch_in.extend_from_slice(&r_b);
                    ch_in.extend_from_slice(&pk0);
                    ch_in.extend_from_slice(&msg0);
                    let e = fn_reduce(&from_be_bytes_256(&tagged_hash("BIP0340/challenge", &ch_in)));
                    let s_odd = fn_add(&k, &fn_mul(&e, &d));
                    odd_sig[0..32].copy_from_slice(&r_b);
                    odd_sig[32..64].copy_from_slice(&to_be_bytes_256(&s_odd));
                    break;
                }
            }
            assert!(!bip340_verify(&msg0, &pk0, &odd_sig));
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk0, &msg0, &odd_sig).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "odd-Y R MUST fail");
        }
        // 8. Forged R == O (s = e * d so s*G - e*P == O!)
        {
            let sk0: [u8; 32] = unhex(OFFICIAL_VECTORS[0].0).try_into().unwrap();
            let d0 = from_be_bytes_256(&sk0);
            let (_, py0) = JacPoint::generator().scalar_mul(&d0).to_affine().unwrap();
            let d = if (py0[0] & 1) == 0 { d0 } else { fn_neg(&d0) };
            let r_b = [1u8; 32];
            let mut ch_in = Vec::with_capacity(96);
            ch_in.extend_from_slice(&r_b);
            ch_in.extend_from_slice(&pk0);
            ch_in.extend_from_slice(&msg0);
            let e = fn_reduce(&from_be_bytes_256(&tagged_hash("BIP0340/challenge", &ch_in)));
            let s_inf = fn_mul(&e, &d);
            let mut inf_sig = [0u8; 64];
            inf_sig[0..32].copy_from_slice(&r_b);
            inf_sig[32..64].copy_from_slice(&to_be_bytes_256(&s_inf));
            assert!(!bip340_verify(&msg0, &pk0, &inf_sig));
            let (sh, w, p, _, _) = synth_bip340_single_v1(&pk0, &msg0, &inf_sig).unwrap();
            assert!(validate_satisfaction(&sh, &w, &p).is_err(), "forged R == O MUST fail");
        }
    }
}
