//! SHZ-AUCTION-02 Field-Native KoalaBear R1CS Gadgets.
//!
//! Provides overflow-free checked integer limbs, canonical Plonky3 `458ef546`
//! Poseidon2-16 and Poseidon2-24 permutations/sponges, 9-point Toom-Cook
//! quintic extension (`F[X]/(X^5 + X^2 - 1)`) multiplication for 145-bit
//! Schwartz-Zippel multiset grand-product checks, and exact field-native
//! `round_half_even` inverse BTC/USD DLC payoff constraints.

use std::sync::OnceLock;

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use spartan_whir::engine::F;

use crate::r1cs::{Builder, Byte};

/// KoalaBear prime `P = 2^31 - 2^24 + 1 = 0x7f00_0001`.
pub const KOALA_P: u32 = 0x7f00_0001;

// ---------------------------------------------------------------------------
// Canonical Plonky3 `458ef546` Poseidon2KoalaBear<16> & <24> Constants
// (Matches `spartan_whir::poseidon_merkle_compress` & `poseidon_merkle_hash` bit-for-bit)
// ---------------------------------------------------------------------------

pub const RC16_EXT_INIT: [u32; 64] = [
    0x7ee56a48, 0x11367045, 0x12e41941, 0x7ebbc12b, 0x1970b7d5, 0x662b60e8, 0x3e4990c6, 0x679f91f5,
    0x350813bb, 0x00874ad4, 0x28a0081a, 0x18fa5872, 0x5f25b071, 0x5e5d5998, 0x5e6fd3e7, 0x5b2e2660,
    0x6f1837bf, 0x3fe6182b, 0x1edd7ac5, 0x57470d00, 0x43d486d5, 0x1982c70f, 0x0ea53af9, 0x61d6165b,
    0x51639c00, 0x2dec352c, 0x2950e531, 0x2d2cb947, 0x08256cef, 0x1a0109f6, 0x1f51faf3, 0x5cef1c62,
    0x3d65e50e, 0x33d91626, 0x133d5a1e, 0x0ff49b0d, 0x38900cd1, 0x2c22cc3f, 0x28852bb2, 0x06c65a02,
    0x7b2cf7bc, 0x68016e1a, 0x15e16bc0, 0x5248149a, 0x6dd212a0, 0x18d6830a, 0x5001be82, 0x64dac34e,
    0x5902b287, 0x426583a0, 0x0c921632, 0x3fe028a5, 0x245f8e49, 0x43bb297e, 0x7873dbd9, 0x3cc987df,
    0x286bb4ce, 0x640a8dcd, 0x512a8e36, 0x03a4cf55, 0x481837a2, 0x03d6da84, 0x73726ac7, 0x760e7fdf,
];

pub const RC16_EXT_FINAL: [u32; 64] = [
    0x43e7dc24, 0x259a5d61, 0x27e85a3b, 0x1b9133fa, 0x343e5628, 0x485cd4c2, 0x16e269f5, 0x165b60c6,
    0x25f683d9, 0x124f81f9, 0x174331f9, 0x77344dc5, 0x5a821dba, 0x5fc4177f, 0x54153bf5, 0x5e3f1194,
    0x3bdbf191, 0x088c84a3, 0x68256c9b, 0x3c90bbc6, 0x6846166a, 0x03f4238d, 0x463335fb, 0x5e3d3551,
    0x6e59ae6f, 0x32d06cc0, 0x596293f3, 0x6c87edb2, 0x08fc60b5, 0x34bcca80, 0x24f007f3, 0x62731c6f,
    0x1e1db6c6, 0x0ca409bb, 0x585c1e78, 0x56e94edc, 0x16d22734, 0x18e11467, 0x7b2c3730, 0x770075e4,
    0x35d1b18c, 0x22be3db5, 0x4fb1fbb7, 0x477cb3ed, 0x7d5311c6, 0x5b62ae7d, 0x559c5fa8, 0x77f15048,
    0x3211570b, 0x490fef6a, 0x77ec311f, 0x2247171b, 0x4e0ac711, 0x2edf69c9, 0x3b5a8850, 0x65809421,
    0x5619b4aa, 0x362019a7, 0x6bf9d4ed, 0x5b413dff, 0x617e181e, 0x5e7ab57b, 0x33ad7833, 0x3466c7ca,
];

pub const RC16_INT: [u32; 20] = [
    0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573, 0x45a7ccdb, 0x44061375, 0x154077a5, 0x45744faa,
    0x4eb5e5ee, 0x3794e83f, 0x47c7093c, 0x5694903c, 0x69cb6299, 0x373df84c, 0x46a0df58, 0x46b8758a,
    0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
];

pub const DIAG16: [u32; 16] = [
    2130706431, 1, 2, 1065353217, 3, 4, 1065353216, 2130706430, 2130706429, 2122383361, 1864368129,
    2130706306, 8323072, 266338304, 133169152, 127,
];

pub const RC24_EXT_INIT: [u32; 96] = [
    0x1d0939dc, 0x6d050f8d, 0x628058ad, 0x2681385d, 0x3e3c62be, 0x032cfad8, 0x5a91ba3c, 0x015a56e6,
    0x696b889c, 0x0dbcd780, 0x5881b5c9, 0x2a076f2e, 0x55393055, 0x6513a085, 0x547ac78f, 0x4281c5b8,
    0x3e7a3f6c, 0x34562c19, 0x2c04e679, 0x0ed78234, 0x5f7a1aa9, 0x0177640e, 0x0ea4f8d1, 0x15be7692,
    0x6eafdd62, 0x71a572c6, 0x72416f0a, 0x31ce1ad3, 0x2136a0cf, 0x1507c0eb, 0x1eb6e07a, 0x3a0ccf7b,
    0x38e4bf31, 0x44128286, 0x6b05e976, 0x244a9b92, 0x6e4b32a8, 0x78ee2496, 0x4761115b, 0x3d3a7077,
    0x75d3c670, 0x396a2475, 0x26dd00b4, 0x7df50f59, 0x0cb922df, 0x0568b190, 0x5bd3fcd6, 0x1351f58e,
    0x52191b5f, 0x119171b8, 0x1e8bb727, 0x27d21f26, 0x36146613, 0x1ee817a2, 0x71abe84e, 0x44b88070,
    0x5dc04410, 0x2aeaa2f6, 0x2b7bb311, 0x6906884d, 0x0522e053, 0x0c45a214, 0x1b016998, 0x479b1052,
    0x3acc89be, 0x0776021a, 0x7a34a1f5, 0x70f87911, 0x2caf9d9e, 0x026aff1b, 0x2c42468e, 0x67726b45,
    0x09b6f53c, 0x73d76589, 0x5793eeb0, 0x29e720f3, 0x75fc8bdf, 0x4c2fae0e, 0x20b41db3, 0x7e491510,
    0x2cadef18, 0x57fc24d6, 0x4d1ade4a, 0x36bf8e3c, 0x3511b63c, 0x64d8476f, 0x732ba706, 0x46634978,
    0x0521c17c, 0x5ee69212, 0x3559cba9, 0x2b33df89, 0x653538d6, 0x5fde8344, 0x4091605d, 0x2933bdde,
];

pub const RC24_EXT_FINAL: [u32; 96] = [
    0x7d232359, 0x389d82f9, 0x259b2e6c, 0x45a94def, 0x0d497380, 0x5b049135, 0x3c268399, 0x78feb2f9,
    0x300a3eec, 0x505165bb, 0x20300973, 0x2327c081, 0x1a45a2f4, 0x5b32ea2e, 0x2d5d1a70, 0x053e613e,
    0x5433e39f, 0x495529f0, 0x1eaa1aa9, 0x578f572a, 0x698ede71, 0x5a0f9dba, 0x398a2e96, 0x0c7b2925,
    0x2e6b9564, 0x026b00de, 0x7644c1e9, 0x5c23d0bd, 0x3470b5ef, 0x6013cf3a, 0x48747288, 0x13b7a543,
    0x3eaebd44, 0x0004e60c, 0x1e8363a2, 0x2343259a, 0x69da0c2a, 0x06e3e4c4, 0x1095018e, 0x0deea348,
    0x1f4c5513, 0x4f9a3a98, 0x3179112b, 0x524abb1f, 0x21615ba2, 0x23ab4065, 0x1202a1d1, 0x21d25b83,
    0x6ed17c2f, 0x391e6b09, 0x5e4ed894, 0x6a2f58f2, 0x5d980d70, 0x3fa48c5e, 0x1f6366f7, 0x63540f5f,
    0x6a8235ed, 0x14c12a78, 0x6edde1c9, 0x58ce1c22, 0x718588bb, 0x334313ad, 0x7478dbc7, 0x647ad52f,
    0x39e82049, 0x6fee146a, 0x082c2f24, 0x1f093015, 0x30173c18, 0x53f70c0d, 0x6028ab0c, 0x2f47a1ee,
    0x26a6780e, 0x3540bc83, 0x1812b49f, 0x5149c827, 0x631dd925, 0x001f2dea, 0x7dc05194, 0x3789672e,
    0x7cabf72e, 0x242dbe2f, 0x0b07a51d, 0x38653650, 0x50785c4e, 0x60e8a7e0, 0x07464338, 0x3482d6e1,
    0x08a69f1e, 0x3f2aff24, 0x5814c30d, 0x13fecab2, 0x61cb291a, 0x68c8226f, 0x5c757eea, 0x289b4e1e,
];

pub const RC24_INT: [u32; 23] = [
    0x1395d4ca, 0x5dbac049, 0x51fc2727, 0x13407399, 0x39ac6953, 0x45e8726c, 0x75a7311c, 0x599f82c9,
    0x702cf13b, 0x026b8955, 0x44e09bbc, 0x2211207f, 0x5128b4e3, 0x591c41af, 0x674f5c68, 0x3981d0d3,
    0x2d82f898, 0x707cd267, 0x3b4cca45, 0x2ad0dc3c, 0x0cb79b37, 0x23f2f4e8, 0x3de4e739,
];

pub const DIAG24: [u32; 24] = [
    2130706431, 1, 2, 1065353217, 3, 4, 1065353216, 2130706430, 2130706429, 2122383361, 1598029825,
    1864368129, 1997537281, 2064121857, 2097414145, 2130706306, 8323072, 266338304, 133169152,
    66584576, 33292288, 16646144, 4161536, 127,
];

// ---------------------------------------------------------------------------
// Linear Combination (`Lc`) Primitive Over KoalaBear R1CS
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Lc {
    pub terms: Vec<(usize, F)>,
    pub val: F,
}

impl Lc {
    pub fn zero() -> Self {
        Self {
            terms: Vec::new(),
            val: F::ZERO,
        }
    }

    pub fn constant(v: F) -> Self {
        if v == F::ZERO {
            Self::zero()
        } else {
            Self {
                terms: vec![(Builder::const_col(), v)],
                val: v,
            }
        }
    }

    pub fn from_u32(v: u32) -> Self {
        Self::constant(F::from_u32(v))
    }

    pub fn wire(col: usize, val: F) -> Self {
        Self {
            terms: vec![(col, F::ONE)],
            val,
        }
    }

    pub fn add_scaled(&self, other: &Lc, scale: F) -> Self {
        if scale == F::ZERO {
            return self.clone();
        }
        let mut terms = self.terms.clone();
        for &(col, coeff) in &other.terms {
            let add_c = coeff * scale;
            if add_c == F::ZERO {
                continue;
            }
            if let Some(pos) = terms.iter().position(|(c, _)| *c == col) {
                terms[pos].1 += add_c;
                if terms[pos].1 == F::ZERO {
                    let _ = terms.swap_remove(pos);
                }
            } else {
                terms.push((col, add_c));
            }
        }
        Self {
            terms,
            val: self.val + other.val * scale,
        }
    }

    pub fn add(&self, other: &Lc) -> Self {
        self.add_scaled(other, F::ONE)
    }

    pub fn sub(&self, other: &Lc) -> Self {
        self.add_scaled(other, -F::ONE)
    }

    pub fn add_const(&self, c: F) -> Self {
        if c == F::ZERO {
            return self.clone();
        }
        self.add(&Self::constant(c))
    }

    pub fn scale(&self, s: F) -> Self {
        if s == F::ZERO {
            return Self::zero();
        }
        if s == F::ONE {
            return self.clone();
        }
        Self {
            terms: self.terms.iter().map(|&(col, c)| (col, c * s)).collect(),
            val: self.val * s,
        }
    }

    pub fn neg(&self) -> Self {
        self.scale(-F::ONE)
    }

    pub fn first_wire(&self) -> Option<usize> {
        let cc = Builder::const_col();
        self.terms.iter().find(|(col, _)| *col < cc - 1_000_000).map(|(c, _)| *c)
    }
}

pub fn alloc_lc(b: &mut Builder, val: F) -> Lc {
    let w = b.alloc_field_wire(val);
    Lc::wire(w, val)
}

pub fn alloc_bool_lc(b: &mut Builder, bit: bool) -> Lc {
    let lc = alloc_lc(b, if bit { F::ONE } else { F::ZERO });
    b.constrain_raw(
        lc.terms.clone(),
        lc.add_const(-F::ONE).terms,
        Vec::new(),
    );
    lc
}

pub fn assert_lc_eq(b: &mut Builder, x: &Lc, y: &Lc) {
    let diff = x.sub(y);
    if !diff.terms.is_empty() {
        b.linear_zero_raw(diff.terms);
    }
}

pub fn assert_lc_zero(b: &mut Builder, x: &Lc) {
    if !x.terms.is_empty() {
        b.linear_zero_raw(x.terms.clone());
    }
}

pub fn mul_lc(b: &mut Builder, x: &Lc, y: &Lc) -> Lc {
    let out = alloc_lc(b, x.val * y.val);
    b.constrain_raw(x.terms.clone(), y.terms.clone(), out.terms.clone());
    out
}

pub fn materialize_lc(b: &mut Builder, x: &Lc) -> Lc {
    if x.terms.len() <= 1 {
        return x.clone();
    }
    let out = alloc_lc(b, x.val);
    assert_lc_eq(b, x, &out);
    out
}

pub fn bind_public_lc(b: &mut Builder, x: &Lc, expected: F) {
    let idx = b.push_public_field(expected);
    let pub_lc = Lc {
        terms: vec![(Builder::public_col(idx), F::ONE)],
        val: expected,
    };
    assert_lc_eq(b, x, &pub_lc);
}

/// Conditional selection: `sel ? when_true : when_false` (1 constraint).
pub fn mux_lc(b: &mut Builder, sel: &Lc, when_true: &Lc, when_false: &Lc) -> Lc {
    let out_val = if sel.val == F::ONE {
        when_true.val
    } else {
        when_false.val
    };
    let out = alloc_lc(b, out_val);
    // sel * (when_true - when_false) == out - when_false
    b.constrain_raw(
        sel.terms.clone(),
        when_true.sub(when_false).terms,
        out.sub(when_false).terms,
    );
    out
}

/// Enforce `x != 0` via inverse witness (1 constraint).
pub fn assert_nonzero_lc(b: &mut Builder, x: &Lc) {
    let inv_v = if x.val == F::ZERO {
        F::ZERO
    } else {
        x.val.inverse()
    };
    let inv = alloc_lc(b, inv_v);
    b.constrain_raw(
        x.terms.clone(),
        inv.terms,
        vec![(Builder::const_col(), F::ONE)],
    );
}

/// Return boolean `1` iff `x == 0`, else `0` (2 constraints).
pub fn is_zero_lc(b: &mut Builder, x: &Lc) -> Lc {
    let is_z = x.val == F::ZERO;
    let out = alloc_lc(b, if is_z { F::ONE } else { F::ZERO });
    let inv = alloc_lc(b, if is_z { F::ZERO } else { x.val.inverse() });
    // x * inv == 1 - out
    b.constrain_raw(
        x.terms.clone(),
        inv.terms,
        Lc::constant(F::ONE).sub(&out).terms,
    );
    // x * out == 0
    b.constrain_raw(x.terms.clone(), out.terms.clone(), Vec::new());
    out
}

/// Allocate `width` (`<= 30`) boolean bits representing `val` in `[0, 2^width)` and return `(packed_lc, bits)`.
pub fn alloc_range_checked_u30(b: &mut Builder, val: u32, width: usize) -> (Lc, Vec<Lc>) {
    assert!(width <= 30, "u30 range check width must stay strictly below KoalaBear prime");
    let mut bits = Vec::with_capacity(width);
    let mut packed = Lc::zero();
    for i in 0..width {
        let bit_val = ((val >> i) & 1) != 0;
        let bit = alloc_bool_lc(b, bit_val);
        packed = packed.add_scaled(&bit, F::from_u32(1u32 << i));
        bits.push(bit);
    }
    (packed, bits)
}

/// Range-check an existing `Lc` to lie in `[0, 2^width)` (`width <= 30`), returning its little-endian bits.
pub fn constrain_range_u30(b: &mut Builder, x: &Lc, width: usize) -> Vec<Lc> {
    let v = x.val.as_canonical_u32();
    let (packed, bits) = alloc_range_checked_u30(b, v, width);
    assert_lc_eq(b, x, &packed);
    bits
}

/// Convert a range-checked `Lc` (`width <= 30`) into `num_bytes` (`<= 4`) little-endian SHA-256 `Byte`s.
pub fn lc_to_le_bytes(b: &mut Builder, x: &Lc, width: usize, num_bytes: usize) -> Vec<Byte> {
    assert!(num_bytes <= 4 && width <= num_bytes * 8 && width <= 30);
    let bits = constrain_range_u30(b, x, width);
    let mut out = Vec::with_capacity(num_bytes);
    for byte_idx in 0..num_bytes {
        let byte: Byte = std::array::from_fn(|bit_idx| {
            let g = byte_idx * 8 + bit_idx;
            if g < width {
                let w = bits[g].first_wire().expect("bit wire");
                Builder::bit_from_wire(w, bits[g].val == F::ONE)
            } else {
                Builder::constant_bytes(&[0])[0][0]
            }
        });
        out.push(byte);
    }
    out
}

/// Convert an arbitrary canonical KoalaBear `Lc` (`< P = 0x7f00_0001`) into 4 little-endian `Byte`s,
/// enforcing strict canonicality `< P` (`31` bits + reject top 7 bits all 1 unless lower 24 bits are 0).
pub fn canonical_field_to_le_bytes(b: &mut Builder, x: &Lc) -> [Byte; 4] {
    let v = x.val.as_canonical_u32();
    let mut bit_lcs = Vec::with_capacity(31);
    let mut packed = Lc::zero();
    for i in 0..31 {
        let bit = alloc_bool_lc(b, ((v >> i) & 1) != 0);
        packed = packed.add_scaled(&bit, F::from_u32(1u32 << i));
        bit_lcs.push(bit);
    }
    // Wait: `2^30 + ...` can equal `P` (`0x7f00_0001`) or `> P` (all top 7 bits [24..31] == 1).
    // Since `P = (0x7f << 24) + 1`, a 31-bit integer `< P` iff NOT (top7 == 0x7f AND low24 >= 1),
    // i.e. if `all_top7 == 1`, then `low24 == 0`!
    assert_lc_eq(b, x, &packed);
    let mut all_top7 = bit_lcs[24].clone();
    for i in 25..31 {
        all_top7 = mul_lc(b, &all_top7, &bit_lcs[i]);
    }
    let mut low24 = Lc::zero();
    for i in 0..24 {
        low24 = low24.add_scaled(&bit_lcs[i], F::from_u32(1u32 << i));
    }
    // all_top7 * low24 == 0 guarantees value <= 0x7f00_0000 = P - 1!
    b.constrain_raw(all_top7.terms, low24.terms, Vec::new());

    let zero_bit = Builder::constant_bytes(&[0])[0][0];
    std::array::from_fn(|byte_idx| {
        std::array::from_fn(|bit_idx| {
            let g = byte_idx * 8 + bit_idx;
            if g < 31 {
                let w = bit_lcs[g].first_wire().expect("bit wire");
                Builder::bit_from_wire(w, bit_lcs[g].val == F::ONE)
            } else {
                zero_bit
            }
        })
    })
}

// ---------------------------------------------------------------------------
// Checked 51-bit Unsigned Satoshi Integers: `val = lo (26b) + 2^26 * hi (25b)`
// ---------------------------------------------------------------------------

pub const LIMB26_BASE: u64 = 1u64 << 26;
pub const LIMB26_MASK: u64 = LIMB26_BASE - 1;

#[derive(Clone, Debug)]
pub struct LimbU51 {
    pub lo: Lc, // [0, 2^26)
    pub hi: Lc, // [0, 2^25)
}

impl LimbU51 {
    pub fn zero() -> Self {
        Self {
            lo: Lc::zero(),
            hi: Lc::zero(),
        }
    }

    pub fn u64_val(&self) -> u64 {
        (self.lo.val.as_canonical_u32() as u64)
            + ((self.hi.val.as_canonical_u32() as u64) << 26)
    }

    pub fn alloc_checked(b: &mut Builder, val: u64) -> Self {
        let lo_v = (val & LIMB26_MASK) as u32;
        let hi_v = ((val >> 26) & ((1u64 << 25) - 1)) as u32;
        let (lo, _) = alloc_range_checked_u30(b, lo_v, 26);
        let (hi, _) = alloc_range_checked_u30(b, hi_v, 25);
        Self { lo, hi }
    }

    pub fn alloc_checked_with_bits(b: &mut Builder, val: u64) -> (Self, Vec<Lc>, Vec<Lc>) {
        let lo_v = (val & LIMB26_MASK) as u32;
        let hi_v = ((val >> 26) & ((1u64 << 25) - 1)) as u32;
        let (lo, lo_bits) = alloc_range_checked_u30(b, lo_v, 26);
        let (hi, hi_bits) = alloc_range_checked_u30(b, hi_v, 25);
        (Self { lo, hi }, lo_bits, hi_bits)
    }

    pub fn to_le_bytes(&self, b: &mut Builder) -> [Byte; 8] {
        let lo_bits = constrain_range_u30(b, &self.lo, 26);
        let hi_bits = constrain_range_u30(b, &self.hi, 25);
        let zero_bit = Builder::constant_bytes(&[0])[0][0];
        std::array::from_fn(|byte_idx| {
            std::array::from_fn(|bit_idx| {
                let g = byte_idx * 8 + bit_idx;
                if g < 26 {
                    Builder::bit_from_wire(lo_bits[g].first_wire().unwrap(), lo_bits[g].val == F::ONE)
                } else if g < 51 {
                    let h = g - 26;
                    Builder::bit_from_wire(hi_bits[h].first_wire().unwrap(), hi_bits[h].val == F::ONE)
                } else {
                    zero_bit
                }
            })
        })
    }
}

/// Checked 51-bit addition: returns `c = a + b` with range-checked limbs `[0, 2^51)` (zero overflow).
pub fn add_u51(b: &mut Builder, a: &LimbU51, c_add: &LimbU51) -> LimbU51 {
    let av = a.u64_val();
    let bv = c_add.u64_val();
    let sum = av.wrapping_add(bv);
    let out = LimbU51::alloc_checked(b, sum);
    let carry_v = ((a.lo.val.as_canonical_u32() as u64) + (c_add.lo.val.as_canonical_u32() as u64)) >= LIMB26_BASE;
    let carry = alloc_bool_lc(b, carry_v);
    // a.lo + b.lo == out.lo + 2^26 * carry
    assert_lc_eq(
        b,
        &a.lo.add(&c_add.lo),
        &out.lo.add_scaled(&carry, F::from_u32(LIMB26_BASE as u32)),
    );
    // a.hi + b.hi + carry == out.hi (both sides < 2^26 < P, out.hi < 2^25 => sum < 2^51!)
    assert_lc_eq(b, &a.hi.add(&c_add.hi).add(&carry), &out.hi);
    out
}

/// Checked 51-bit addition verifying `a + b == expected` WITHOUT re-allocating `expected` (only 3 constraints!).
pub fn assert_add_u51_eq(b: &mut Builder, a: &LimbU51, rhs: &LimbU51, expected: &LimbU51) {
    let carry_v = ((a.lo.val.as_canonical_u32() as u64) + (rhs.lo.val.as_canonical_u32() as u64)) >= LIMB26_BASE;
    let carry = alloc_bool_lc(b, carry_v);
    assert_lc_eq(
        b,
        &a.lo.add(&rhs.lo),
        &expected.lo.add_scaled(&carry, F::from_u32(LIMB26_BASE as u32)),
    );
    assert_lc_eq(b, &a.hi.add(&rhs.hi).add(&carry), &expected.hi);
}

/// Enforce `a >= rhs` for two already-range-checked 51-bit values (returns `diff = a - rhs`).
pub fn assert_ge_u51(b: &mut Builder, a: &LimbU51, rhs: &LimbU51) -> LimbU51 {
    let diff = LimbU51::alloc_checked(b, a.u64_val().wrapping_sub(rhs.u64_val()));
    assert_add_u51_eq(b, rhs, &diff, a);
    diff
}

/// Enforce `a == rhs` for two `LimbU51` values.
pub fn assert_u51_eq(b: &mut Builder, a: &LimbU51, rhs: &LimbU51) {
    assert_lc_eq(b, &a.lo, &rhs.lo);
    assert_lc_eq(b, &a.hi, &rhs.hi);
}

pub fn mux_u51(b: &mut Builder, sel: &Lc, t: &LimbU51, f: &LimbU51) -> LimbU51 {
    LimbU51 {
        lo: mux_lc(b, sel, &t.lo, &f.lo),
        hi: mux_lc(b, sel, &t.hi, &f.hi),
    }
}

/// Checked 56-bit accumulation (`lo: 28b, hi: 28b`) for epoch-scale satoshi totals.
pub const LIMB28_BASE: u64 = 1u64 << 28;
pub const LIMB28_MASK: u64 = LIMB28_BASE - 1;

#[derive(Clone, Debug)]
pub struct LimbU56 {
    pub lo: Lc, // [0, 2^28)
    pub hi: Lc, // [0, 2^28)
}

impl LimbU56 {
    pub fn zero() -> Self {
        Self {
            lo: Lc::zero(),
            hi: Lc::zero(),
        }
    }

    pub fn u64_val(&self) -> u64 {
        (self.lo.val.as_canonical_u32() as u64)
            + ((self.hi.val.as_canonical_u32() as u64) << 28)
    }

    pub fn alloc_checked(b: &mut Builder, val: u64) -> Self {
        let (lo, _) = alloc_range_checked_u30(b, (val & LIMB28_MASK) as u32, 28);
        let (hi, _) = alloc_range_checked_u30(b, ((val >> 28) & LIMB28_MASK) as u32, 28);
        Self { lo, hi }
    }

    pub fn to_le_bytes(&self, b: &mut Builder) -> [Byte; 8] {
        let lo_bits = constrain_range_u30(b, &self.lo, 28);
        let hi_bits = constrain_range_u30(b, &self.hi, 28);
        let zero_bit = Builder::constant_bytes(&[0])[0][0];
        std::array::from_fn(|byte_idx| {
            std::array::from_fn(|bit_idx| {
                let g = byte_idx * 8 + bit_idx;
                if g < 28 {
                    Builder::bit_from_wire(lo_bits[g].first_wire().unwrap(), lo_bits[g].val == F::ONE)
                } else if g < 56 {
                    let h = g - 28;
                    Builder::bit_from_wire(hi_bits[h].first_wire().unwrap(), hi_bits[h].val == F::ONE)
                } else {
                    zero_bit
                }
            })
        })
    }
}

/// Add a `LimbU51` into a `LimbU56` running total cleanly without re-checking all 56 bits per step.
/// Accumulates in unconstrained limbs until finalized (safe for up to 16 fills? No: even better,
/// just add `u51` limbs in base `2^26` -> `2^28` with 2-bit carry -> 2 constraints!).
/// Actually, for up to `M <= 512` fills, summing `51`-bit totals: `sum_lo < 512 * 2^26` would exceed `p`!
/// So we maintain exact running `(lo: 28b, hi: 28b)` OR accumulate in `base 2^20` (Wait: `512 * 2^20 = 2^29 < p`!!).
/// Let's use `add_u56_u51` with exact carry check every step? Only 1 carry check + 56 bits would cost 56/fill.
/// BETTER: Sum `LimbU51`s in chunks of 16 (`16 * 2^26 = 2^30 < p`!!) so we ONLY range-check carries ONCE every 16 fills -> **3.5 constraints/fill!!**
pub fn sum_u51_list_to_u56(b: &mut Builder, items: &[LimbU51]) -> LimbU56 {
    let mut total_val = 0u64;
    for x in items {
        total_val = total_val.wrapping_add(x.u64_val());
    }
    let out = LimbU56::alloc_checked(b, total_val);
    // Chunk into groups of <= 16 items so `sum(lo) < 16 * 2^26 = 2^30 < P` and `sum(hi) < 16 * 2^25 = 2^29 < P`!
    let mut acc_lo = Lc::zero(); // in [0, 2^26)
    let mut acc_hi = Lc::zero(); // in [0, 2^30)
    let mut acc_lo_val = 0u64;
    let mut acc_hi_val = 0u64;
    for chunk in items.chunks(15) {
        let mut s_lo = acc_lo;
        let mut s_hi = acc_hi;
        let mut s_lo_v = acc_lo_val;
        let mut s_hi_v = acc_hi_val;
        for item in chunk {
            s_lo = s_lo.add(&item.lo);
            s_hi = s_hi.add(&item.hi);
            s_lo_v += item.lo.val.as_canonical_u32() as u64;
            s_hi_v += item.hi.val.as_canonical_u32() as u64;
        }
        let carry_v = (s_lo_v >> 26) as u32; // < 16 -> 4 bits!
        let rem_lo_v = (s_lo_v & LIMB26_MASK) as u32;
        let (carry_lc, _) = alloc_range_checked_u30(b, carry_v, 4);
        let (rem_lo_lc, _) = alloc_range_checked_u30(b, rem_lo_v, 26);
        assert_lc_eq(
            b,
            &s_lo,
            &rem_lo_lc.add_scaled(&carry_lc, F::from_u32(LIMB26_BASE as u32)),
        );
        acc_lo = rem_lo_lc;
        acc_lo_val = rem_lo_v as u64;
        acc_hi = materialize_lc(b, &s_hi.add(&carry_lc));
        acc_hi_val = s_hi_v + (carry_v as u64);
        assert!(acc_hi_val < (1u64 << 30), "chunked u56 hi overflow");
    }
    // Now total == acc_lo (26b) + 2^26 * acc_hi (30b) == out.lo (28b) + 2^28 * out.hi (28b).
    // Split `acc_hi = top_2b (2b) + 4 * hi_28 (28b)`:
    let top2_v = (acc_hi_val & 3) as u32;
    let hi28_v = (acc_hi_val >> 2) as u32;
    let (top2_lc, _) = alloc_range_checked_u30(b, top2_v, 2);
    let (hi28_lc, _) = alloc_range_checked_u30(b, hi28_v, 28);
    assert_lc_eq(b, &acc_hi, &top2_lc.add_scaled(&hi28_lc, F::from_u32(4)));
    assert_lc_eq(
        b,
        &out.lo,
        &acc_lo.add_scaled(&top2_lc, F::from_u32(LIMB26_BASE as u32)),
    );
    assert_lc_eq(b, &out.hi, &hi28_lc);
    out
}

// ---------------------------------------------------------------------------
// Field-Native Exact Inverse BTC/USD DLC Payoff (`round_half_even` + Clamping)
// ---------------------------------------------------------------------------

/// Checked 40-bit unsigned satoshi fill integer (`< 2^40 = 10,995.11 BTC` per single fill!):
/// `val = lo (20b) + 2^20 * hi (20b)`.
/// Because `1024 * 2^20 = 2^30 < KOALA_P = 2,130,706,433`, up to 1,024 fill postings for the same
/// account can be summed linearly along a sorted stream with ZERO intermediate carry propagation
/// and ZERO modular wraparound!
pub const LIMB20_BASE: u64 = 1u64 << 20;
pub const LIMB20_MASK: u64 = LIMB20_BASE - 1;

#[derive(Clone, Debug)]
pub struct LimbU40 {
    pub lo: Lc, // [0, 2^20)
    pub hi: Lc, // [0, 2^20)
}

impl LimbU40 {
    pub fn u64_val(&self) -> u64 {
        (self.lo.val.as_canonical_u32() as u64)
            + ((self.hi.val.as_canonical_u32() as u64) << 20)
    }

    pub fn alloc_checked(b: &mut Builder, val: u64) -> Self {
        let lo_v = (val & LIMB20_MASK) as u32;
        let hi_v = ((val >> 20) & LIMB20_MASK) as u32;
        let (lo, _) = alloc_range_checked_u30(b, lo_v, 20);
        let (hi, _) = alloc_range_checked_u30(b, hi_v, 20);
        Self { lo, hi }
    }

    pub fn to_le_bytes(&self, b: &mut Builder) -> [Byte; 8] {
        let lo_bits = constrain_range_u30(b, &self.lo, 20);
        let hi_bits = constrain_range_u30(b, &self.hi, 20);
        let zero_bit = Builder::constant_bytes(&[0])[0][0];
        std::array::from_fn(|byte_idx| {
            std::array::from_fn(|bit_idx| {
                let g = byte_idx * 8 + bit_idx;
                if g < 20 {
                    Builder::bit_from_wire(lo_bits[g].first_wire().unwrap(), lo_bits[g].val == F::ONE)
                } else if g < 40 {
                    let h = g - 20;
                    Builder::bit_from_wire(hi_bits[h].first_wire().unwrap(), hi_bits[h].val == F::ONE)
                } else {
                    zero_bit
                }
            })
        })
    }

    pub fn to_u51(&self, b: &mut Builder) -> LimbU51 {
        // Convert `(lo20, hi20)` into `(lo26, hi25)`: split `hi20 = mid6 (6b) + 2^6 * top14 (14b)` -> 20 bits!
        // Or even simpler: for `payoff` we work directly in `LimbU40`!
        let hv = self.hi.val.as_canonical_u32();
        let (mid6, _) = alloc_range_checked_u30(b, hv & 0x3f, 6);
        let (top14, _) = alloc_range_checked_u30(b, (hv >> 6) & 0x3fff, 14);
        assert_lc_eq(b, &self.hi, &mid6.add_scaled(&top14, F::from_u32(64)));
        LimbU51 {
            lo: self.lo.add_scaled(&mid6, F::from_u32(LIMB20_BASE as u32)),
            hi: top14,
        }
    }
}

/// Exact compact field-native inverse BTC/USD DLC payoff (`round_half_even` + DLC clamp + conservation)
/// operating directly on `LimbU40` fill amounts (`< 10,995 BTC`/fill) using base-2^14 unified
/// Euclidean division, zero-cost base-2^20 quotient slicing, and zero-`pay_pool`/zero-`raw_up` clamping.
#[allow(clippy::too_many_arguments)]
pub fn assert_inverse_dlc_payoff_u40_compact(
    b: &mut Builder,
    qty_usd: &Lc,
    qty_bits: &[Lc],
    clearing_p: &Lc,
    p0_bits: &[Lc],
    settle_p: &Lc,
    pt_bits: &[Lc],
    lm: &LimbU40,
    sm: &LimbU40,
    lp: &LimbU40,
    sp: &LimbU40,
    fee_lo: &Lc, // 20-bit low limb of fee
    fee_hi: &Lc, // 10-bit high limb of fee
) {
    assert_eq!(qty_bits.len(), 26);
    assert_eq!(p0_bits.len(), 20);
    assert_eq!(pt_bits.len(), 20);

    // 1. Exact conservation in base 2^20: `lp + sp + fee == lm + sm` (ONLY 4 constraints!)
    //    `c_cons = (lp.lo + sp.lo + fee_lo - lm.lo - sm.lo) / 2^20` is strictly in `{-1, 0, 1, 2}` -> 2-bit shifted!
    let lm_v = lm.u64_val();
    let sm_v = sm.u64_val();
    let lp_v = lp.u64_val();
    let sp_v = sp.u64_val();
    let fee_lo_v = fee_lo.val.as_canonical_u32() as u64;
    let fee_hi_v = fee_hi.val.as_canonical_u32() as u64;
    let fee_v = fee_lo_v + (fee_hi_v << 20);
    let pay_pool_v = lp_v + sp_v;

    let diff_lo_v: i64 = (lp.lo.val.as_canonical_u32() as i64)
        + (sp.lo.val.as_canonical_u32() as i64)
        + (fee_lo_v as i64)
        - (lm.lo.val.as_canonical_u32() as i64)
        - (sm.lo.val.as_canonical_u32() as i64);
    let c_cons_v = diff_lo_v >> 20;
    let (c_cons_p1, _) = alloc_range_checked_u30(b, (c_cons_v + 1) as u32, 2);
    let c_cons = c_cons_p1.add_const(-F::ONE);
    assert_lc_eq(
        b,
        &lp.lo.add(&sp.lo).add(fee_lo),
        &lm.lo.add(&sm.lo).add_scaled(&c_cons, F::from_u32(LIMB20_BASE as u32)),
    );
    assert_lc_eq(
        b,
        &lp.hi.add(&sp.hi).add(fee_hi).add(&c_cons),
        &lm.hi.add(&sm.hi),
    );

    // 2. Positive clearing_p, settle_p, qty_usd
    assert_nonzero_lc(b, clearing_p);
    assert_nonzero_lc(b, settle_p);
    assert_nonzero_lc(b, qty_usd);

    // 3. `is_up` and `diff_p = |settle_p - clearing_p|` in `[0, 2^20)`
    let p0_v = clearing_p.val.as_canonical_u32() as u64;
    let pt_v = settle_p.val.as_canonical_u32() as u64;
    let is_up_v = pt_v >= p0_v;
    let diff_p_v = pt_v.abs_diff(p0_v);
    let is_up = alloc_bool_lc(b, is_up_v);
    let (diff_p, diff_p_bits) = alloc_range_checked_u30(b, diff_p_v as u32, 20);
    b.constrain_raw(
        is_up.scale(F::TWO).add_const(-F::ONE).terms,
        settle_p.sub(clearing_p).terms,
        diff_p.terms.clone(),
    );

    const B14: u32 = 1 << 14;
    const B28: u32 = 1 << 28;
    const M28: u64 = (1u64 << 28) - 1;
    let pack_bits = |bits: &[Lc]| -> Lc {
        let mut acc = Lc::zero();
        for (i, bit) in bits.iter().enumerate() {
            acc = acc.add_scaled(bit, F::from_u32(1u32 << i));
        }
        acc
    };

    let maybe_mat = |b: &mut Builder, x: Lc| -> Lc {
        if b.is_route_linear_to_c() && x.terms.len() > 2 {
            materialize_lc(b, &x)
        } else {
            x
        }
    };
    let p0_l = [maybe_mat(b, pack_bits(&p0_bits[..14])), maybe_mat(b, pack_bits(&p0_bits[14..20]))];
    let pt_l = [maybe_mat(b, pack_bits(&pt_bits[..14])), maybe_mat(b, pack_bits(&pt_bits[14..20]))];
    let dp_l = [maybe_mat(b, pack_bits(&diff_p_bits[..14])), maybe_mat(b, pack_bits(&diff_p_bits[14..20]))];
    let q_l = [maybe_mat(b, pack_bits(&qty_bits[..14])), maybe_mat(b, pack_bits(&qty_bits[14..26]))];

    // 4. `den = clearing_p * settle_p` (40 bits -> 3 base-2^14 limbs: 14, 14, 12; ONLY 2 carries: 14b + 8b!)
    let den_v = (p0_v as u128) * (pt_v as u128);
    let den_l0 = alloc_range_checked_u30(b, (den_v & 0x3fff) as u32, 14).0;
    let den_l1 = alloc_range_checked_u30(b, ((den_v >> 14) & 0x3fff) as u32, 14).0;
    let den_l2 = alloc_range_checked_u30(b, ((den_v >> 28) & 0x0fff) as u32, 12).0;
    let den_l: [Lc; 3] = [maybe_mat(b, den_l0), maybe_mat(b, den_l1), maybe_mat(b, den_l2)];
    let pp00 = mul_lc(b, &p0_l[0], &pt_l[0]);
    let pp01 = mul_lc(b, &p0_l[0], &pt_l[1]);
    let pp10 = mul_lc(b, &p0_l[1], &pt_l[0]);
    let pp11 = mul_lc(b, &p0_l[1], &pt_l[1]);
    let den_c0_v = ((pp00.val.as_canonical_u32() as u64).wrapping_sub(den_l[0].val.as_canonical_u32() as u64)) >> 14;
    let (den_c0, _) = alloc_range_checked_u30(b, den_c0_v as u32, 14);
    assert_lc_eq(b, &pp00, &den_l[0].add_scaled(&den_c0, F::from_u32(B14)));
    let den_col1 = pp01.add(&pp10).add(&den_c0);
    let den_c1_v = ((den_col1.val.as_canonical_u32() as u64).wrapping_sub(den_l[1].val.as_canonical_u32() as u64)) >> 14;
    let (den_c1, _) = alloc_range_checked_u30(b, den_c1_v as u32, 8);
    assert_lc_eq(b, &den_col1, &den_l[1].add_scaled(&den_c1, F::from_u32(B14)));
    assert_lc_eq(b, &pp11.add(&den_c1), &den_l[2]);

    // 5. `qd = qty_usd * diff_p` (46 bits -> 4 base-2^14 limbs: 14, 14, 14, 4; ONLY 2 carries: 14b + 13b!)
    let q_v = qty_usd.val.as_canonical_u32() as u128;
    let qd_v = q_v * (diff_p_v as u128);
    let qd_l: [Lc; 4] = [
        alloc_range_checked_u30(b, (qd_v & 0x3fff) as u32, 14).0,
        alloc_range_checked_u30(b, ((qd_v >> 14) & 0x3fff) as u32, 14).0,
        alloc_range_checked_u30(b, ((qd_v >> 28) & 0x3fff) as u32, 14).0,
        alloc_range_checked_u30(b, ((qd_v >> 42) & 0x000f) as u32, 4).0,
    ];
    let qp00 = mul_lc(b, &q_l[0], &dp_l[0]);
    let qp01 = mul_lc(b, &q_l[0], &dp_l[1]);
    let qp10 = mul_lc(b, &q_l[1], &dp_l[0]);
    let qp11 = mul_lc(b, &q_l[1], &dp_l[1]);
    let qd_c0_v = ((qp00.val.as_canonical_u32() as u64).wrapping_sub(qd_l[0].val.as_canonical_u32() as u64)) >> 14;
    let (qd_c0, _) = alloc_range_checked_u30(b, qd_c0_v as u32, 14);
    assert_lc_eq(b, &qp00, &qd_l[0].add_scaled(&qd_c0, F::from_u32(B14)));
    let qd_col1 = qp01.add(&qp10).add(&qd_c0);
    let qd_c1_v = ((qd_col1.val.as_canonical_u32() as u64).wrapping_sub(qd_l[1].val.as_canonical_u32() as u64)) >> 14;
    let (qd_c1, _) = alloc_range_checked_u30(b, qd_c1_v as u32, 13);
    assert_lc_eq(b, &qd_col1, &qd_l[1].add_scaled(&qd_c1, F::from_u32(B14)));
    assert_lc_eq(b, &qp11.add(&qd_c1), &qd_l[2].add_scaled(&qd_l[3], F::from_u32(B14)));

    // 6. Unified Base-2^14 Euclidean Division: `qf * den + rem == qd * 100_000_000`
    //    `100_000_000 = 8448 + 6103 * 2^14` -> ONLY 12 muls + 5 carries!
    let num_v = qd_v * 100_000_000u128;
    let (qf_v, rem_v) = if den_v > 0 {
        (num_v / den_v, num_v % den_v)
    } else {
        (0, 0)
    };
    let (qf_0, qf_0_bits) = alloc_range_checked_u30(b, (qf_v & 0x3fff) as u32, 14);
    let (qf_1, qf_1_bits) = alloc_range_checked_u30(b, ((qf_v >> 14) & 0x3fff) as u32, 14);
    let (qf_2, qf_2_bits) = alloc_range_checked_u30(b, ((qf_v >> 28) & 0x3fff) as u32, 14);
    // Universal bound: |1/p0 - 1/pt| < 1 for all p0,pt >= 1 => qf < qty * 10^8 < 2^26 * 10^8 < 2^53 (11 top bits!)
    let (qf_3, _) = alloc_range_checked_u30(b, ((qf_v >> 42) & 0x07ff) as u32, 11);
    let qf_bit0 = qf_0_bits[0].clone();
    let qf_l = [maybe_mat(b, qf_0.clone()), maybe_mat(b, qf_1), maybe_mat(b, qf_2), maybe_mat(b, qf_3.clone())];

    let (rem_0, _) = alloc_range_checked_u30(b, (rem_v & 0x3fff) as u32, 14);
    let (rem_1, rem_1_bits) = alloc_range_checked_u30(b, ((rem_v >> 14) & 0x3fff) as u32, 14);
    let (rem_2, _) = alloc_range_checked_u30(b, ((rem_v >> 28) & 0x0fff) as u32, 12);
    let rem_bit27 = rem_1_bits[13].clone();
    let rem_l = [rem_0, rem_1, rem_2];

    let mut lhs_cols: [Lc; 6] = std::array::from_fn(|_| Lc::zero());
    let mut lhs_vals = [0i64; 6];
    for i in 0..4 {
        for j in 0..3 {
            let p = mul_lc(b, &qf_l[i], &den_l[j]);
            lhs_vals[i + j] += p.val.as_canonical_u32() as i64;
            lhs_cols[i + j] = lhs_cols[i + j].add(&p);
        }
    }
    for k in 0..3 {
        lhs_vals[k] += rem_l[k].val.as_canonical_u32() as i64;
        lhs_cols[k] = lhs_cols[k].add(&rem_l[k]);
    }
    const S0: u32 = 8448;
    const S1: u32 = 6103;
    let mut rhs_cols: [Lc; 6] = std::array::from_fn(|_| Lc::zero());
    let mut rhs_vals = [0i64; 6];
    for i in 0..4 {
        rhs_vals[i] += (qd_l[i].val.as_canonical_u32() as i64) * (S0 as i64);
        rhs_cols[i] = rhs_cols[i].add_scaled(&qd_l[i], F::from_u32(S0));
        rhs_vals[i + 1] += (qd_l[i].val.as_canonical_u32() as i64) * (S1 as i64);
        rhs_cols[i + 1] = rhs_cols[i + 1].add_scaled(&qd_l[i], F::from_u32(S1));
    }

    const CARRY_SHIFT: i64 = 1 << 14;
    let carry_bits = [16usize, 16, 16, 16, 14];
    let mut c_signed = 0i64;
    let mut c_lc = Lc::zero();
    for k in 0..6 {
        let diff_lc = lhs_cols[k].sub(&rhs_cols[k]).add(&c_lc);
        let diff_v = lhs_vals[k] - rhs_vals[k] + c_signed;
        if k < 5 {
            let next_c = diff_v >> 14;
            let shift_k: i64 = if k == 4 { 1 << 13 } else { CARRY_SHIFT };
            let shifted = (next_c + shift_k) as u32;
            let (nc_shifted, _) = alloc_range_checked_u30(b, shifted, carry_bits[k]);
            let nc_lc = nc_shifted.add_const(-F::from_u32(shift_k as u32));
            assert_lc_eq(b, &diff_lc, &nc_lc.scale(F::from_u32(B14)));
            c_signed = next_c;
            c_lc = nc_lc;
        } else {
            assert_lc_zero(b, &diff_lc);
        }
    }

    // 7. `rem < den` and exact `round_half_even` (`2 * rem` vs `den`) in base 2^28 (0 extra splits!)
    let den_lo28 = den_l[0].add_scaled(&den_l[1], F::from_u32(B14));
    let den_hi12 = den_l[2].clone();
    let rem_lo28 = rem_l[0].add_scaled(&rem_l[1], F::from_u32(B14));
    let rem_hi12 = rem_l[2].clone();

    // `rem + 1 + rem_gap == den` in base 2^28 (check carry `rem_c` in `{0, 1}`!)
    let rem_gap_v = (den_v as u64).wrapping_sub((rem_v as u64).wrapping_add(1));
    let (rg_lo, _) = alloc_range_checked_u30(b, (rem_gap_v & M28) as u32, 28);
    let (rg_hi, _) = alloc_range_checked_u30(b, ((rem_gap_v >> 28) & 0x0fff) as u32, 12);
    let rg_c = alloc_bool_lc(
        b,
        ((rem_lo28.val.as_canonical_u32() as u64) + 1 + (rem_gap_v & M28)) >= (B28 as u64),
    );
    assert_lc_eq(
        b,
        &rem_lo28.add(&rg_lo).add_const(F::ONE),
        &den_lo28.add_scaled(&rg_c, F::from_u32(B28)),
    );
    assert_lc_eq(b, &rem_hi12.add(&rg_hi).add(&rg_c), &den_hi12);

    // `twice_rem` in base 2^28 using `rem_bit27` (0 range bits!)
    let tr_lo = rem_lo28.scale(F::TWO).add_scaled(&rem_bit27, -F::from_u32(B28));
    let tr_hi = rem_hi12.scale(F::TWO).add(&rem_bit27);
    let twice_rem_v = rem_v * 2;
    let b_gt = alloc_bool_lc(b, twice_rem_v > den_v);
    let b_eq = alloc_bool_lc(b, twice_rem_v == den_v);
    let b_lt = alloc_bool_lc(b, twice_rem_v < den_v);
    assert_lc_eq(b, &b_gt.add(&b_eq).add(&b_lt), &Lc::from_u32(1));

    let cmp_lo_lo = mux_lc(b, &b_lt, &tr_lo, &den_lo28);
    let cmp_lo_hi = mux_lc(b, &b_lt, &tr_hi, &den_hi12);
    let cmp_hi_lo = mux_lc(b, &b_lt, &den_lo28, &tr_lo);
    let cmp_hi_hi = mux_lc(b, &b_lt, &den_hi12, &tr_hi);
    let not_eq = Lc::from_u32(1).sub(&b_eq);
    let abs_gap_v = twice_rem_v.abs_diff(den_v) as u64;
    let gap_pos_v = if twice_rem_v == den_v { 0 } else { abs_gap_v - 1 };
    let (gp_lo, _) = alloc_range_checked_u30(b, (gap_pos_v & M28) as u32, 28);
    let (gp_hi, _) = alloc_range_checked_u30(b, ((gap_pos_v >> 28) & 0x0fff) as u32, 12);
    b.constrain_raw(b_eq.terms.clone(), gp_lo.terms.clone(), Vec::new());
    b.constrain_raw(b_eq.terms.clone(), gp_hi.terms.clone(), Vec::new());
    let gp_c = alloc_bool_lc(
        b,
        ((cmp_lo_lo.val.as_canonical_u32() as u64)
            + (gap_pos_v & M28)
            + (not_eq.val.as_canonical_u32() as u64))
            >= (B28 as u64),
    );
    assert_lc_eq(
        b,
        &cmp_lo_lo.add(&gp_lo).add(&not_eq),
        &cmp_hi_lo.add_scaled(&gp_c, F::from_u32(B28)),
    );
    assert_lc_eq(b, &cmp_lo_hi.add(&gp_hi).add(&gp_c), &cmp_hi_hi);

    let eq_and_odd = mul_lc(b, &b_eq, &qf_bit0);
    let round_up = b_gt.add(&eq_and_odd);

    // 8. Zero-cost slice `qf` directly into base-2^20 `(qf_lo20, qf_hi21, qf_top10)` + add `round_up` (6 cons!)
    let qf_lo20 = qf_0.add_scaled(&pack_bits(&qf_1_bits[..6]), F::from_u32(B14));
    let qf_hi21 = pack_bits(&qf_1_bits[6..14]).add_scaled(&pack_bits(&qf_2_bits[..13]), F::from_u32(1 << 8));
    let qf_top10 = qf_2_bits[13].add_scaled(&qf_3, F::TWO);

    let lo_max = is_zero_lc(b, &qf_lo20.add_const(-F::from_u32((LIMB20_BASE - 1) as u32)));
    let c_lo = mul_lc(b, &lo_max, &round_up);
    let qa_lo20 = qf_lo20.add(&round_up).add_scaled(&c_lo, -F::from_u32(LIMB20_BASE as u32));
    let hi_max = is_zero_lc(b, &qf_hi21.add_const(-F::from_u32((1u32 << 21) - 1)));
    let c_hi = mul_lc(b, &hi_max, &c_lo);
    let qa_hi21 = qf_hi21.add(&c_lo).add_scaled(&c_hi, -F::from_u32(1u32 << 21));
    let qa_top10 = qf_top10.add(&c_hi);

    let qa_top_is_zero = is_zero_lc(b, &qa_top10);
    let qa_is_huge = Lc::from_u32(1).sub(&qa_top_is_zero);

    let qa_v = (qf_v as u64) + (round_up.val.as_canonical_u32() as u64);
    let clamped_hi = alloc_bool_lc(b, is_up_v && (lm_v.saturating_add(qa_v) >= pay_pool_v));
    let clamped_lo = alloc_bool_lc(b, !is_up_v && (qa_v >= lm_v));

    let not_up = Lc::from_u32(1).sub(&is_up);
    let huge_up = mul_lc(b, &qa_is_huge, &is_up);
    b.constrain_raw(
        huge_up.terms,
        Lc::from_u32(1).sub(&clamped_hi).terms,
        Vec::new(),
    );
    let huge_dn = mul_lc(b, &qa_is_huge, &not_up);
    b.constrain_raw(
        huge_dn.terms,
        Lc::from_u32(1).sub(&clamped_lo).terms,
        Vec::new(),
    );

    // 9. Exact 4-Branch Clamping with ZERO `pay_pool` & ZERO `raw_up`!
    let up_clamp = mul_lc(b, &is_up, &clamped_hi);
    let up_unclamp = is_up.sub(&up_clamp);
    let dn_clamp = mul_lc(b, &not_up, &clamped_lo);
    let dn_unclamp = not_up.sub(&dn_clamp);

    // Branch 1 (`up_clamp`): `sp == 0` -> forces `lp == lm + sm - fee == pay_pool`!
    b.constrain_raw(up_clamp.terms.clone(), sp.lo.terms.clone(), Vec::new());
    b.constrain_raw(up_clamp.terms.clone(), sp.hi.terms.clone(), Vec::new());

    // Branch 2 (`up_unclamp`): `lm + qa == lp` (since `sp >= 0`, `lm + qa <= pay_pool` is automatic!)
    let c_up = alloc_bool_lc(
        b,
        qa_v < (1u64 << 41)
            && ((lm.lo.val.as_canonical_u32() as u64) + (qa_lo20.val.as_canonical_u32() as u64)) >= LIMB20_BASE,
    );
    b.constrain_raw(
        up_unclamp.terms.clone(),
        lm.lo.add(&qa_lo20).sub(&lp.lo).add_scaled(&c_up, -F::from_u32(LIMB20_BASE as u32)).terms,
        Vec::new(),
    );
    b.constrain_raw(
        up_unclamp.terms.clone(),
        lm.hi.add(&qa_hi21).add(&c_up).sub(&lp.hi).terms,
        Vec::new(),
    );

    // Branch 3 (`dn_clamp`): `lp == 0` -> forces `sp == pay_pool`!
    b.constrain_raw(dn_clamp.terms.clone(), lp.lo.terms.clone(), Vec::new());
    b.constrain_raw(dn_clamp.terms.clone(), lp.hi.terms.clone(), Vec::new());

    // Branch 4 (`dn_unclamp`): `lp + qa == lm` (since `lp >= 0`, `qa <= lm` is automatic!)
    let c_dn = alloc_bool_lc(
        b,
        qa_v < (1u64 << 41)
            && ((lp.lo.val.as_canonical_u32() as u64) + (qa_lo20.val.as_canonical_u32() as u64)) >= LIMB20_BASE,
    );
    b.constrain_raw(
        dn_unclamp.terms.clone(),
        lp.lo.add(&qa_lo20).sub(&lm.lo).add_scaled(&c_dn, -F::from_u32(LIMB20_BASE as u32)).terms,
        Vec::new(),
    );
    b.constrain_raw(
        dn_unclamp.terms.clone(),
        lp.hi.add(&qa_hi21).add(&c_dn).sub(&lm.hi).terms,
        Vec::new(),
    );

    // Single shared nonnegativity witness when clamped & `qa < 2^41`:
    //   `up_clamp`: `qa + fee >= sm` (`sm + sl == qa + fee`)
    //   `dn_clamp`: `qa >= lm`       (`lm + sl == qa`)
    let any_clamp_small = mul_lc(b, &up_clamp.add(&dn_clamp), &qa_top_is_zero);
    let cl_lhs_lo = mux_lc(b, &is_up, &sm.lo, &lm.lo);
    let cl_lhs_hi = mux_lc(b, &is_up, &sm.hi, &lm.hi);
    let cl_rhs_lo = qa_lo20.add(&mul_lc(b, &up_clamp, fee_lo));
    let cl_rhs_hi = qa_hi21.add(&mul_lc(b, &up_clamp, fee_hi));

    let sl_v = if any_clamp_small.val == F::ONE {
        if is_up_v {
            (qa_v + fee_v).wrapping_sub(sm_v)
        } else {
            qa_v.wrapping_sub(lm_v)
        }
    } else {
        0
    };
    let (sl_lo, _) = alloc_range_checked_u30(b, (sl_v & LIMB20_MASK) as u32, 20);
    let (sl_hi, _) = alloc_range_checked_u30(b, ((sl_v >> 20) & 0x3fffff) as u32, 22);
    let sl_k_v: i64 = if any_clamp_small.val == F::ONE {
        ((cl_lhs_lo.val.as_canonical_u32() as i64)
            + ((sl_v & LIMB20_MASK) as i64)
            - (cl_rhs_lo.val.as_canonical_u32() as i64))
            >> 20
    } else {
        0
    };
    let (sl_k_p1, _) = alloc_range_checked_u30(b, (sl_k_v + 1) as u32, 2);
    let sl_k = sl_k_p1.add_const(-F::ONE);
    b.constrain_raw(
        any_clamp_small.terms.clone(),
        cl_lhs_lo
            .add(&sl_lo)
            .sub(&cl_rhs_lo)
            .add_scaled(&sl_k, -F::from_u32(LIMB20_BASE as u32))
            .terms,
        Vec::new(),
    );
    b.constrain_raw(
        any_clamp_small.terms,
        cl_lhs_hi.add(&sl_hi).add(&sl_k).sub(&cl_rhs_hi).terms,
        Vec::new(),
    );
}

/// Checked 51-bit addition using ONLY 1 carry bit + 1 linear check when the output limbs
/// are bounded cleanly (`out.lo = a.lo + b.lo - 2^26 * carry` ONLY when `out` is checked elsewhere;
/// for `a + bit` where `bit in {0, 1}` and `a.lo < 2^26`, `a.lo + bit` only overflows if `a.lo == 2^26 - 1`!).
/// Helper for `a + b` where `b` is a single boolean bit `{0, 1}`: exact overflow-free in ONLY 3 constraints!
pub fn add_u51_bit(b: &mut Builder, a: &LimbU51, bit: &Lc) -> LimbU51 {
    // Carry occurs iff `a.lo == 2^26 - 1` AND `bit == 1`.
    let av = a.lo.val.as_canonical_u32();
    let bv = bit.val.as_canonical_u32();
    let max_lo = F::from_u32((LIMB26_BASE - 1) as u32);
    let is_max = is_zero_lc(b, &a.lo.sub(&Lc::constant(max_lo)));
    let carry = mul_lc(b, &is_max, bit);
    let out_lo = a.lo.add(bit).add_scaled(&carry, -F::from_u32(LIMB26_BASE as u32));
    let out_hi = a.hi.add(&carry);
    debug_assert_eq!(
        out_lo.val.as_canonical_u32() as u64,
        ((av as u64) + (bv as u64)) & LIMB26_MASK
    );
    LimbU51 {
        lo: materialize_lc(b, &out_lo),
        hi: materialize_lc(b, &out_hi),
    }
}

/// Exact `2 * a` for a `LimbU51` whose `a.lo` top bit (`bit 25`) is provided (`0` extra range bits!).
pub fn double_u51_with_topbit(b: &mut Builder, a: &LimbU51, lo_top_bit: &Lc) -> LimbU51 {
    let out_lo = a.lo.scale(F::TWO).add_scaled(lo_top_bit, -F::from_u32(LIMB26_BASE as u32));
    let out_hi = a.hi.scale(F::TWO).add(lo_top_bit);
    LimbU51 {
        lo: materialize_lc(b, &out_lo),
        hi: materialize_lc(b, &out_hi),
    }
}

/// Enforces bit-exact inverse BTC/USD DLC payoff + margin clamping + conservation in KoalaBear R1CS:
/// - `clearing_p`, `settle_p` in `(0, 2^20)` (already range-checked; pass their bits to avoid duplicate checks!)
/// - `qty_usd` in `(0, 2^26)` (already range-checked; pass its bits to avoid duplicate checks!)
/// - `lm, sm, lp, sp, fee` in `[0, 2^51)` (already range-checked `LimbU51`)
/// - Exact `lp + sp + fee == lm + sm`
/// - Exact `round_half_even(qty_usd * 100_000_000 * |settle_p - clearing_p| / (clearing_p * settle_p))`
/// - Exact DLC clamping to `[0, lm + sm - fee]`
#[allow(clippy::too_many_arguments)]
pub fn assert_inverse_dlc_payoff_native_with_bits(
    b: &mut Builder,
    qty_usd: &Lc,
    qty_bits: &[Lc],
    clearing_p: &Lc,
    p0_bits: &[Lc],
    settle_p: &Lc,
    pt_bits: &[Lc],
    lm: &LimbU51,
    sm: &LimbU51,
    lp: &LimbU51,
    sp: &LimbU51,
    fee: &LimbU51,
) {
    assert_eq!(qty_bits.len(), 26);
    assert_eq!(p0_bits.len(), 20);
    assert_eq!(pt_bits.len(), 20);

    // 1. Exact conservation: lp + sp + fee == lm + sm (all < 2^51)
    let total_coll = add_u51(b, lm, sm);
    let pay_sum = add_u51(b, lp, sp);
    assert_add_u51_eq(b, &pay_sum, fee, &total_coll);

    // 2. Positive clearing_p, settle_p, qty_usd
    assert_nonzero_lc(b, clearing_p);
    assert_nonzero_lc(b, settle_p);
    assert_nonzero_lc(b, qty_usd);

    // 3. `is_up` and `diff_p = |settle_p - clearing_p|` in `[0, 2^20)`
    let p0_v = clearing_p.val.as_canonical_u32() as u64;
    let pt_v = settle_p.val.as_canonical_u32() as u64;
    let is_up_v = pt_v >= p0_v;
    let diff_p_v = pt_v.abs_diff(p0_v);
    let is_up = alloc_bool_lc(b, is_up_v);
    let (diff_p, diff_p_bits) = alloc_range_checked_u30(b, diff_p_v as u32, 20);
    b.constrain_raw(
        is_up.scale(F::TWO).add_const(-F::ONE).terms,
        settle_p.sub(clearing_p).terms,
        diff_p.terms.clone(),
    );

    const B13: u32 = 1 << 13;
    let pack_bits = |bits: &[Lc]| -> Lc {
        let mut acc = Lc::zero();
        for (i, bit) in bits.iter().enumerate() {
            acc = acc.add_scaled(bit, F::from_u32(1u32 << i));
        }
        acc
    };

    let p0_l = [pack_bits(&p0_bits[..13]), pack_bits(&p0_bits[13..20])];
    let pt_l = [pack_bits(&pt_bits[..13]), pack_bits(&pt_bits[13..20])];
    let dp_l = [pack_bits(&diff_p_bits[..13]), pack_bits(&diff_p_bits[13..20])];

    // 4. `den = clearing_p * settle_p` (40 bits -> 4 base-2^13 limbs: 13, 13, 13, 1)
    let den_v = (p0_v as u128) * (pt_v as u128);
    let den_widths = [13usize, 13, 13, 1];
    let den_l: [Lc; 4] = std::array::from_fn(|k| {
        let lv = ((den_v >> (13 * k)) & ((1u128 << den_widths[k]) - 1)) as u32;
        alloc_range_checked_u30(b, lv, den_widths[k]).0
    });
    let pp00 = mul_lc(b, &p0_l[0], &pt_l[0]);
    let pp01 = mul_lc(b, &p0_l[0], &pt_l[1]);
    let pp10 = mul_lc(b, &p0_l[1], &pt_l[0]);
    let pp11 = mul_lc(b, &p0_l[1], &pt_l[1]);
    let mut c_val = 0u64;
    let mut c_lc = Lc::zero();
    let den_cols = [pp00, pp01.add(&pp10), pp11, Lc::zero()];
    for k in 0..4 {
        let lhs = den_cols[k].add(&c_lc);
        let lhs_v = (den_cols[k].val.as_canonical_u32() as u64) + c_val;
        let out_v = den_l[k].val.as_canonical_u32() as u64;
        if k < 3 {
            let next_c_v = (lhs_v.wrapping_sub(out_v)) >> 13;
            let (next_c, _) = alloc_range_checked_u30(b, next_c_v as u32, 15);
            assert_lc_eq(b, &lhs, &den_l[k].add_scaled(&next_c, F::from_u32(B13)));
            c_val = next_c_v;
            c_lc = next_c;
        } else {
            assert_lc_eq(b, &lhs, &den_l[k]);
        }
    }

    // 5. `num = qty_usd * 100_000_000 * diff_p` (73 bits -> 6 base-2^13 limbs)
    let q_l = [pack_bits(&qty_bits[..13]), pack_bits(&qty_bits[13..26])];
    // 100_000_000 = 256 + 4015 * 2^13 + 1 * 2^26 (exact!)
    const S0: u32 = 256;
    const S1: u32 = 4015;
    const S2: u32 = 1;
    let q_v = qty_usd.val.as_canonical_u32() as u128;
    let qs_v = q_v * 100_000_000u128;
    let qs_widths = [13usize, 13, 13, 13, 1];
    let qs_l: [Lc; 5] = std::array::from_fn(|k| {
        let lv = ((qs_v >> (13 * k)) & ((1u128 << qs_widths[k]) - 1)) as u32;
        alloc_range_checked_u30(b, lv, qs_widths[k]).0
    });
    let qs_cols = [
        q_l[0].scale(F::from_u32(S0)),
        q_l[0].scale(F::from_u32(S1)).add(&q_l[1].scale(F::from_u32(S0))),
        q_l[0].scale(F::from_u32(S2)).add(&q_l[1].scale(F::from_u32(S1))),
        q_l[1].scale(F::from_u32(S2)),
        Lc::zero(),
    ];
    let mut c_val = 0u64;
    let mut c_lc = Lc::zero();
    for k in 0..5 {
        let lhs = qs_cols[k].add(&c_lc);
        let lhs_v = (qs_cols[k].val.as_canonical_u32() as u64) + c_val;
        let out_v = qs_l[k].val.as_canonical_u32() as u64;
        if k < 4 {
            let next_c_v = (lhs_v.wrapping_sub(out_v)) >> 13;
            let (next_c, _) = alloc_range_checked_u30(b, next_c_v as u32, 15);
            assert_lc_eq(b, &lhs, &qs_l[k].add_scaled(&next_c, F::from_u32(B13)));
            c_val = next_c_v;
            c_lc = next_c;
        } else {
            assert_lc_eq(b, &lhs, &qs_l[k]);
        }
    }

    let num_v = qs_v * (diff_p_v as u128);
    let num_widths = [13usize, 13, 13, 13, 13, 8];
    let num_l: [Lc; 6] = std::array::from_fn(|k| {
        let lv = ((num_v >> (13 * k)) & ((1u128 << num_widths[k]) - 1)) as u32;
        alloc_range_checked_u30(b, lv, num_widths[k]).0
    });
    let mut num_cols: [Lc; 6] = std::array::from_fn(|_| Lc::zero());
    for i in 0..5 {
        for j in 0..2 {
            let p = mul_lc(b, &qs_l[i], &dp_l[j]);
            num_cols[i + j] = num_cols[i + j].add(&p);
        }
    }
    let mut c_val = 0u64;
    let mut c_lc = Lc::zero();
    for k in 0..6 {
        let lhs = num_cols[k].add(&c_lc);
        let lhs_v = (num_cols[k].val.as_canonical_u32() as u64) + c_val;
        let out_v = num_l[k].val.as_canonical_u32() as u64;
        if k < 5 {
            let next_c_v = (lhs_v.wrapping_sub(out_v)) >> 13;
            let (next_c, _) = alloc_range_checked_u30(b, next_c_v as u32, 15);
            assert_lc_eq(b, &lhs, &num_l[k].add_scaled(&next_c, F::from_u32(B13)));
            c_val = next_c_v;
            c_lc = next_c;
        } else {
            assert_lc_eq(b, &lhs, &num_l[k]);
        }
    }

    // 6. Exact Euclidean division: `q_floor * den + rem == num` with `0 <= rem < den`
    let (qf_v, rem_v) = if den_v > 0 {
        (num_v / den_v, num_v % den_v)
    } else {
        (0, 0)
    };
    let (qf_0, qf_0_bits) = alloc_range_checked_u30(b, (qf_v & 0x1fff) as u32, 13);
    let qf_bit0 = qf_0_bits[0].clone();
    let qf_l: [Lc; 4] = [
        qf_0,
        alloc_range_checked_u30(b, ((qf_v >> 13) & 0x1fff) as u32, 13).0,
        alloc_range_checked_u30(b, ((qf_v >> 26) & 0x1fff) as u32, 13).0,
        alloc_range_checked_u30(b, ((qf_v >> 39) & 0x0fff) as u32, 12).0,
    ];
    let (rem_0, _) = alloc_range_checked_u30(b, (rem_v & 0x1fff) as u32, 13);
    let (rem_1, rem_1_bits) = alloc_range_checked_u30(b, ((rem_v >> 13) & 0x1fff) as u32, 13);
    let rem_lo_top_bit = rem_1_bits[12].clone(); // bit 25 of rem!
    let rem_l: [Lc; 4] = [
        rem_0,
        rem_1,
        alloc_range_checked_u30(b, ((rem_v >> 26) & 0x1fff) as u32, 13).0,
        alloc_range_checked_u30(b, ((rem_v >> 39) & 0x1) as u32, 1).0,
    ];

    let mut div_cols: [Lc; 7] = std::array::from_fn(|_| Lc::zero());
    for i in 0..4 {
        for j in 0..4 {
            let p = mul_lc(b, &qf_l[i], &den_l[j]);
            div_cols[i + j] = div_cols[i + j].add(&p);
        }
    }
    for k in 0..4 {
        div_cols[k] = div_cols[k].add(&rem_l[k]);
    }
    let mut c_val = 0u64;
    let mut c_lc = Lc::zero();
    for k in 0..7 {
        let lhs = div_cols[k].add(&c_lc);
        let lhs_v = (div_cols[k].val.as_canonical_u32() as u64) + c_val;
        let target = if k < 6 { &num_l[k] } else { &Lc::zero() };
        let target_v = target.val.as_canonical_u32() as u64;
        if k < 6 {
            let next_c_v = (lhs_v.wrapping_sub(target_v)) >> 13;
            let (next_c, _) = alloc_range_checked_u30(b, next_c_v as u32, 16);
            assert_lc_eq(b, &lhs, &target.add_scaled(&next_c, F::from_u32(B13)));
            c_val = next_c_v;
            c_lc = next_c;
        } else {
            assert_lc_eq(b, &lhs, target);
        }
    }

    let pack_4x13_to_u51 = |limbs: &[Lc; 4]| -> LimbU51 {
        LimbU51 {
            lo: limbs[0].add_scaled(&limbs[1], F::from_u32(B13)),
            hi: limbs[2].add_scaled(&limbs[3], F::from_u32(B13)),
        }
    };
    let den_u51 = pack_4x13_to_u51(&den_l);
    let rem_u51 = pack_4x13_to_u51(&rem_l);
    let qf_u51 = pack_4x13_to_u51(&qf_l);

    // Enforce `rem + 1 <= den` using zero-reallocation `add_u51_bit` (saves 51 bits!)
    let rem_p1 = add_u51_bit(b, &rem_u51, &Lc::from_u32(1));
    let rem_gap_v = (den_v as u64).wrapping_sub((rem_v as u64).wrapping_add(1));
    let rem_gap = LimbU51 {
        lo: alloc_range_checked_u30(b, (rem_gap_v & LIMB26_MASK) as u32, 26).0,
        hi: alloc_range_checked_u30(b, ((rem_gap_v >> 26) & 0x3fff) as u32, 14).0,
    };
    assert_add_u51_eq(b, &rem_p1, &rem_gap, &den_u51);

    // 7. Exact round-half-even: compare `twice_rem = 2 * rem` vs `den` (zero-reallocation double!)
    let twice_rem = double_u51_with_topbit(b, &rem_u51, &rem_lo_top_bit);
    let twice_rem_v = rem_v * 2;
    let b_gt = alloc_bool_lc(b, twice_rem_v > den_v);
    let b_eq = alloc_bool_lc(b, twice_rem_v == den_v);
    let b_lt = alloc_bool_lc(b, twice_rem_v < den_v);
    assert_lc_eq(b, &b_gt.add(&b_eq).add(&b_lt), &Lc::from_u32(1));

    let cmp_lo = mux_u51(b, &b_lt, &twice_rem, &den_u51);
    let cmp_hi = mux_u51(b, &b_lt, &den_u51, &twice_rem);
    let not_eq = Lc::from_u32(1).sub(&b_eq);
    let abs_gap_v = twice_rem_v.abs_diff(den_v) as u64;
    let gap_pos_v = if twice_rem_v == den_v { 0 } else { abs_gap_v - 1 };
    let gap_pos = LimbU51 {
        lo: alloc_range_checked_u30(b, (gap_pos_v & LIMB26_MASK) as u32, 26).0,
        hi: alloc_range_checked_u30(b, ((gap_pos_v >> 26) & 0x7fff) as u32, 15).0,
    };
    b.constrain_raw(b_eq.terms.clone(), gap_pos.lo.terms.clone(), Vec::new());
    b.constrain_raw(b_eq.terms.clone(), gap_pos.hi.terms.clone(), Vec::new());
    let abs_gap = add_u51_bit(b, &gap_pos, &not_eq);
    assert_add_u51_eq(b, &cmp_lo, &abs_gap, &cmp_hi);

    let eq_and_odd = mul_lc(b, &b_eq, &qf_bit0);
    let round_up = b_gt.add(&eq_and_odd);
    let q_abs = add_u51_bit(b, &qf_u51, &round_up);

    // 8. Exact DLC clamping: `lp = clamp(lm +/- q_abs, 0, pay_pool)` where `pay_pool = lm + sm - fee`
    let pay_pool = pay_sum;
    let lm_v = lm.u64_val();
    let qa_v = q_abs.u64_val();
    let pp_v = pay_pool.u64_val();
    let raw_up_v = lm_v + qa_v;
    let raw_up = LimbU51 {
        lo: alloc_range_checked_u30(b, (raw_up_v & LIMB26_MASK) as u32, 26).0,
        hi: alloc_range_checked_u30(b, ((raw_up_v >> 26) & LIMB26_MASK) as u32, 26).0,
    };
    assert_add_u51_eq(b, lm, &q_abs, &raw_up);

    let clamped_hi = alloc_bool_lc(b, is_up_v && (raw_up_v >= pp_v));
    let clamped_lo = alloc_bool_lc(b, !is_up_v && (qa_v >= lm_v));

    let up_hi = mux_u51(b, &clamped_hi, &raw_up, &pay_pool);
    let up_lo = mux_u51(b, &clamped_hi, &pay_pool, &raw_up);
    let dn_hi = mux_u51(b, &clamped_lo, &q_abs, lm);
    let dn_lo = mux_u51(b, &clamped_lo, lm, &q_abs);
    let chk_hi = mux_u51(b, &is_up, &up_hi, &dn_hi);
    let chk_lo = mux_u51(b, &is_up, &up_lo, &dn_lo);
    let slack_v = chk_hi.u64_val().wrapping_sub(chk_lo.u64_val());
    let slack = LimbU51 {
        lo: alloc_range_checked_u30(b, (slack_v & LIMB26_MASK) as u32, 26).0,
        hi: alloc_range_checked_u30(b, ((slack_v >> 26) & LIMB26_MASK) as u32, 26).0,
    };
    assert_add_u51_eq(b, &chk_lo, &slack, &chk_hi);

    let exp_up = mux_u51(b, &clamped_hi, &pay_pool, &raw_up);
    b.constrain_raw(is_up.terms.clone(), lp.lo.sub(&exp_up.lo).terms, Vec::new());
    b.constrain_raw(is_up.terms.clone(), lp.hi.sub(&exp_up.hi).terms, Vec::new());

    let not_up = Lc::from_u32(1).sub(&is_up);
    let dn_clamp = mul_lc(b, &not_up, &clamped_lo);
    b.constrain_raw(dn_clamp.terms.clone(), lp.lo.terms.clone(), Vec::new());
    b.constrain_raw(dn_clamp.terms.clone(), lp.hi.terms.clone(), Vec::new());

    // If `is_up == 0 && clamped_lo == 0`: `lp + q_abs == lm` (ONLY 1 carry bit, zero 51-bit re-alloc!)
    let dn_unclamp = not_up.sub(&dn_clamp);
    let lp_qa_carry_v = ((lp.lo.val.as_canonical_u32() as u64) + (q_abs.lo.val.as_canonical_u32() as u64)) >= LIMB26_BASE;
    let lp_qa_carry = alloc_bool_lc(b, lp_qa_carry_v);
    let lo_diff = lp.lo.add(&q_abs.lo).sub(&lm.lo).add_scaled(&lp_qa_carry, -F::from_u32(LIMB26_BASE as u32));
    let hi_diff = lp.hi.add(&q_abs.hi).add(&lp_qa_carry).sub(&lm.hi);
    b.constrain_raw(dn_unclamp.terms.clone(), lo_diff.terms, Vec::new());
    b.constrain_raw(dn_unclamp.terms.clone(), hi_diff.terms, Vec::new());
}

#[allow(clippy::too_many_arguments)]
pub fn assert_inverse_dlc_payoff_native(
    b: &mut Builder,
    qty_usd: &Lc,
    clearing_p: &Lc,
    settle_p: &Lc,
    lm: &LimbU51,
    sm: &LimbU51,
    lp: &LimbU51,
    sp: &LimbU51,
    fee: &LimbU51,
) {
    let qty_bits = constrain_range_u30(b, qty_usd, 26);
    let p0_bits = constrain_range_u30(b, clearing_p, 20);
    let pt_bits = constrain_range_u30(b, settle_p, 20);
    assert_inverse_dlc_payoff_native_with_bits(
        b, qty_usd, &qty_bits, clearing_p, &p0_bits, settle_p, &pt_bits, lm, sm, lp, sp, fee,
    );
}

// ---------------------------------------------------------------------------
// Canonical Plonky3 `458ef546` Poseidon2-16 & Poseidon2-24 (Native & R1CS)
// ---------------------------------------------------------------------------

#[inline]
fn apply_mat4_native(x: &mut [F]) {
    let t01 = x[0] + x[1];
    let t23 = x[2] + x[3];
    let t0123 = t01 + t23;
    let t01123 = t0123 + x[1];
    let t01233 = t0123 + x[3];
    let x0_2 = x[0] + x[0];
    let x2_2 = x[2] + x[2];
    x[3] = t01233 + x0_2;
    x[1] = t01123 + x2_2;
    x[0] = t01123 + t01;
    x[2] = t01233 + t23;
}

fn external_linear_native<const W: usize>(s: &mut [F; W]) {
    for i in (0..W).step_by(4) {
        apply_mat4_native(&mut s[i..i + 4]);
    }
    let mut sums = [F::ZERO; 4];
    for i in (0..W).step_by(4) {
        for j in 0..4 {
            sums[j] += s[i + j];
        }
    }
    for i in (0..W).step_by(4) {
        for j in 0..4 {
            s[i + j] += sums[j];
        }
    }
}

pub fn poseidon2_permute_16_native(s: &mut [F; 16]) {
    external_linear_native(s);
    for r in 0..4 {
        for i in 0..16 {
            let x = s[i] + F::from_u32(RC16_EXT_INIT[r * 16 + i]);
            s[i] = x * x * x;
        }
        external_linear_native(s);
    }
    for r in 0..20 {
        let x0 = s[0] + F::from_u32(RC16_INT[r]);
        s[0] = x0 * x0 * x0;
        let mut sum = F::ZERO;
        for &v in s.iter() {
            sum += v;
        }
        for i in 0..16 {
            s[i] = sum + s[i] * F::from_u32(DIAG16[i]);
        }
    }
    for r in 0..4 {
        for i in 0..16 {
            let x = s[i] + F::from_u32(RC16_EXT_FINAL[r * 16 + i]);
            s[i] = x * x * x;
        }
        external_linear_native(s);
    }
}

pub fn poseidon2_permute_24_native(s: &mut [F; 24]) {
    external_linear_native(s);
    for r in 0..4 {
        for i in 0..24 {
            let x = s[i] + F::from_u32(RC24_EXT_INIT[r * 24 + i]);
            s[i] = x * x * x;
        }
        external_linear_native(s);
    }
    for r in 0..23 {
        let x0 = s[0] + F::from_u32(RC24_INT[r]);
        s[0] = x0 * x0 * x0;
        let mut sum = F::ZERO;
        for &v in s.iter() {
            sum += v;
        }
        for i in 0..24 {
            s[i] = sum + s[i] * F::from_u32(DIAG24[i]);
        }
    }
    for r in 0..4 {
        for i in 0..24 {
            let x = s[i] + F::from_u32(RC24_EXT_FINAL[r * 24 + i]);
            s[i] = x * x * x;
        }
        external_linear_native(s);
    }
}

pub fn poseidon2_16_compress_native(left: &[F; 8], right: &[F; 8]) -> [F; 8] {
    let mut s = [F::ZERO; 16];
    s[0..8].copy_from_slice(left);
    s[8..16].copy_from_slice(right);
    poseidon2_permute_16_native(&mut s);
    s[0..8].try_into().unwrap()
}

/// Domain-separated Plonky3 Poseidon2-24 sponge (rate = 16, capacity = 8).
/// Capacity initializes to `[domain_tag, schema_version, msg.len(), 0, 0, 0, 0, 0]`,
/// preventing cross-domain collisions and length-extension attacks.
pub fn poseidon2_24_sponge_native(domain_tag: u32, schema_version: u32, msg: &[F]) -> [F; 8] {
    let mut s = [F::ZERO; 24];
    s[16] = F::from_u32(domain_tag);
    s[17] = F::from_u32(schema_version);
    s[18] = F::from_u32(msg.len() as u32);
    if msg.is_empty() {
        poseidon2_permute_24_native(&mut s);
    } else {
        for chunk in msg.chunks(16) {
            for (i, &x) in chunk.iter().enumerate() {
                s[i] = x;
            }
            for i in chunk.len()..16 {
                s[i] = F::ZERO;
            }
            poseidon2_permute_24_native(&mut s);
        }
    }
    s[0..8].try_into().unwrap()
}

/// Domain-separated Plonky3 Poseidon2-16 sponge (rate = 8, capacity = 8).
pub fn poseidon2_16_sponge_native(domain_tag: u32, schema_version: u32, msg: &[F]) -> [F; 8] {
    let mut s = [F::ZERO; 16];
    s[8] = F::from_u32(domain_tag);
    s[9] = F::from_u32(schema_version);
    s[10] = F::from_u32(msg.len() as u32);
    if msg.is_empty() {
        poseidon2_permute_16_native(&mut s);
    } else {
        for chunk in msg.chunks(8) {
            for (i, &x) in chunk.iter().enumerate() {
                s[i] = x;
            }
            for i in chunk.len()..8 {
                s[i] = F::ZERO;
            }
            poseidon2_permute_16_native(&mut s);
        }
    }
    s[0..8].try_into().unwrap()
}

fn apply_mat4_lc(s: &mut [Lc]) {
    let t01 = s[0].add(&s[1]);
    let t23 = s[2].add(&s[3]);
    let t0123 = t01.add(&t23);
    let t01123 = t0123.add(&s[1]);
    let t01233 = t0123.add(&s[3]);
    let x0_2 = s[0].scale(F::TWO);
    let x2_2 = s[2].scale(F::TWO);
    let n3 = t01233.add(&x0_2);
    let n1 = t01123.add(&x2_2);
    let n0 = t01123.add(&t01);
    let n2 = t01233.add(&t23);
    s[0] = n0;
    s[1] = n1;
    s[2] = n2;
    s[3] = n3;
}

/// External MDS linear layer in R1CS. Materializing the 4 column sums (`+4` constraints/round)
/// cuts matrix `nnz` by >3x so SPARK `value_domain_size` stays compact!
fn external_linear_r1cs<const W: usize>(b: &mut Builder, s: &mut [Lc; W], materialize_sums: bool) {
    for i in (0..W).step_by(4) {
        apply_mat4_lc(&mut s[i..i + 4]);
    }
    let mut sums: [Lc; 4] = std::array::from_fn(|_| Lc::zero());
    for i in (0..W).step_by(4) {
        for j in 0..4 {
            sums[j] = sums[j].add(&s[i + j]);
        }
    }
    if materialize_sums {
        for sum in &mut sums {
            *sum = materialize_lc(b, sum);
        }
    }
    for i in (0..W).step_by(4) {
        for j in 0..4 {
            s[i + j] = s[i + j].add(&sums[j]);
        }
    }
}

#[inline]
fn sbox_cube_r1cs(b: &mut Builder, x: &Lc) -> Lc {
    if b.is_route_linear_to_c() && x.terms.len() > 3 {
        let (na, nb, nc) = b.nnz_counts();
        if nc + x.terms.len() <= na.max(nb) + 256 {
            let xm = materialize_lc(b, x);
            let sq = mul_lc(b, &xm, &xm);
            return mul_lc(b, &sq, &xm);
        }
    }
    let sq = mul_lc(b, x, x);
    mul_lc(b, &sq, x)
}

/// R1CS Poseidon2-16 permutation (`348` sparse constraints with `materialize_sums=true`, `296` with `false`).
pub fn poseidon2_permute_16_r1cs(b: &mut Builder, s: &mut [Lc; 16], materialize_sums: bool) {
    // Materialize non-trivial inputs once so initial external linear layer stays sparse
    if materialize_sums {
        for lane in s.iter_mut() {
            if lane.terms.len() > 2 {
                *lane = materialize_lc(b, lane);
            }
        }
    }
    external_linear_r1cs(b, s, materialize_sums);
    for r in 0..4 {
        for i in 0..16 {
            let x = s[i].add_const(F::from_u32(RC16_EXT_INIT[r * 16 + i]));
            s[i] = sbox_cube_r1cs(b, &x);
        }
        external_linear_r1cs(b, s, materialize_sums);
    }
    let mat_internal = materialize_sums && b.is_route_linear_to_c();
    for r in 0..20 {
        let x0 = s[0].add_const(F::from_u32(RC16_INT[r]));
        let x0_m = if mat_internal && x0.terms.len() > 2 {
            materialize_lc(b, &x0)
        } else {
            x0
        };
        s[0] = sbox_cube_r1cs(b, &x0_m);
        let mut sum = Lc::zero();
        for lane in s.iter() {
            sum = sum.add(lane);
        }
        if materialize_sums {
            sum = materialize_lc(b, &sum);
        }
        for i in 0..16 {
            s[i] = sum.add(&s[i].scale(F::from_u32(DIAG16[i])));
        }
        if mat_internal && (r == 6 || r == 13 || r == 19) {
            for lane in s.iter_mut() {
                if lane.terms.len() > 2 {
                    *lane = materialize_lc(b, lane);
                }
            }
        }
    }
    for r in 0..4 {
        for i in 0..16 {
            let x = s[i].add_const(F::from_u32(RC16_EXT_FINAL[r * 16 + i]));
            s[i] = sbox_cube_r1cs(b, &x);
        }
        external_linear_r1cs(b, s, materialize_sums);
    }
}

/// R1CS Poseidon2-24 permutation (`485` sparse constraints with `materialize_sums=true`, `430` with `false`).
pub fn poseidon2_permute_24_r1cs(b: &mut Builder, s: &mut [Lc; 24], materialize_sums: bool) {
    if materialize_sums {
        for lane in s.iter_mut() {
            if lane.terms.len() > 2 {
                *lane = materialize_lc(b, lane);
            }
        }
    }
    external_linear_r1cs(b, s, materialize_sums);
    for r in 0..4 {
        for i in 0..24 {
            let x = s[i].add_const(F::from_u32(RC24_EXT_INIT[r * 24 + i]));
            s[i] = sbox_cube_r1cs(b, &x);
        }
        external_linear_r1cs(b, s, materialize_sums);
    }
    let mat_internal = materialize_sums && b.is_route_linear_to_c();
    for r in 0..23 {
        let x0 = s[0].add_const(F::from_u32(RC24_INT[r]));
        let x0_m = if mat_internal && x0.terms.len() > 2 {
            materialize_lc(b, &x0)
        } else {
            x0
        };
        s[0] = sbox_cube_r1cs(b, &x0_m);
        let mut sum = Lc::zero();
        for lane in s.iter() {
            sum = sum.add(lane);
        }
        if materialize_sums {
            sum = materialize_lc(b, &sum);
        }
        for i in 0..24 {
            s[i] = sum.add(&s[i].scale(F::from_u32(DIAG24[i])));
        }
        if mat_internal && (r == 7 || r == 15 || r == 22) {
            for lane in s.iter_mut() {
                if lane.terms.len() > 2 {
                    *lane = materialize_lc(b, lane);
                }
            }
        }
    }
    for r in 0..4 {
        for i in 0..24 {
            let x = s[i].add_const(F::from_u32(RC24_EXT_FINAL[r * 24 + i]));
            s[i] = sbox_cube_r1cs(b, &x);
        }
        external_linear_r1cs(b, s, materialize_sums);
    }
}

pub fn poseidon2_16_compress_r1cs(
    b: &mut Builder,
    left: &[Lc; 8],
    right: &[Lc; 8],
    materialize_sums: bool,
) -> [Lc; 8] {
    let mut s: [Lc; 16] = std::array::from_fn(|i| {
        if i < 8 {
            left[i].clone()
        } else {
            right[i - 8].clone()
        }
    });
    poseidon2_permute_16_r1cs(b, &mut s, materialize_sums);
    std::array::from_fn(|i| materialize_lc(b, &s[i]))
}

pub fn poseidon2_24_sponge_r1cs(
    b: &mut Builder,
    domain_tag: u32,
    schema_version: u32,
    msg: &[Lc],
    materialize_sums: bool,
) -> [Lc; 8] {
    let mut s: [Lc; 24] = std::array::from_fn(|_| Lc::zero());
    s[16] = Lc::from_u32(domain_tag);
    s[17] = Lc::from_u32(schema_version);
    s[18] = Lc::from_u32(msg.len() as u32);
    if msg.is_empty() {
        poseidon2_permute_24_r1cs(b, &mut s, materialize_sums);
    } else {
        for chunk in msg.chunks(16) {
            for (i, x) in chunk.iter().enumerate() {
                s[i] = x.clone();
            }
            for i in chunk.len()..16 {
                s[i] = Lc::zero();
            }
            poseidon2_permute_24_r1cs(b, &mut s, materialize_sums);
        }
    }
    std::array::from_fn(|i| materialize_lc(b, &s[i]))
}

pub fn poseidon2_24_sponge_10_r1cs(
    b: &mut Builder,
    domain_tag: u32,
    schema_version: u32,
    msg: &[Lc],
    materialize_sums: bool,
) -> [Lc; 10] {
    let mut s: [Lc; 24] = std::array::from_fn(|_| Lc::zero());
    s[16] = Lc::from_u32(domain_tag);
    s[17] = Lc::from_u32(schema_version);
    s[18] = Lc::from_u32(msg.len() as u32);
    if msg.is_empty() {
        poseidon2_permute_24_r1cs(b, &mut s, materialize_sums);
    } else {
        for chunk in msg.chunks(16) {
            for (i, x) in chunk.iter().enumerate() {
                s[i] = x.clone();
            }
            for i in chunk.len()..16 {
                s[i] = Lc::zero();
            }
            poseidon2_permute_24_r1cs(b, &mut s, materialize_sums);
        }
    }
    std::array::from_fn(|i| materialize_lc(b, &s[i]))
}

pub fn poseidon2_16_sponge_r1cs(
    b: &mut Builder,
    domain_tag: u32,
    schema_version: u32,
    msg: &[Lc],
    materialize_sums: bool,
) -> [Lc; 8] {
    let mut s: [Lc; 16] = std::array::from_fn(|_| Lc::zero());
    s[8] = Lc::from_u32(domain_tag);
    s[9] = Lc::from_u32(schema_version);
    s[10] = Lc::from_u32(msg.len() as u32);
    if msg.is_empty() {
        poseidon2_permute_16_r1cs(b, &mut s, materialize_sums);
    } else {
        for chunk in msg.chunks(8) {
            for (i, x) in chunk.iter().enumerate() {
                s[i] = x.clone();
            }
            for i in chunk.len()..8 {
                s[i] = Lc::zero();
            }
            poseidon2_permute_16_r1cs(b, &mut s, materialize_sums);
        }
    }
    std::array::from_fn(|i| materialize_lc(b, &s[i]))
}

// ---------------------------------------------------------------------------
// Quintic Extension `F[X]/(X^5 + X^2 - 1)` 9-Point Toom-Cook Multiplication
// (EXACTLY 9 R1CS Constraints per Multiplication; ~155-bit Field for Multiset Checks)
// ---------------------------------------------------------------------------

struct Toom9Tables {
    eval_pts: [[F; 5]; 9], // eval_pts[j][d] = r_j^d
    interp_red: [[F; 9]; 5], // reduced coeff k = sum_j interp_red[k][j] * p_j
}

fn toom9_tables() -> &'static Toom9Tables {
    static TABLES: OnceLock<Toom9Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let pts: [F; 9] = [
            F::ZERO,
            F::ONE,
            -F::ONE,
            F::from_u32(2),
            -F::from_u32(2),
            F::from_u32(3),
            -F::from_u32(3),
            F::from_u32(4),
            -F::from_u32(4),
        ];
        // Build 9x9 Vandermonde matrix V[j][d] = pts[j]^d and invert via Gauss-Jordan
        let mut aug = [[F::ZERO; 18]; 9];
        for j in 0..9 {
            let mut pow = F::ONE;
            for d in 0..9 {
                aug[j][d] = pow;
                pow *= pts[j];
            }
            aug[j][9 + j] = F::ONE;
        }
        for col in 0..9 {
            let mut piv = col;
            while piv < 9 && aug[piv][col] == F::ZERO {
                piv += 1;
            }
            assert!(piv < 9, "singular Vandermonde");
            aug.swap(col, piv);
            let inv_p = aug[col][col].inverse();
            for k in 0..18 {
                aug[col][k] *= inv_p;
            }
            for row in 0..9 {
                if row == col {
                    continue;
                }
                let factor = aug[row][col];
                if factor != F::ZERO {
                    for k in 0..18 {
                        let v = aug[col][k] * factor;
                        aug[row][k] -= v;
                    }
                }
            }
        }
        // V_inv[d][j] = aug[d][9 + j] recovers c_d = sum_j V_inv[d][j] * p_j.
        // Compose with reduction mod (X^5 + X^2 - 1):
        //   y0 = c0 + c5 - c8
        //   y1 = c1 + c6
        //   y2 = c2 - c5 + c7 + c8
        //   y3 = c3 - c6 + c8
        //   y4 = c4 - c7
        let mut interp_red = [[F::ZERO; 9]; 5];
        for j in 0..9 {
            let c = |d: usize| aug[d][9 + j];
            interp_red[0][j] = c(0) + c(5) - c(8);
            interp_red[1][j] = c(1) + c(6);
            interp_red[2][j] = c(2) - c(5) + c(7) + c(8);
            interp_red[3][j] = c(3) - c(6) + c(8);
            interp_red[4][j] = c(4) - c(7);
        }
        let mut eval_pts = [[F::ZERO; 5]; 9];
        for j in 0..9 {
            let mut pow = F::ONE;
            for d in 0..5 {
                eval_pts[j][d] = pow;
                pow *= pts[j];
            }
        }
        Toom9Tables {
            eval_pts,
            interp_red,
        }
    })
}

pub fn ef5_mul_native(a: &[F; 5], b: &[F; 5]) -> [F; 5] {
    let mut p = [F::ZERO; 9];
    for i in 0..5 {
        for j in 0..5 {
            p[i + j] += a[i] * b[j];
        }
    }
    [
        p[0] + p[5] - p[8],
        p[1] + p[6],
        p[2] - p[5] + p[7] + p[8],
        p[3] - p[6] + p[8],
        p[4] - p[7],
    ]
}

/// Multiply two quintic extension elements in R1CS using EXACTLY 9 multiplications (Toom-Cook 9-pt).
pub fn ef5_mul_r1cs(b: &mut Builder, a: &[Lc; 5], rhs: &[Lc; 5]) -> [Lc; 5] {
    let tbl = toom9_tables();
    let prods: [Lc; 9] = std::array::from_fn(|j| {
        let mut aj = Lc::zero();
        let mut bj = Lc::zero();
        for d in 0..5 {
            let c = tbl.eval_pts[j][d];
            if c != F::ZERO {
                aj = aj.add_scaled(&a[d], c);
                bj = bj.add_scaled(&rhs[d], c);
            }
        }
        mul_lc(b, &aj, &bj)
    });
    std::array::from_fn(|k| {
        let mut acc = Lc::zero();
        for j in 0..9 {
            let c = tbl.interp_red[k][j];
            if c != F::ZERO {
                acc = acc.add_scaled(&prods[j], c);
            }
        }
        acc
    })
}

/// Compute `prod_i (gamma + tuple_i)` in `F_{p^5}` (`9 * (N - 1)` R1CS constraints, ~145-bit soundness!).
pub fn ef5_multiset_product_r1cs(b: &mut Builder, gamma: &[Lc; 5], tuples: &[[Lc; 5]]) -> [Lc; 5] {
    assert!(!tuples.is_empty());
    let mut acc: [Lc; 5] = std::array::from_fn(|k| gamma[k].add(&tuples[0][k]));
    for tup in &tuples[1..] {
        let shifted: [Lc; 5] = std::array::from_fn(|k| gamma[k].add(&tup[k]));
        acc = ef5_mul_r1cs(b, &acc, &shifted);
    }
    acc
}

/// Assert two multisets of 5-element canonical KoalaBear tuples are identical via Fiat-Shamir `gamma in F_{p^5}`.
pub fn assert_ef5_multiset_eq(b: &mut Builder, gamma: &[Lc; 5], lhs: &[[Lc; 5]], rhs: &[[Lc; 5]]) {
    assert_eq!(lhs.len(), rhs.len());
    let p_lhs = ef5_multiset_product_r1cs(b, gamma, lhs);
    let p_rhs = ef5_multiset_product_r1cs(b, gamma, rhs);
    for k in 0..5 {
        assert_lc_eq(b, &p_lhs[k], &p_rhs[k]);
    }
}

/// Binary exponentiation `base^exp` in `F_{p^5}` (`<= 2 * log2(exp)` Toom-9 muls = O(log N) constraints!).
pub fn ef5_pow_r1cs(b: &mut Builder, base: &[Lc; 5], mut exp: usize) -> [Lc; 5] {
    assert!(exp >= 1);
    let mut acc: Option<[Lc; 5]> = None;
    let mut cur = base.clone();
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = Some(match acc {
                None => cur.clone(),
                Some(a) => ef5_mul_r1cs(b, &a, &cur),
            });
        }
        exp >>= 1;
        if exp > 0 {
            cur = ef5_mul_r1cs(b, &cur, &cur);
        }
    }
    acc.unwrap()
}

/// Assert `lhs` and `rhs` represent the same multiset of non-zero 5-element tuples after padding the
/// shorter side with `|lhs.len() - rhs.len()|` zero tuples `[0; 5]`, using O(log N) binary exponentiation
/// for `gamma^pad`. Supports both `rhs.len() <= lhs.len()` (e.g. `A <= 2M`) and `rhs.len() > lhs.len()`
/// (e.g. small chained shard carrying a larger shared epoch account table).
pub fn assert_ef5_multiset_eq_zero_padded(
    b: &mut Builder,
    gamma: &[Lc; 5],
    lhs: &[[Lc; 5]],
    rhs: &[[Lc; 5]],
) {
    assert!(!lhs.is_empty() && !rhs.is_empty());
    let mut p_lhs = ef5_multiset_product_r1cs(b, gamma, lhs);
    let mut p_rhs = ef5_multiset_product_r1cs(b, gamma, rhs);
    if lhs.len() > rhs.len() {
        let gp = ef5_pow_r1cs(b, gamma, lhs.len() - rhs.len());
        p_rhs = ef5_mul_r1cs(b, &p_rhs, &gp);
    } else if rhs.len() > lhs.len() {
        let gp = ef5_pow_r1cs(b, gamma, rhs.len() - lhs.len());
        p_lhs = ef5_mul_r1cs(b, &p_lhs, &gp);
    }
    for k in 0..5 {
        assert_lc_eq(b, &p_lhs[k], &p_rhs[k]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::BasedVectorSpace;
    use spartan_whir::{QuinticExtension as EF, validate_satisfaction};

    #[test]
    fn poseidon2_16_and_24_r1cs_matches_native_and_rejects_mutations() {
        // 1. Poseidon2-16 2-to-1 compress (canonical Plonky3 458ef546 constants)
        let left: [F; 8] = std::array::from_fn(|i| F::from_u32(101 + (i as u32) * 777_777));
        let right: [F; 8] = std::array::from_fn(|i| F::from_u32(9_999_991 + (i as u32) * 123_457));
        let native16 = poseidon2_16_compress_native(&left, &right);

        let mut b = Builder::default();
        let l_lc: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, left[i]));
        let r_lc: [Lc; 8] = std::array::from_fn(|i| alloc_lc(&mut b, right[i]));
        let c0 = b.num_constraints();
        let out16 = poseidon2_16_compress_r1cs(&mut b, &l_lc, &r_lc, true);
        let p16_cons = b.num_constraints() - c0;
        for i in 0..8 {
            assert_eq!(out16[i].val, native16[i]);
            bind_public_lc(&mut b, &out16[i], native16[i]);
        }
        let (shape, witness, mut public) = b.finish();
        validate_satisfaction(&shape, &witness, &public).expect("Poseidon2-16 R1CS must satisfy");
        public[0] += F::ONE;
        assert!(validate_satisfaction(&shape, &witness, &public).is_err());

        // 2. Poseidon2-24 domain-separated sponge (rate = 16, capacity = 8)
        let msg: Vec<F> = (0..24).map(|i| F::from_u32(42 + i * 31_337)).collect();
        let mut b2 = Builder::default();
        let m_lc: Vec<Lc> = msg.iter().map(|&v| alloc_lc(&mut b2, v)).collect();
        let c1 = b2.num_constraints();
        let out24 = poseidon2_24_sponge_r1cs(&mut b2, 0x5348_5a02, 2, &m_lc, true);
        let p24_cons = b2.num_constraints() - c1;
        let exp_sp = poseidon2_24_sponge_native(0x5348_5a02, 2, &msg);
        for i in 0..8 {
            assert_eq!(out24[i].val, exp_sp[i]);
            bind_public_lc(&mut b2, &out24[i], exp_sp[i]);
        }
        let (s2, w2, mut p2) = b2.finish();
        validate_satisfaction(&s2, &w2, &p2).expect("Poseidon2-24 R1CS sponge must satisfy");
        p2[0] += F::ONE;
        assert!(validate_satisfaction(&s2, &w2, &p2).is_err());

        // Domain separation: changing domain_tag or schema_version MUST change output
        assert_ne!(exp_sp, poseidon2_24_sponge_native(0x5348_5a03, 2, &msg));
        assert_ne!(exp_sp, poseidon2_24_sponge_native(0x5348_5a02, 3, &msg));
        eprintln!(
            "Poseidon2 R1CS verified bit-exact vs native: P16_compress={p16_cons} cons, P24_sponge(24felts=2perms)={p24_cons} cons"
        );
    }

    #[test]
    fn ef5_toom9_matches_spartan_whir_quintic_extension_bit_exact() {
        let mut b = Builder::default();
        for case in 0..20u32 {
            let a_arr: [F; 5] = std::array::from_fn(|i| F::from_u32(1 + case * 99991 + (i as u32) * 1234567));
            let b_arr: [F; 5] = std::array::from_fn(|i| F::from_u32(7 + case * 54321 + (i as u32) * 7654321));
            let a_ef = EF::from_basis_coefficients_slice(&a_arr).unwrap();
            let b_ef = EF::from_basis_coefficients_slice(&b_arr).unwrap();
            let prod_ef = a_ef * b_ef;
            let expected = prod_ef.as_basis_coefficients_slice();
            let native = ef5_mul_native(&a_arr, &b_arr);
            assert_eq!(&native[..], expected, "EF5 native mul mismatch");

            let a_lc: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, a_arr[i]));
            let b_lc: [Lc; 5] = std::array::from_fn(|i| alloc_lc(&mut b, b_arr[i]));
            let c0 = b.num_constraints();
            let out_lc = ef5_mul_r1cs(&mut b, &a_lc, &b_lc);
            assert_eq!(b.num_constraints() - c0, 9, "Toom-9 must use exactly 9 constraints");
            for i in 0..5 {
                assert_eq!(out_lc[i].val, expected[i]);
                bind_public_lc(&mut b, &out_lc[i], expected[i]);
            }
        }
        let (shape, witness, public) = b.finish();
        validate_satisfaction(&shape, &witness, &public).expect("EF5 Toom-9 R1CS must satisfy");
    }

    #[test]
    fn field_native_dlc_payoff_matches_exact_across_ties_clamps_and_fees() {
        fn ref_payoff(qty: u64, p0: u64, pt: u64, lm: u64, sm: u64, fee: u64) -> (u64, u64) {
            let qn = (qty as u128) * 100_000_000u128;
            let den = (p0 as u128) * (pt as u128);
            let num = qn * (pt.abs_diff(p0) as u128);
            let q = num / den;
            let r = num % den;
            let pnl_abs = if r * 2 > den || (r * 2 == den && (q & 1) == 1) {
                q + 1
            } else {
                q
            } as i128;
            let pnl = if pt >= p0 { pnl_abs } else { -pnl_abs };
            let pool = (lm + sm - fee) as i128;
            let lp = (lm as i128 + pnl).clamp(0, pool) as u64;
            (lp, (lm + sm - fee) - lp)
        }

        let cases = [
            // (qty, p0, pt, lm, sm, fee)
            (1_000u64, 100_000u64, 104_000u64, 200_000u64, 200_000u64, 0u64),
            (1_000, 100_000, 96_000, 200_000, 200_000, 500),
            (5_000, 100_000, 100_000, 1_000_000, 1_000_000, 1_000), // zero move + fee
            (10_000, 100_000, 200_000, 500_000, 500_000, 250),      // clamped high
            (10_000, 100_000, 50_000, 500_000, 500_000, 250),       // clamped low
            (1, 2, 4, 50_000_000, 50_000_000, 0),                   // exact tie
            (3, 4, 8, 50_000_000, 50_000_000, 0),                   // exact odd tie
            (2_500, 99_999, 100_001, 400_000, 400_000, 123),
            (10_000, 100_000, 101_000, 500_000, 200, 500),          // sm < fee edge case (pool < lm!)
            (50_000_000, 1, 2, 10_000_000, 10_000_000, 100),        // huge q_abs >= 2^41 clamped high!
            (50_000_000, 2, 1, 10_000_000, 10_000_000, 100),        // huge q_abs >= 2^41 clamped low!
            (67_108_863, 1, 1_048_575, 10_000_000, 10_000_000, 100), // absolute max domain qf < 2^53!
        ];

        for &(qty, p0, pt, lm, sm, fee) in &cases {
            let (lp, sp) = ref_payoff(qty, p0, pt, lm, sm, fee);
            // 1. Test `assert_inverse_dlc_payoff_u40_compact` (production Gate B gadget)
            {
                let mut bc = Builder::default();
                let (qty_lc, qty_bits) = alloc_range_checked_u30(&mut bc, qty as u32, 26);
                let (p0_lc, p0_bits) = alloc_range_checked_u30(&mut bc, p0 as u32, 20);
                let (pt_lc, pt_bits) = alloc_range_checked_u30(&mut bc, pt as u32, 20);
                let lm_l = LimbU40::alloc_checked(&mut bc, lm);
                let sm_l = LimbU40::alloc_checked(&mut bc, sm);
                let lp_l = LimbU40::alloc_checked(&mut bc, lp);
                let sp_l = LimbU40::alloc_checked(&mut bc, sp);
                let (fee_lo, _) = alloc_range_checked_u30(&mut bc, (fee & LIMB20_MASK) as u32, 20);
                let (fee_hi, _) = alloc_range_checked_u30(&mut bc, ((fee >> 20) & 0x3ff) as u32, 10);
                let c0 = bc.num_constraints();
                assert_inverse_dlc_payoff_u40_compact(
                    &mut bc, &qty_lc, &qty_bits, &p0_lc, &p0_bits, &pt_lc, &pt_bits,
                    &lm_l, &sm_l, &lp_l, &sp_l, &fee_lo, &fee_hi,
                );
                let cons = bc.num_constraints() - c0;
                let (s, w, p) = bc.finish();
                validate_satisfaction(&s, &w, &p)
                    .unwrap_or_else(|e| panic!("compact payoff case ({qty},{p0},{pt}) failed: {e:?}"));
                if qty == 1_000 && fee == 0 {
                    eprintln!("Field-native compact u40 exact inverse DLC payoff R1CS cost: {cons} constraints/fill");
                }

                // 1-sat tamper (keeping conservation!) MUST FAIL!
                if sp > 0 && lp + 1 <= lm + sm - fee {
                    let mut bc2 = Builder::default();
                    let (qty_lc, qty_bits) = alloc_range_checked_u30(&mut bc2, qty as u32, 26);
                    let (p0_lc, p0_bits) = alloc_range_checked_u30(&mut bc2, p0 as u32, 20);
                    let (pt_lc, pt_bits) = alloc_range_checked_u30(&mut bc2, pt as u32, 20);
                    let lm_l = LimbU40::alloc_checked(&mut bc2, lm);
                    let sm_l = LimbU40::alloc_checked(&mut bc2, sm);
                    let lp_l = LimbU40::alloc_checked(&mut bc2, lp + 1);
                    let sp_l = LimbU40::alloc_checked(&mut bc2, sp - 1);
                    let (fee_lo, _) = alloc_range_checked_u30(&mut bc2, (fee & LIMB20_MASK) as u32, 20);
                    let (fee_hi, _) = alloc_range_checked_u30(&mut bc2, ((fee >> 20) & 0x3ff) as u32, 10);
                    assert_inverse_dlc_payoff_u40_compact(
                        &mut bc2, &qty_lc, &qty_bits, &p0_lc, &p0_bits, &pt_lc, &pt_bits,
                        &lm_l, &sm_l, &lp_l, &sp_l, &fee_lo, &fee_hi,
                    );
                    let (s2, w2, p2) = bc2.finish();
                    assert!(
                        validate_satisfaction(&s2, &w2, &p2).is_err(),
                        "1-sat tampered payout MUST fail compact u40 payoff R1CS!"
                    );
                }
            }
            if qty >= 50_000_000 {
                continue; // huge q_abs > 2^41 tested via compact u40 path above
            }
            // 2. Test legacy `assert_inverse_dlc_payoff_native` control
            let mut b = Builder::default();
            let qty_lc = alloc_range_checked_u30(&mut b, qty as u32, 26).0;
            let p0_lc = alloc_range_checked_u30(&mut b, p0 as u32, 20).0;
            let pt_lc = alloc_range_checked_u30(&mut b, pt as u32, 20).0;
            let lm_l = LimbU51::alloc_checked(&mut b, lm);
            let sm_l = LimbU51::alloc_checked(&mut b, sm);
            let lp_l = LimbU51::alloc_checked(&mut b, lp);
            let sp_l = LimbU51::alloc_checked(&mut b, sp);
            let fee_l = LimbU51::alloc_checked(&mut b, fee);
            let c0 = b.num_constraints();
            assert_inverse_dlc_payoff_native(
                &mut b, &qty_lc, &p0_lc, &pt_lc, &lm_l, &sm_l, &lp_l, &sp_l, &fee_l,
            );
            let cons = b.num_constraints() - c0;
            let (s, w, p) = b.finish();
            validate_satisfaction(&s, &w, &p)
                .unwrap_or_else(|e| panic!("payoff case ({qty},{p0},{pt}) failed: {e:?}"));
            if qty == 1_000 && fee == 0 {
                eprintln!("Field-native exact inverse DLC payoff R1CS cost: {cons} constraints/fill");
            }

            // 1-sat tamper (keeping conservation!) MUST FAIL!
            if sp > 0 && lp + 1 <= lm + sm - fee {
                let mut b2 = Builder::default();
                let qty_lc = alloc_range_checked_u30(&mut b2, qty as u32, 26).0;
                let p0_lc = alloc_range_checked_u30(&mut b2, p0 as u32, 20).0;
                let pt_lc = alloc_range_checked_u30(&mut b2, pt as u32, 20).0;
                let lm_l = LimbU51::alloc_checked(&mut b2, lm);
                let sm_l = LimbU51::alloc_checked(&mut b2, sm);
                let lp_l = LimbU51::alloc_checked(&mut b2, lp + 1);
                let sp_l = LimbU51::alloc_checked(&mut b2, sp - 1);
                let fee_l = LimbU51::alloc_checked(&mut b2, fee);
                assert_inverse_dlc_payoff_native(
                    &mut b2, &qty_lc, &p0_lc, &pt_lc, &lm_l, &sm_l, &lp_l, &sp_l, &fee_l,
                );
                let (s2, w2, p2) = b2.finish();
                assert!(
                    validate_satisfaction(&s2, &w2, &p2).is_err(),
                    "1-sat tampered payout MUST fail field-native payoff R1CS!"
                );
            }
        }
    }
}
