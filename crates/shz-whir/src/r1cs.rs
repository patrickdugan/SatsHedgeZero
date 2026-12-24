//! Boolean SHA-256 and bounded integer R1CS for the initial Nova v2 batch state.
//!
//! Coefficients live in KoalaBear. Integer addition uses 16-bit columns whose
//! complete integer range stays below the field order. No 32/51/56-bit value is
//! silently reduced into a single field element. This module is independently
//! written from the SHA-256 algorithm; it does not import Circom circuit code.
use p3_field::{Field, PrimeCharacteristicRing};
use spartan_whir::{R1csShape, R1csWitness, SparseMatEntry, SparseMatrix, engine::F};

const CONST: usize = usize::MAX;
type Term = (usize, F);
type Word = [Bit; 32];
pub type Byte = [Bit; 8];

#[derive(Clone, Copy, Debug)]
pub struct Bit {
    pub(crate) wire: Option<usize>,
    value: bool,
}

impl Bit {
    pub(crate) fn constant(value: bool) -> Self {
        Self { wire: None, value }
    }
    pub(crate) fn value(self) -> bool {
        self.value
    }
    pub(crate) fn term(self, coefficient: F) -> Option<Term> {
        match self.wire {
            Some(wire) => Some((wire, coefficient)),
            None if self.value => Some((CONST, coefficient)),
            None => None,
        }
    }
}

#[derive(Default)]
pub struct Builder {
    pub witness: Vec<F>,
    pub public: Vec<F>,
    a: Vec<SparseMatEntry<F>>,
    b: Vec<SparseMatEntry<F>>,
    c: Vec<SparseMatEntry<F>>,
    constraints: usize,
    route_linear_to_c: bool,
}

fn terms(bits: &[(Bit, F)]) -> Vec<Term> {
    bits.iter()
        .filter_map(|&(bit, coefficient)| bit.term(coefficient))
        .collect()
}

impl Builder {
    fn constrain(&mut self, mut a: Vec<Term>, mut b: Vec<Term>, c: Vec<Term>) {
        if self.route_linear_to_c && !a.is_empty() && !b.is_empty() {
            let a_bigger = a.len() > b.len();
            let b_bigger = b.len() > a.len();
            if (a_bigger && self.a.len() > self.b.len())
                || (b_bigger && self.b.len() > self.a.len())
            {
                std::mem::swap(&mut a, &mut b);
            }
        }
        let row = self.constraints;
        for (dst, src) in [(&mut self.a, a), (&mut self.b, b), (&mut self.c, c)] {
            dst.extend(
                src.into_iter()
                    .filter(|(_, val)| *val != F::ZERO)
                    .map(|(col, val)| SparseMatEntry { row, col, val }),
            );
        }
        self.constraints += 1;
    }

    fn linear_zero(&mut self, expression: Vec<Term>) {
        if self.route_linear_to_c {
            let (na, nb, nc) = (self.a.len(), self.b.len(), self.c.len());
            if nc <= na && nc <= nb {
                self.constrain(vec![], vec![], expression);
            } else if na <= nb {
                self.constrain(expression, vec![(CONST, F::ONE)], vec![]);
            } else {
                self.constrain(vec![(CONST, F::ONE)], expression, vec![]);
            }
        } else {
            self.constrain(expression, vec![(CONST, F::ONE)], vec![]);
        }
    }

    fn allocate(&mut self, value: bool, boolean: bool) -> Bit {
        let wire = self.witness.len();
        self.witness.push(if value { F::ONE } else { F::ZERO });
        if boolean {
            self.constrain(
                vec![(wire, F::ONE)],
                vec![(wire, F::ONE), (CONST, -F::ONE)],
                vec![],
            );
        }
        Bit {
            wire: Some(wire),
            value,
        }
    }

    pub fn input_bytes(&mut self, bytes: &[u8]) -> Vec<Byte> {
        bytes
            .iter()
            .map(|byte| std::array::from_fn(|bit| self.allocate(byte & (1 << bit) != 0, true)))
            .collect()
    }

    pub fn constant_bytes(bytes: &[u8]) -> Vec<Byte> {
        bytes
            .iter()
            .map(|byte| std::array::from_fn(|bit| Bit::constant(byte & (1 << bit) != 0)))
            .collect()
    }

    pub fn bind_public_bytes(&mut self, bytes: &[Byte], expected: &[u8]) {
        assert_eq!(bytes.len(), expected.len());
        for (byte, expected) in bytes.iter().zip(expected) {
            let public_index = self.public.len();
            self.public.push(F::from_u8(*expected));
            let mut expression = terms(
                &byte
                    .iter()
                    .enumerate()
                    .map(|(i, bit)| (*bit, F::from_u32(1 << i)))
                    .collect::<Vec<_>>(),
            );
            expression.push((CONST - 1 - public_index, -F::ONE));
            self.linear_zero(expression);
        }
    }

    pub fn equal(&mut self, a: Bit, b: Bit) {
        self.linear_zero(terms(&[(a, F::ONE), (b, -F::ONE)]));
    }

    pub fn allocate_public_bool(&mut self, value: bool) -> Bit {
        self.allocate(value, true)
    }

    pub fn bit_choose(&mut self, sel: Bit, when_true: Bit, when_false: Bit) -> Bit {
        self.choose(sel, when_true, when_false)
    }

    pub fn bit_and(&mut self, a: Bit, b: Bit) -> Bit {
        if a.wire.is_none() {
            return if a.value { b } else { Bit::constant(false) };
        }
        if b.wire.is_none() {
            return if b.value { a } else { Bit::constant(false) };
        }
        let out = self.allocate(a.value & b.value, false);
        self.constrain(
            terms(&[(a, F::ONE)]),
            terms(&[(b, F::ONE)]),
            terms(&[(out, F::ONE)]),
        );
        out
    }

    pub fn bit_not(&mut self, a: Bit) -> Bit {
        self.xor(a, Bit::constant(true))
    }

    /// Pack up to 30 little-endian boolean bits into a single KoalaBear linear combination (`< 2^30 < p`).
    fn pack_le_terms(bits: &[Bit]) -> Vec<Term> {
        assert!(
            bits.len() <= 30,
            "pack_le_terms width must stay strictly below KoalaBear prime"
        );
        bits.iter()
            .enumerate()
            .filter_map(|(i, bit)| bit.term(F::from_u32(1u32 << i)))
            .collect()
    }

    /// Read the integer value of up to 64 little-endian bits.
    pub fn bits_u64_val(bits: &[Bit]) -> u64 {
        assert!(bits.len() <= 64);
        let mut acc = 0u64;
        for (i, b) in bits.iter().enumerate() {
            if b.value {
                acc |= 1u64 << i;
            }
        }
        acc
    }

    /// Enforce `a >= b` over exact integers in `[0, 2^width)` where `width <= 51` and `a.len() == b.len() == 64`.
    pub fn assert_ge_u64(&mut self, a: &[Bit], b: &[Bit], width: usize) {
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert!(width <= 51);
        constrain_bound(self, a, width);
        constrain_bound(self, b, width);
        let av = Self::bits_u64_val(a);
        let bv = Self::bits_u64_val(b);
        let diff_v = av.wrapping_sub(bv);
        let diff_bytes = self.input_bytes(&diff_v.to_le_bytes());
        let diff_bits = le_bits(&diff_bytes);
        constrain_bound(self, &diff_bits, width);
        let sum = self.add(&[b.to_vec(), diff_bits]);
        constrain_bound(self, &sum, width);
        bind_equal_bits(self, &sum, a);
    }

    /// Enforce `a != b` for two 32-bit little-endian values bounded strictly below `2^30 < p_KoalaBear`.
    pub fn assert_neq_u32(&mut self, a: &[Bit], b: &[Bit]) {
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        constrain_bound(self, a, 30);
        constrain_bound(self, b, 30);
        let va = Self::bits_u64_val(a) as u32;
        let vb = Self::bits_u64_val(b) as u32;
        let fa = F::from_u32(va);
        let fb = F::from_u32(vb);
        let delta = fa - fb;
        let inv_val = if delta == F::ZERO {
            F::ZERO
        } else {
            delta.inverse()
        };
        let inv_wire = self.witness.len();
        self.witness.push(inv_val);
        let mut lhs = Self::pack_le_terms(&a[..30]);
        for (i, bit) in b[..30].iter().enumerate() {
            if let Some(t) = bit.term(-F::from_u32(1u32 << i)) {
                lhs.push(t);
            }
        }
        self.constrain(lhs, vec![(inv_wire, F::ONE)], vec![(CONST, F::ONE)]);
    }

    /// Enforce `a != b` across equal-length byte arrays (`a.len() <= 256`) by proving the
    /// Hamming distance (sum of bitwise XORs in `[0, 8 * len] << p_KoalaBear`) is non-zero.
    pub fn assert_bytes_neq(&mut self, a: &[Byte], b: &[Byte]) {
        assert_eq!(a.len(), b.len());
        assert!(a.len() <= 256);
        let mut diff_count: u32 = 0;
        let mut sum_terms: Vec<Term> = Vec::with_capacity(a.len() * 8);
        for (ab, bb) in a.iter().zip(b.iter()) {
            for bit_i in 0..8 {
                let d = self.xor(ab[bit_i], bb[bit_i]);
                if d.value {
                    diff_count += 1;
                }
                if let Some(t) = d.term(F::ONE) {
                    sum_terms.push(t);
                }
            }
        }
        let delta = F::from_u32(diff_count);
        let inv_val = if delta == F::ZERO {
            F::ZERO
        } else {
            delta.inverse()
        };
        let inv_wire = self.witness.len();
        self.witness.push(inv_val);
        self.constrain(sum_terms, vec![(inv_wire, F::ONE)], vec![(CONST, F::ONE)]);
    }

    /// Enforce `a != b` when `active == 1`, and leave unconstrained when `active == 0`.
    pub fn assert_bytes_neq_if(&mut self, active: Bit, a: &[Byte], b: &[Byte]) {
        assert_eq!(a.len(), b.len());
        assert!(a.len() <= 256);
        let mut diff_count: u32 = 0;
        let mut sum_terms: Vec<Term> = Vec::with_capacity(a.len() * 8);
        for (ab, bb) in a.iter().zip(b.iter()) {
            for bit_i in 0..8 {
                let d = self.xor(ab[bit_i], bb[bit_i]);
                if d.value {
                    diff_count += 1;
                }
                if let Some(t) = d.term(F::ONE) {
                    sum_terms.push(t);
                }
            }
        }
        let inv_val = if active.value && diff_count > 0 {
            F::from_u32(diff_count).inverse()
        } else {
            F::ZERO
        };
        let inv_wire = self.witness.len();
        self.witness.push(inv_val);
        let rhs = terms(&[(active, F::ONE)]);
        self.constrain(sum_terms, vec![(inv_wire, F::ONE)], rhs);
    }

    /// Enforce `cond * (a - b) == 0` (i.e. `cond => a == b`) in 1 R1CS constraint.
    pub fn assert_bit_eq_if(&mut self, cond: Bit, a: Bit, b: Bit) {
        self.constrain(
            terms(&[(cond, F::ONE)]),
            terms(&[(a, F::ONE), (b, -F::ONE)]),
            vec![],
        );
    }

    /// Enforce `cond => a == b` across equal-length byte slices.
    pub fn assert_bytes_eq_if(&mut self, cond: Bit, a: &[Byte], b: &[Byte]) {
        assert_eq!(a.len(), b.len());
        for (ab, bb) in a.iter().zip(b.iter()) {
            for bit_i in 0..8 {
                self.assert_bit_eq_if(cond, ab[bit_i], bb[bit_i]);
            }
        }
    }

    /// Enforce `cond => all bits of a == 0`.
    pub fn assert_bytes_zero_if(&mut self, cond: Bit, a: &[Byte]) {
        let zero = Bit::constant(false);
        for ab in a {
            for &bit in ab {
                self.assert_bit_eq_if(cond, bit, zero);
            }
        }
    }

    /// Multiplexer over equal-length byte slices: returns `when_true` if `sel == 1`, else `when_false`.
    pub fn choose_bytes(&mut self, sel: Bit, when_true: &[Byte], when_false: &[Byte]) -> Vec<Byte> {
        assert_eq!(when_true.len(), when_false.len());
        when_true
            .iter()
            .zip(when_false.iter())
            .map(|(tb, fb)| std::array::from_fn(|bit_i| self.bit_choose(sel, tb[bit_i], fb[bit_i])))
            .collect()
    }

    /// Exact unsigned integer multiplication over `\mathbb{Z}` using 13-bit limbs (`B = 2^13`).
    ///
    /// Every partial product is `< 2^26`, and up to 16 terms + carry stay strictly below
    /// `2^30.2 < p_KoalaBear = 2,130,706,433` — zero modular wraparound!
    /// Returns little-endian boolean bits of `a * b` of length `a_bits.len() + b_bits.len()`.
    pub fn mul_exact_bits(&mut self, a_bits: &[Bit], b_bits: &[Bit]) -> Vec<Bit> {
        const LIMB_W: usize = 13;
        let a_limbs: Vec<&[Bit]> = a_bits.chunks(LIMB_W).collect();
        let b_limbs: Vec<&[Bit]> = b_bits.chunks(LIMB_W).collect();
        assert!(
            a_limbs.len().min(b_limbs.len()) <= 16,
            "too many 13-bit limbs for overflow-free KoalaBear column sum"
        );

        let a_vals: Vec<u64> = a_limbs.iter().map(|c| Self::bits_u64_val(c)).collect();
        let b_vals: Vec<u64> = b_limbs.iter().map(|c| Self::bits_u64_val(c)).collect();
        let a_terms: Vec<Vec<Term>> = a_limbs.iter().map(|c| Self::pack_le_terms(c)).collect();
        let b_terms: Vec<Vec<Term>> = b_limbs.iter().map(|c| Self::pack_le_terms(c)).collect();

        // Allocate quadratic product wires p_{i,j} = a_i * b_j
        let mut prod_wires: Vec<Vec<(usize, u64)>> = Vec::with_capacity(a_limbs.len());
        for i in 0..a_limbs.len() {
            let mut row = Vec::with_capacity(b_limbs.len());
            for j in 0..b_limbs.len() {
                let pv = a_vals[i] * b_vals[j];
                let w = self.witness.len();
                self.witness.push(F::from_u32(pv as u32));
                self.constrain(a_terms[i].clone(), b_terms[j].clone(), vec![(w, F::ONE)]);
                row.push((w, pv));
            }
            prod_wires.push(row);
        }

        let out_total_bits = a_bits.len() + b_bits.len();
        let num_out_limbs = out_total_bits.div_ceil(LIMB_W);
        let mut out_bits = Vec::with_capacity(out_total_bits);
        let mut carry_bits: Vec<Bit> = Vec::new();
        let mut carry_val: u64 = 0;

        for k in 0..num_out_limbs {
            let mut col_sum = carry_val;
            let mut expr: Vec<Term> = Vec::new();
            for (bit_i, &cb) in carry_bits.iter().enumerate() {
                if let Some(t) = cb.term(F::from_u32(1u32 << bit_i)) {
                    expr.push(t);
                }
            }
            for i in 0..a_limbs.len() {
                if k >= i && (k - i) < b_limbs.len() {
                    let j = k - i;
                    let (pw, pv) = prod_wires[i][j];
                    col_sum += pv;
                    expr.push((pw, F::ONE));
                }
            }

            let bits_this_limb = (out_total_bits - k * LIMB_W).min(LIMB_W);
            let mask = (1u64 << bits_this_limb) - 1;
            let lo = col_sum & mask;
            for bit_i in 0..bits_this_limb {
                let b = self.allocate((lo & (1u64 << bit_i)) != 0, true);
                expr.push(b.term(-F::from_u32(1u32 << bit_i)).unwrap());
                out_bits.push(b);
            }
            carry_val = col_sum >> bits_this_limb;
            if k + 1 < num_out_limbs {
                // Max carry fits safely in 18 bits (< 2^18)
                carry_bits = (0..18)
                    .map(|bit_i| self.allocate((carry_val & (1u64 << bit_i)) != 0, true))
                    .collect();
                for (bit_i, &cb) in carry_bits.iter().enumerate() {
                    let shift_coeff = F::from_u32(1u32 << (bits_this_limb + bit_i));
                    expr.push(cb.term(-shift_coeff).unwrap());
                }
            } else {
                // Final limb MUST have zero carry (overflow forbidden!)
                debug_assert_eq!(carry_val, 0);
            }
            self.linear_zero(expr);
        }
        out_bits
    }

    /// Exact multi-precision unsigned addition for arbitrary bit-width (multiple of 16) returning `width` bits
    /// and constraining overflow carry == 0.
    pub fn add_no_overflow(&mut self, a: &[Bit], b: &[Bit]) -> Vec<Bit> {
        let width = a.len();
        assert_eq!(width, b.len());
        assert!(width > 0 && width % 16 == 0);
        let mut carry_bit = Bit::constant(false);
        let mut carry_val = 0u32;
        let mut out = Vec::with_capacity(width);
        for start in (0..width).step_by(16) {
            let mut sum = carry_val;
            let mut expr = Vec::new();
            for bit_i in 0..16 {
                if a[start + bit_i].value {
                    sum += 1 << bit_i;
                }
                if b[start + bit_i].value {
                    sum += 1 << bit_i;
                }
                if let Some(t) = a[start + bit_i].term(F::from_u32(1 << bit_i)) {
                    expr.push(t);
                }
                if let Some(t) = b[start + bit_i].term(F::from_u32(1 << bit_i)) {
                    expr.push(t);
                }
            }
            if let Some(t) = carry_bit.term(F::ONE) {
                expr.push(t);
            }
            for bit_i in 0..16 {
                let ob = self.allocate((sum & (1 << bit_i)) != 0, true);
                expr.push(ob.term(-F::from_u32(1 << bit_i)).unwrap());
                out.push(ob);
            }
            carry_val = sum >> 16;
            if start + 16 < width {
                carry_bit = self.allocate(carry_val != 0, true);
                expr.push(carry_bit.term(-F::from_u32(1 << 16)).unwrap());
            } else {
                // Final block: no overflow bit allowed!
            }
            self.linear_zero(expr);
        }
        out
    }

    /// Enforce `a > b` over exact `width`-bit unsigned integers (`width % 16 == 0`, no overflow).
    pub fn assert_gt_wide(&mut self, a: &[Bit], b: &[Bit]) {
        let width = a.len();
        assert_eq!(width, b.len());
        assert!(width % 16 == 0);
        // Allocate `diff = a - b - 1 >= 0` and enforce `b + diff + 1 == a` without overflow!
        let mut borrow = 1u64; // subtracting 1 as well
        let mut diff_bits = Vec::with_capacity(width);
        for i in 0..width {
            let av = a[i].value as u64;
            let bv = b[i].value as u64;
            let sub = av as i64 - bv as i64 - borrow as i64;
            if sub < 0 {
                diff_bits.push(self.allocate((sub + 2) != 0, true));
                borrow = 1;
            } else {
                diff_bits.push(self.allocate(sub != 0, true));
                borrow = 0;
            }
        }
        let mut one_bits = vec![Bit::constant(false); width];
        one_bits[0] = Bit::constant(true);
        let b_plus_1 = self.add_no_overflow(b, &one_bits);
        let sum = self.add_no_overflow(&b_plus_1, &diff_bits);
        bind_equal_bits(self, &sum, a);
    }

    /// Enforce exact inverse BTC/USD DLC payoff & clamping in KoalaBear R1CS (`shz-margin` bit-exact):
    /// - `clearing_p, settle_p` in `[1, 2^20)`, `qty_usd` in `[1, 2^26)`, all sat amounts in `[0, 2^51)`
    /// - `PnL_long = round_half_even(qty_usd * 10^8 * (settle_p - clearing_p) / (clearing_p * settle_p))`
    /// - `long_payout = clamp(long_margin + PnL_long, 0, long_margin + short_margin)`
    /// - `long_payout + short_payout + fee == long_margin + short_margin`.
    #[allow(clippy::too_many_arguments)]
    pub fn assert_inverse_dlc_payoff(
        &mut self,
        qty_usd: &[Bit],
        clearing_p: &[Bit],
        settle_p: &[Bit],
        long_margin: &[Bit],
        short_margin: &[Bit],
        long_payout: &[Bit],
        short_payout: &[Bit],
        fee: &[Bit],
    ) {
        constrain_bound(self, qty_usd, 26);
        constrain_bound(self, clearing_p, 20);
        constrain_bound(self, settle_p, 20);
        for amt in [long_margin, short_margin, long_payout, short_payout, fee] {
            constrain_bound(self, amt, 51);
        }

        // Require qty_usd >= 1, clearing_p >= 1, settle_p >= 1
        let one_64 = le_bits(&Self::constant_bytes(&1u64.to_le_bytes()));
        self.assert_ge_u64(qty_usd, &one_64, 26);
        self.assert_ge_u64(clearing_p, &one_64, 20);
        self.assert_ge_u64(settle_p, &one_64, 20);

        // Exact collateral conservation: long_payout + short_payout + fee == long_margin + short_margin
        let total_coll = self.add(&[long_margin.to_vec(), short_margin.to_vec()]);
        constrain_bound(self, &total_coll, 51);
        let payout_sum = self.add(&[long_payout.to_vec(), short_payout.to_vec()]);
        constrain_bound(self, &payout_sum, 51);
        let pay_plus_fee = self.add(&[payout_sum, fee.to_vec()]);
        constrain_bound(self, &pay_plus_fee, 51);
        bind_equal_bits(self, &pay_plus_fee, &total_coll);

        // Price direction: is_up = (settle_p >= clearing_p), diff_p = |settle_p - clearing_p|
        let p0_v = Self::bits_u64_val(clearing_p);
        let pt_v = Self::bits_u64_val(settle_p);
        let is_up_v = pt_v >= p0_v;
        let diff_p_v = pt_v.abs_diff(p0_v);
        let is_up = self.allocate(is_up_v, true);
        let diff_p_bytes = self.input_bytes(&diff_p_v.to_le_bytes());
        let diff_p = le_bits(&diff_p_bytes);
        constrain_bound(self, &diff_p, 20);

        // lo_p = is_up ? clearing_p : settle_p; hi_p = is_up ? settle_p : clearing_p; lo_p + diff_p == hi_p
        let mut lo_p = Vec::with_capacity(64);
        let mut hi_p = Vec::with_capacity(64);
        for i in 0..64 {
            lo_p.push(self.choose(is_up, clearing_p[i], settle_p[i]));
            hi_p.push(self.choose(is_up, settle_p[i], clearing_p[i]));
        }
        let lo_plus_diff = self.add(&[lo_p, diff_p.clone()]);
        constrain_bound(self, &lo_plus_diff, 20);
        bind_equal_bits(self, &lo_plus_diff, &hi_p);

        // Exact integer numerator & denominator:
        //   den = clearing_p * settle_p  (40 bits)
        //   num = (qty_usd * 100_000_000) * diff_p  (26 + 27 + 20 = 73 bits)
        let den_40 = self.mul_exact_bits(&clearing_p[..20], &settle_p[..20]);
        let sats_per_btc_bits: Vec<Bit> = (0..27)
            .map(|i| Bit::constant((100_000_000u64 & (1u64 << i)) != 0))
            .collect();
        let q_sats_53 = self.mul_exact_bits(&qty_usd[..26], &sats_per_btc_bits);
        let num_73 = self.mul_exact_bits(&q_sats_53, &diff_p[..20]);

        // Compute exact witness quotient `q_floor` and remainder `rem` of `num / den`
        let q_v = Self::bits_u64_val(qty_usd) as u128;
        let num_v = q_v * 100_000_000u128 * (diff_p_v as u128);
        let den_v = (p0_v as u128) * (pt_v as u128);
        let (q_floor_v, rem_v) = if den_v > 0 {
            (num_v / den_v, num_v % den_v)
        } else {
            (0, 0)
        };
        let q_floor_bytes = self.input_bytes(&(q_floor_v as u64).to_le_bytes());
        let q_floor = le_bits(&q_floor_bytes);
        constrain_bound(self, &q_floor, 51);
        let rem_bytes = self.input_bytes(&(rem_v as u64).to_le_bytes());
        let rem = le_bits(&rem_bytes);
        constrain_bound(self, &rem, 40);

        // Enforce `q_floor * den + rem == num` (exact 96-bit unsigned equality, zero overflow!)
        let q_times_den_91 = self.mul_exact_bits(&q_floor[..51], &den_40);
        let mut qd_96 = q_times_den_91;
        qd_96.resize(96, Bit::constant(false));
        let mut rem_96 = rem[..40].to_vec();
        rem_96.resize(96, Bit::constant(false));
        let mut num_96 = num_73;
        num_96.resize(96, Bit::constant(false));
        let lhs_96 = self.add_no_overflow(&qd_96, &rem_96);
        bind_equal_bits(self, &lhs_96, &num_96);

        // Enforce `den > rem` (48-bit wide)
        let mut den_48 = den_40.clone();
        den_48.resize(48, Bit::constant(false));
        let mut rem_48 = rem[..40].to_vec();
        rem_48.resize(48, Bit::constant(false));
        self.assert_gt_wide(&den_48, &rem_48);

        // Exact round-half-even:
        //   twice_rem = 2 * rem  (48 bits)
        //   round_up = 1 iff (twice_rem > den) || (twice_rem == den && q_floor[0] == 1)
        let mut twice_rem_48 = Vec::with_capacity(48);
        twice_rem_48.push(Bit::constant(false));
        twice_rem_48.extend_from_slice(&rem_48[..47]);

        let twice_rem_v = rem_v.saturating_mul(2);
        let gt_v = twice_rem_v > den_v;
        let eq_v = twice_rem_v == den_v;
        let lt_v = twice_rem_v < den_v;
        let b_gt = self.allocate(gt_v, true);
        let b_eq = self.allocate(eq_v, true);
        let b_lt = self.allocate(lt_v, true);
        // Exactly one of {b_gt, b_eq, b_lt} is 1
        self.linear_zero(terms(&[
            (b_gt, F::ONE),
            (b_eq, F::ONE),
            (b_lt, F::ONE),
            (Bit::constant(true), -F::ONE),
        ]));
        // Prove selected ordering relation unconditionally via muxed `(hi > lo)` or `==`:
        // For `b_gt`: twice_rem >= den + 1; for `b_eq`: twice_rem == den; for `b_lt`: den >= twice_rem + 1.
        // Encode as single exact difference `abs_gap = |twice_rem - den|` (`48`-bit):
        //   if b_gt: den + abs_gap == twice_rem AND abs_gap >= 1
        //   if b_lt: twice_rem + abs_gap == den AND abs_gap >= 1
        //   if b_eq: abs_gap == 0 AND twice_rem == den
        let abs_gap_v = twice_rem_v.abs_diff(den_v);
        let abs_gap_bytes = self.input_bytes(&(abs_gap_v as u64).to_le_bytes());
        let abs_gap_bits = le_bits(&abs_gap_bytes);
        constrain_bound(self, &abs_gap_bits, 48);
        let abs_gap_48 = &abs_gap_bits[..48];

        let mut cmp_lo = Vec::with_capacity(48);
        let mut cmp_hi = Vec::with_capacity(48);
        for i in 0..48 {
            // If b_lt == 1: lo = twice_rem, hi = den; else lo = den, hi = twice_rem
            cmp_lo.push(self.choose(b_lt, twice_rem_48[i], den_48[i]));
            cmp_hi.push(self.choose(b_lt, den_48[i], twice_rem_48[i]));
        }
        let lo_plus_gap = self.add_no_overflow(&cmp_lo, abs_gap_48);
        bind_equal_bits(self, &lo_plus_gap, &cmp_hi);
        // If b_eq == 1 => abs_gap == 0; if b_eq == 0 => abs_gap >= 1
        // Pack abs_gap into two 24-bit field terms to check `abs_gap == 0 <=> b_eq == 1`:
        let gap_lo = Self::pack_le_terms(&abs_gap_48[..24]);
        let gap_hi = Self::pack_le_terms(&abs_gap_48[24..48]);
        // b_eq * gap_lo = 0 and b_eq * gap_hi = 0
        self.constrain(terms(&[(b_eq, F::ONE)]), gap_lo.clone(), vec![]);
        self.constrain(terms(&[(b_eq, F::ONE)]), gap_hi.clone(), vec![]);
        // When b_eq == 0 (i.e. 1 - b_eq == 1), ensure gap_lo + 2^0*gap_hi != 0? Better:
        // witness `non_zero_bit_witness` -> `gap_comb = gap_lo + 16777217 * gap_hi`? Wait: 2^24 * 2^24 > p!
        // Instead use exact `1 - b_eq <= abs_gap` via boolean OR of `abs_gap >= 1`:
        // Allocate `one_minus_eq = 1 - b_eq` as bit, enforce `abs_gap >= one_minus_eq` (48-bit)!
        let not_eq = self.bit_not(b_eq);
        let mut not_eq_64 = vec![Bit::constant(false); 64];
        not_eq_64[0] = not_eq;
        self.assert_ge_u64(&abs_gap_bits, &not_eq_64, 48);

        let eq_and_odd = self.bit_and(b_eq, q_floor[0]);
        // Since b_gt and b_eq are disjoint, round_up = b_gt + eq_and_odd (already in {0,1}!)
        let round_up = self.xor(b_gt, eq_and_odd);
        let mut round_up_64 = vec![Bit::constant(false); 64];
        round_up_64[0] = round_up;
        let q_abs = self.add(&[q_floor, round_up_64]);
        constrain_bound(self, &q_abs, 51);

        // Exact DLC clamping:
        // Case is_up == 1: raw = long_margin + q_abs;
        //   if clamped_hi (raw >= total_coll): long_payout == total_coll
        //   else (raw <= total_coll):          long_payout == raw
        // Case is_up == 0:
        //   if clamped_lo (q_abs >= long_margin): long_payout == 0
        //   else (long_margin >= q_abs):          long_payout + q_abs == long_margin
        let q_abs_v = Self::bits_u64_val(&q_abs);
        let lm_v = Self::bits_u64_val(long_margin);
        let tc_v = Self::bits_u64_val(&total_coll);
        let raw_up = self.add(&[long_margin.to_vec(), q_abs.clone()]);
        constrain_bound(self, &raw_up, 52);

        let clamped_hi_v = is_up_v && (lm_v + q_abs_v >= tc_v);
        let clamped_lo_v = !is_up_v && (q_abs_v >= lm_v);
        let clamped_hi = self.allocate(clamped_hi_v, true);
        let clamped_lo = self.allocate(clamped_lo_v, true);

        // Verify up-branch (selected when is_up == 1)
        let mut up_expected = Vec::with_capacity(64);
        for i in 0..64 {
            up_expected.push(self.choose(clamped_hi, total_coll[i], raw_up[i]));
        }
        // Verify down-branch (selected when is_up == 0):
        // down_diff = clamped_lo ? 0 : (long_margin - q_abs)
        let down_expected_v = if !is_up_v && lm_v > q_abs_v {
            lm_v - q_abs_v
        } else {
            0
        };
        let down_exp_bytes = self.input_bytes(&down_expected_v.to_le_bytes());
        let down_expected = le_bits(&down_exp_bytes);
        constrain_bound(self, &down_expected, 51);

        // Enforce long_payout == (is_up ? up_expected : down_expected)
        for i in 0..64 {
            let exp_bit = self.choose(is_up, up_expected[i], down_expected[i]);
            self.equal(long_payout[i], exp_bit);
        }

        // Enforce clamp threshold inequalities unconditionally via muxed slack:
        // 1. Up branch (`is_up == 1`):
        //    if clamped_hi == 1 -> raw_up >= total_coll; if clamped_hi == 0 -> total_coll >= raw_up
        //    When is_up == 0, compare 0 >= 0 (trivially satisfied).
        let mut up_lhs = Vec::with_capacity(64);
        let mut up_rhs = Vec::with_capacity(64);
        for i in 0..64 {
            let a_i = self.choose(clamped_hi, raw_up[i], total_coll[i]);
            let b_i = self.choose(clamped_hi, total_coll[i], raw_up[i]);
            up_lhs.push(self.bit_and(is_up, a_i));
            up_rhs.push(self.bit_and(is_up, b_i));
        }
        // Up branch uses 52-bit width (since raw_up = long_margin + q_abs < 2^52)
        let up_lhs_v = Self::bits_u64_val(&up_lhs);
        let up_rhs_v = Self::bits_u64_val(&up_rhs);
        let up_slack_bytes = self.input_bytes(&up_lhs_v.wrapping_sub(up_rhs_v).to_le_bytes());
        let up_slack = le_bits(&up_slack_bytes);
        constrain_bound(self, &up_slack, 52);
        let up_check = self.add(&[up_rhs, up_slack]);
        constrain_bound(self, &up_check, 52);
        bind_equal_bits(self, &up_check, &up_lhs);

        // 2. Down branch (`not_up == 1`):
        //    if clamped_lo == 1 -> q_abs >= long_margin AND down_expected == 0
        //    if clamped_lo == 0 -> down_expected + q_abs == long_margin (implies long_margin >= q_abs!)
        let not_up = self.bit_not(is_up);
        let down_and_clamped = self.bit_and(not_up, clamped_lo);
        let not_clamped_lo = self.bit_not(clamped_lo);
        let down_and_unclamped = self.bit_and(not_up, not_clamped_lo);

        // If down_and_clamped: down_expected == 0 AND q_abs >= long_margin
        let mut dc_lhs = Vec::with_capacity(64);
        let mut dc_rhs = Vec::with_capacity(64);
        for i in 0..64 {
            let zero_chk = self.bit_and(down_and_clamped, down_expected[i]);
            self.equal(zero_chk, Bit::constant(false));
            dc_lhs.push(self.bit_and(down_and_clamped, q_abs[i]));
            dc_rhs.push(self.bit_and(down_and_clamped, long_margin[i]));
        }
        self.assert_ge_u64(&dc_lhs, &dc_rhs, 51);

        // If down_and_unclamped: down_expected + q_abs == long_margin
        let down_sum = self.add(&[down_expected, q_abs]);
        constrain_bound(self, &down_sum, 52);
        for i in 0..64 {
            let lhs_m = self.bit_and(down_and_unclamped, down_sum[i]);
            let rhs_m = self.bit_and(down_and_unclamped, long_margin[i]);
            self.equal(lhs_m, rhs_m);
        }
    }

    pub fn constant_equal(&mut self, actual: &[Byte], expected: &[u8]) {
        assert_eq!(actual.len(), expected.len());
        for (a, b) in actual.iter().zip(Self::constant_bytes(expected)) {
            for i in 0..8 {
                self.equal(a[i], b[i]);
            }
        }
    }

    fn xor(&mut self, a: Bit, b: Bit) -> Bit {
        if a.wire.is_none() && !a.value {
            return b;
        }
        if b.wire.is_none() && !b.value {
            return a;
        }
        if a.wire.is_none() && b.wire.is_none() {
            return Bit::constant(a.value ^ b.value);
        }
        let out = self.allocate(a.value ^ b.value, false);
        // 2ab = a + b - out. Boolean inputs determine a Boolean output.
        self.constrain(
            terms(&[(a, F::TWO)]),
            terms(&[(b, F::ONE)]),
            terms(&[(a, F::ONE), (b, F::ONE), (out, -F::ONE)]),
        );
        out
    }

    fn choose(&mut self, a: Bit, b: Bit, c: Bit) -> Bit {
        if a.wire.is_none() {
            return if a.value { b } else { c };
        }
        let out = self.allocate(if a.value { b.value } else { c.value }, false);
        self.constrain(
            terms(&[(a, F::ONE)]),
            terms(&[(b, F::ONE), (c, -F::ONE)]),
            terms(&[(out, F::ONE), (c, -F::ONE)]),
        );
        out
    }

    fn majority(&mut self, a: Bit, b: Bit, c: Bit) -> Bit {
        let ab_xor = self.xor(a, b);
        let out = self.allocate(
            (a.value & b.value) | (a.value & c.value) | (b.value & c.value),
            false,
        );
        let half = F::TWO.inverse();
        self.constrain(
            terms(&[(c, F::ONE)]),
            terms(&[(ab_xor, F::ONE)]),
            terms(&[(out, F::ONE), (a, -half), (b, -half), (ab_xor, half)]),
        );
        out
    }

    /// Integer sum modulo 2^width. Every input/output is Boolean. A column has
    /// at most five 16-bit addends and a three-bit carry, so either side is
    /// strictly below 2^20. Equality in KoalaBear therefore means equality in Z.
    pub fn add(&mut self, inputs: &[Vec<Bit>]) -> Vec<Bit> {
        assert!((2..=5).contains(&inputs.len()));
        let width = inputs[0].len();
        assert!(width > 0 && width % 16 == 0 && inputs.iter().all(|x| x.len() == width));
        let carry_width = (usize::BITS - (inputs.len() - 1).leading_zeros()) as usize;
        let mut carry: Vec<Bit> = vec![];
        let mut carry_value = 0u32;
        let mut output = Vec::with_capacity(width);
        for start in (0..width).step_by(16) {
            let mut sum = carry_value;
            let mut expression = Vec::new();
            for input in inputs {
                for bit in 0..16 {
                    if input[start + bit].value {
                        sum += 1 << bit;
                    }
                    if let Some(term) = input[start + bit].term(F::from_u32(1 << bit)) {
                        expression.push(term);
                    }
                }
            }
            for (bit, value) in carry.iter().enumerate() {
                if let Some(term) = value.term(F::from_u32(1 << bit)) {
                    expression.push(term);
                }
            }
            for bit in 0..16 {
                let out = self.allocate(sum & (1 << bit) != 0, true);
                expression.push(out.term(-F::from_u32(1 << bit)).unwrap());
                output.push(out);
            }
            carry_value = sum >> 16;
            carry = (0..carry_width)
                .map(|bit| self.allocate(carry_value & (1 << bit) != 0, true))
                .collect();
            for (bit, value) in carry.iter().enumerate() {
                expression.push(value.term(-F::from_u32(1 << (16 + bit))).unwrap());
            }
            self.linear_zero(expression);
        }
        output
    }

    fn word_sum(&mut self, inputs: &[Word]) -> Word {
        self.add(&inputs.iter().map(|x| x.to_vec()).collect::<Vec<_>>())
            .try_into()
            .unwrap()
    }

    fn sigma(&mut self, a: Word, x: usize, y: usize, z: usize, shift: bool) -> Word {
        std::array::from_fn(|i| {
            let first = self.xor(a[(i + x) % 32], a[(i + y) % 32]);
            let last = if shift && i + z >= 32 {
                Bit::constant(false)
            } else {
                a[(i + z) % 32]
            };
            self.xor(first, last)
        })
    }

    pub fn sha256(&mut self, message: &[Byte]) -> Vec<Byte> {
        const INITIAL: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        self.sha256_from_midstate(INITIAL, 0, message)
    }

    /// SHA-256 continuing from a precomputed 64-byte-aligned `midstate` (after `prefix_bytes` bytes).
    pub fn sha256_from_midstate(
        &mut self,
        midstate: [u32; 8],
        prefix_bytes: u64,
        message: &[Byte],
    ) -> Vec<Byte> {
        assert_eq!(
            prefix_bytes % 64,
            0,
            "midstate prefix must be 64-byte aligned"
        );
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let word = |n: u32| std::array::from_fn(|i| Bit::constant(n & (1 << i) != 0));
        let mut state: [Word; 8] = midstate.map(word);
        let mut padded = message.to_vec();
        padded.extend(Self::constant_bytes(&[0x80]));
        while padded.len() % 64 != 56 {
            padded.extend(Self::constant_bytes(&[0]));
        }
        padded.extend(Self::constant_bytes(
            &((prefix_bytes + message.len() as u64) * 8).to_be_bytes(),
        ));
        for block in padded.chunks_exact(64) {
            let mut schedule = Vec::<Word>::with_capacity(64);
            for bytes in block.chunks_exact(4) {
                schedule.push(std::array::from_fn(|i| bytes[3 - i / 8][i % 8]));
            }
            for i in 16..64 {
                let s0 = self.sigma(schedule[i - 15], 7, 18, 3, true);
                let s1 = self.sigma(schedule[i - 2], 17, 19, 10, true);
                schedule.push(self.word_sum(&[schedule[i - 16], s0, schedule[i - 7], s1]));
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
            for i in 0..64 {
                let big_e = self.sigma(e, 6, 11, 25, false);
                let ch = std::array::from_fn(|j| self.choose(e[j], f[j], g[j]));
                let t1 = self.word_sum(&[h, big_e, ch, word(K[i]), schedule[i]]);
                let big_a = self.sigma(a, 2, 13, 22, false);
                let maj = std::array::from_fn(|j| self.majority(a[j], b[j], c[j]));
                let t2 = self.word_sum(&[big_a, maj]);
                h = g;
                g = f;
                f = e;
                e = self.word_sum(&[d, t1]);
                d = c;
                c = b;
                b = a;
                a = self.word_sum(&[t1, t2]);
            }
            for (previous, next) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *previous = self.word_sum(&[*previous, next]);
            }
        }
        state
            .into_iter()
            .flat_map(|word| (0..4).map(move |i| std::array::from_fn(|j| word[(3 - i) * 8 + j])))
            .collect()
    }

    pub(crate) fn const_col() -> usize {
        CONST
    }

    pub(crate) fn public_col(public_index: usize) -> usize {
        CONST - 1 - public_index
    }

    pub(crate) fn num_constraints(&self) -> usize {
        self.constraints
    }

    pub(crate) fn alloc_field_wire(&mut self, value: F) -> usize {
        let idx = self.witness.len();
        self.witness.push(value);
        idx
    }

    pub(crate) fn push_public_field(&mut self, value: F) -> usize {
        let idx = self.public.len();
        self.public.push(value);
        idx
    }

    pub(crate) fn constrain_raw(&mut self, a: Vec<Term>, b: Vec<Term>, c: Vec<Term>) {
        self.constrain(a, b, c);
    }

    pub(crate) fn linear_zero_raw(&mut self, expr: Vec<Term>) {
        self.linear_zero(expr);
    }

    pub(crate) fn set_route_linear_to_c(&mut self, enable: bool) {
        self.route_linear_to_c = enable;
    }

    pub(crate) fn is_route_linear_to_c(&self) -> bool {
        self.route_linear_to_c
    }

    pub(crate) fn nnz_counts(&self) -> (usize, usize, usize) {
        (self.a.len(), self.b.len(), self.c.len())
    }

    pub(crate) fn allocate_bit(&mut self, value: bool, boolean: bool) -> Bit {
        self.allocate(value, boolean)
    }

    pub(crate) fn bit_from_wire(wire: usize, value: bool) -> Bit {
        Bit {
            wire: Some(wire),
            value,
        }
    }

    pub fn finish(self) -> (R1csShape<F>, R1csWitness<F>, Vec<F>) {
        let num_vars = self.witness.len();
        let num_io = self.public.len();
        let matrix = |mut entries: Vec<SparseMatEntry<F>>| {
            for entry in &mut entries {
                if entry.col == CONST {
                    entry.col = num_vars;
                } else if entry.col >= CONST - num_io {
                    entry.col = num_vars + (CONST - entry.col);
                }
            }
            SparseMatrix {
                num_rows: self.constraints,
                num_cols: num_vars + num_io + 1,
                entries,
            }
        };
        (
            R1csShape {
                num_cons: self.constraints,
                num_vars,
                num_io,
                a: matrix(self.a),
                b: matrix(self.b),
                c: matrix(self.c),
            },
            R1csWitness { w: self.witness },
            self.public,
        )
    }
}

pub fn byte_values(bytes: &[Byte]) -> Vec<u8> {
    bytes
        .iter()
        .map(|bits| {
            bits.iter()
                .enumerate()
                .map(|(i, b)| (b.value as u8) << i)
                .sum()
        })
        .collect()
}

pub fn le_bits(bytes: &[Byte]) -> Vec<Bit> {
    bytes.iter().flatten().copied().collect()
}

pub fn constrain_bound(builder: &mut Builder, bits: &[Bit], width: usize) {
    for bit in &bits[width..] {
        builder.equal(*bit, Bit::constant(false));
    }
}

pub fn bind_equal_bits(builder: &mut Builder, a: &[Bit], b: &[Bit]) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter().zip(b) {
        builder.equal(*a, *b);
    }
}

/// Public bytes, in order: journal[276], its SHA-256[32], initial chain[32],
/// final chain[32], signed-row SHA-256[32] for each row in order. Integers retain
/// their native LE bytes. This unrolls the Nova v2 relation from its initial
/// state for 1..32 rows; authorization and journal construction remain the
/// same external native-verification boundary as the existing Nova relation.
pub fn nova_initial_batch(
    journal: &[u8; 276],
    transcripts: &[[u8; 600]],
    journal_sha: &[u8; 32],
    initial_chain: &[u8; 32],
    final_chain: &[u8; 32],
    transcript_shas: &[[u8; 32]],
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, Vec<usize>) {
    use sha2::{Digest, Sha256};
    assert!((1..=32).contains(&transcripts.len()));
    assert_eq!(transcripts.len(), transcript_shas.len());
    let mut builder = Builder::default();
    let journal_bits = builder.input_bytes(journal);
    let rows: Vec<_> = transcripts
        .iter()
        .map(|row| builder.input_bytes(row))
        .collect();
    builder.bind_public_bytes(&journal_bits, journal);
    builder.constant_equal(&journal_bits[..8], b"LNMJNL01");
    builder.constant_equal(&journal_bits[88..92], &(rows.len() as u32).to_le_bytes());
    for row in &rows {
        builder.constant_equal(
            &row[..46],
            b"UTXORef/LNMarkets/Nova/validated-signed-row/v1",
        );
    }

    let journal_digest = builder.sha256(&journal_bits);
    builder.bind_public_bytes(&journal_digest, journal_sha);
    let row_digests: Vec<_> = rows.iter().map(|row| builder.sha256(row)).collect();

    let tag = |label: &str| {
        let digest = Sha256::digest(format!(
            "UTXORef/LNMarkets/bitcoin-regtest/lnmarkets/v1/{label}"
        ));
        let mut prefix = Builder::constant_bytes(&digest);
        prefix.extend(Builder::constant_bytes(&digest));
        prefix
    };
    let mut init_preimage = tag("nova-v2-transcript-chain-init");
    init_preimage.extend_from_slice(&journal_digest);
    init_preimage.extend_from_slice(&journal_bits[40..48]);
    let init_digest = builder.sha256(&init_preimage);
    builder.bind_public_bytes(&init_digest, initial_chain);

    let mut chain = init_digest;
    let mut chain_wires = Vec::new();
    for (row, row_digest) in rows.iter().zip(&row_digests) {
        let mut step_preimage = tag("nova-v2-transcript-chain-step");
        step_preimage.extend_from_slice(&chain);
        step_preimage.extend_from_slice(row_digest);
        step_preimage.extend_from_slice(&row[564..596]);
        step_preimage.extend_from_slice(&row[596..600]);
        step_preimage.extend_from_slice(&row[496..500]);
        step_preimage.extend_from_slice(&row[532..564]);
        chain = builder.sha256(&step_preimage);
        chain_wires.push(chain[0][0].wire.expect("SHA-256 output is constrained"));
    }
    builder.bind_public_bytes(&chain, final_chain);
    for (row_digest, expected) in row_digests.iter().zip(transcript_shas) {
        builder.bind_public_bytes(row_digest, expected);
    }

    let mut totals: [Vec<Bit>; 3] = std::array::from_fn(|_| Vec::new());
    for (index, row) in rows.iter().enumerate() {
        let amounts: Vec<_> = [532, 540, 548, 556]
            .into_iter()
            .map(|offset| le_bits(&row[offset..offset + 8]))
            .collect();
        for amount in &amounts {
            constrain_bound(&mut builder, amount, 51);
        }
        let payout = builder.add(&amounts[..3]);
        constrain_bound(&mut builder, &payout, 51);
        let collateral = builder.add(&[payout.clone(), amounts[3].clone()]);
        constrain_bound(&mut builder, &collateral, 51);
        let row_totals = [collateral, payout, amounts[3].clone()];
        if index == 0 {
            // The first cumulative values equal this row's already bounded
            // 51-bit amounts, since the initial totals are zero.
            totals = row_totals;
        } else {
            for (total, amount) in totals.iter_mut().zip(row_totals) {
                *total = builder.add(&[total.clone(), amount]);
                constrain_bound(&mut builder, total, 56);
            }
        }
    }
    for (computed, offset) in totals.iter().zip([252, 260, 268]) {
        let final_sum = le_bits(&journal_bits[offset..offset + 8]);
        constrain_bound(&mut builder, &final_sum, 56);
        bind_equal_bits(&mut builder, computed, &final_sum);
    }
    let (shape, witness, public) = builder.finish();
    (shape, witness, public, chain_wires)
}

fn nova_tag(label: &str) -> Vec<Byte> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!(
        "UTXORef/LNMarkets/bitcoin-regtest/lnmarkets/v1/{label}"
    ));
    let mut prefix = Builder::constant_bytes(&digest);
    prefix.extend(Builder::constant_bytes(&digest));
    prefix
}

/// Pure journal-anchor R1CS (`~220k` constraints <= `2^18`): binds the `276B` `LNMJNL01` journal
/// to its SHA-256 digest, initial transcript chain digest, row count, and 56-bit-bounded totals.
///
/// Public inputs (`368` field elements):
/// `[journal(276), journal_sha(32), initial_chain(32), total_rows_le(4), totals_le(24)]`.
pub fn nova_journal_anchor(
    journal: &[u8; 276],
    journal_sha: &[u8; 32],
    initial_chain: &[u8; 32],
    total_rows: u32,
    expected_totals: [u64; 3],
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>) {
    let mut builder = Builder::default();
    let journal_bits = builder.input_bytes(journal);
    builder.bind_public_bytes(&journal_bits, journal);
    builder.constant_equal(&journal_bits[..8], b"LNMJNL01");

    let journal_digest = builder.sha256(&journal_bits);
    builder.bind_public_bytes(&journal_digest, journal_sha);

    let mut init_preimage = nova_tag("nova-v2-transcript-chain-init");
    init_preimage.extend_from_slice(&journal_digest);
    init_preimage.extend_from_slice(&journal_bits[40..48]);
    let init_digest = builder.sha256(&init_preimage);
    builder.bind_public_bytes(&init_digest, initial_chain);

    let total_rows_bytes = total_rows.to_le_bytes();
    builder.bind_public_bytes(&journal_bits[88..92], &total_rows_bytes);

    for (expected, offset) in expected_totals.iter().zip([252usize, 260, 268]) {
        let field_bytes = &journal_bits[offset..offset + 8];
        let bits = le_bits(field_bytes);
        constrain_bound(&mut builder, &bits, 56);
        builder.bind_public_bytes(field_bytes, &expected.to_le_bytes());
    }
    builder.finish()
}

/// Uniform `k`-row shard R1CS (`k * ~442.7k` constraints): verifies `k` validated 600B transcripts,
/// advances the SHA-256 transcript chain `start_chain -> end_chain`, checks 51-bit per-row
/// conservation, and advances 56-bit-bounded cumulative `(collateral, payout, fee)` totals
/// `start_totals -> end_totals`.
///
/// Every shard with the same `k = transcripts.len()` shares the EXACT same R1CS shape and SPARK VK.
/// Public inputs (`112 + 32*k` field elements):
/// `[start_chain(32), end_chain(32), start_totals_le(24), end_totals_le(24), transcript_shas(32*k)]`.
pub fn nova_shard_rows(
    transcripts: &[[u8; 600]],
    start_chain: &[u8; 32],
    end_chain: &[u8; 32],
    start_totals: [u64; 3],
    end_totals: [u64; 3],
    transcript_shas: &[[u8; 32]],
) -> (R1csShape<F>, R1csWitness<F>, Vec<F>, Vec<usize>) {
    assert!(!transcripts.is_empty());
    assert_eq!(transcripts.len(), transcript_shas.len());

    let mut builder = Builder::default();
    let start_chain_bytes = builder.input_bytes(start_chain);
    builder.bind_public_bytes(&start_chain_bytes, start_chain);

    let rows: Vec<_> = transcripts
        .iter()
        .map(|row| builder.input_bytes(row))
        .collect();
    for row in &rows {
        builder.constant_equal(
            &row[..46],
            b"UTXORef/LNMarkets/Nova/validated-signed-row/v1",
        );
    }
    let row_digests: Vec<_> = rows.iter().map(|row| builder.sha256(row)).collect();

    let mut chain = start_chain_bytes;
    let mut chain_wires = Vec::with_capacity(rows.len());
    for (row, row_digest) in rows.iter().zip(&row_digests) {
        let mut step_preimage = nova_tag("nova-v2-transcript-chain-step");
        step_preimage.extend_from_slice(&chain);
        step_preimage.extend_from_slice(row_digest);
        step_preimage.extend_from_slice(&row[564..596]);
        step_preimage.extend_from_slice(&row[596..600]);
        step_preimage.extend_from_slice(&row[496..500]);
        step_preimage.extend_from_slice(&row[532..564]);
        chain = builder.sha256(&step_preimage);
        chain_wires.push(chain[0][0].wire.expect("SHA-256 output is constrained"));
    }
    builder.bind_public_bytes(&chain, end_chain);

    let mut totals: [Vec<Bit>; 3] = std::array::from_fn(|i| {
        let b = builder.input_bytes(&start_totals[i].to_le_bytes());
        builder.bind_public_bytes(&b, &start_totals[i].to_le_bytes());
        let bits = le_bits(&b);
        constrain_bound(&mut builder, &bits, 56);
        bits
    });

    for row in &rows {
        let amounts: Vec<_> = [532, 540, 548, 556]
            .into_iter()
            .map(|offset| le_bits(&row[offset..offset + 8]))
            .collect();
        for amount in &amounts {
            constrain_bound(&mut builder, amount, 51);
        }
        let payout = builder.add(&amounts[..3]);
        constrain_bound(&mut builder, &payout, 51);
        let collateral = builder.add(&[payout.clone(), amounts[3].clone()]);
        constrain_bound(&mut builder, &collateral, 51);
        let row_totals = [collateral, payout, amounts[3].clone()];
        for (total, amount) in totals.iter_mut().zip(row_totals) {
            *total = builder.add(&[total.clone(), amount]);
            constrain_bound(&mut builder, total, 56);
        }
    }

    for (computed, expected) in totals.iter().zip(end_totals.iter()) {
        let exp_bytes = builder.input_bytes(&expected.to_le_bytes());
        builder.bind_public_bytes(&exp_bytes, &expected.to_le_bytes());
        let exp_bits = le_bits(&exp_bytes);
        constrain_bound(&mut builder, &exp_bits, 56);
        bind_equal_bits(&mut builder, computed, &exp_bits);
    }

    for (row_digest, expected) in row_digests.iter().zip(transcript_shas) {
        builder.bind_public_bytes(row_digest, expected);
    }

    let (shape, witness, public) = builder.finish();
    (shape, witness, public, chain_wires)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use spartan_whir::validate_satisfaction;

    #[test]
    fn boolean_gates_match_truth_tables_and_reject_changed_outputs() {
        for a in [false, true] {
            for b in [false, true] {
                for c in [false, true] {
                    let mut builder = Builder::default();
                    let av = builder.allocate(a, true);
                    let bv = builder.allocate(b, true);
                    let cv = builder.allocate(c, true);
                    let xor = builder.xor(av, bv);
                    let choose = builder.choose(av, bv, cv);
                    let maj = builder.majority(av, bv, cv);
                    assert_eq!(xor.value, a ^ b);
                    assert_eq!(choose.value, if a { b } else { c });
                    assert_eq!(maj.value, (a as u8 + b as u8 + c as u8) >= 2);
                    let (shape, witness, public) = builder.finish();
                    validate_satisfaction(&shape, &witness, &public).unwrap();
                    for output in [xor, choose, maj] {
                        let mut wrong = witness.clone();
                        wrong.w[output.wire.unwrap()] += F::ONE;
                        assert!(validate_satisfaction(&shape, &wrong, &public).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn sha256_matches_standard_hash_across_padding_boundaries() {
        for size in [0, 3, 55, 56, 64, 600] {
            let bytes: Vec<_> = (0..size).map(|i| ((i * 37 + 11) & 255) as u8).collect();
            let mut builder = Builder::default();
            let input = builder.input_bytes(&bytes);
            let digest = builder.sha256(&input);
            let expected = Sha256::digest(&bytes);
            assert_eq!(byte_values(&digest), &expected[..]);
            builder.bind_public_bytes(&digest, &expected);
            let (shape, witness, mut public) = builder.finish();
            validate_satisfaction(&shape, &witness, &public).unwrap();
            public[0] += F::ONE;
            assert!(validate_satisfaction(&shape, &witness, &public).is_err());
        }
    }

    #[test]
    fn integer_addition_carries_and_bounds_are_enforced() {
        for values in [
            [u64::MAX, 1, 3],
            [(1 << 51) - 1, 0, 0],
            [(1 << 51) - 1, 1, 0],
            [65535, 65535, 65535],
        ] {
            let mut builder = Builder::default();
            let inputs: Vec<_> = values
                .iter()
                .map(|v| le_bits(&builder.input_bytes(&v.to_le_bytes())))
                .collect();
            let sum = builder.add(&inputs);
            let actual: u64 = sum
                .iter()
                .enumerate()
                .map(|(i, b)| (b.value as u64) << i)
                .sum();
            assert_eq!(actual, values.iter().fold(0u64, |a, b| a.wrapping_add(*b)));
            constrain_bound(&mut builder, &sum, 51);
            let (shape, witness, public) = builder.finish();
            assert_eq!(
                validate_satisfaction(&shape, &witness, &public).is_ok(),
                actual < (1 << 51)
            );
        }
    }
}
