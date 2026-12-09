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
    fn constant(value: bool) -> Self {
        Self { wire: None, value }
    }
    fn term(self, coefficient: F) -> Option<Term> {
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
}

fn terms(bits: &[(Bit, F)]) -> Vec<Term> {
    bits.iter()
        .filter_map(|&(bit, coefficient)| bit.term(coefficient))
        .collect()
}

impl Builder {
    fn constrain(&mut self, a: Vec<Term>, b: Vec<Term>, c: Vec<Term>) {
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
        self.constrain(expression, vec![(CONST, F::ONE)], vec![]);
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
        let mut state: [Word; 8] = INITIAL.map(word);
        let mut padded = message.to_vec();
        padded.extend(Self::constant_bytes(&[0x80]));
        while padded.len() % 64 != 56 {
            padded.extend(Self::constant_bytes(&[0]));
        }
        padded.extend(Self::constant_bytes(
            &((message.len() as u64) * 8).to_be_bytes(),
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
