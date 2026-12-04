//! Interactive algebra of Arc Construction 6.3. The caller supplies the verifier's challenges,
//! its authenticated domain samples and the prover's announced out-of-domain answers and fills.
//! A noninteractive argument requires Arc's oracle compiler and an authenticated terminal relation.
use ark_ff::Field;

/// Definition 3.8, evaluated at a point using the rationally corrected input values.
pub fn combine<F: Field>(
    degree: usize,
    challenge: F,
    point: F,
    inputs: &[(usize, F)],
) -> Result<F, &'static str> {
    if inputs.is_empty() || inputs.iter().any(|&(d, _)| d > degree) || degree == usize::MAX {
        return Err("invalid Arc combine degrees");
    }
    let r_x = challenge * point;
    let divisor = (F::ONE - r_x).inverse();
    let mut r_i = challenge;
    let mut output = F::ZERO;
    for &(input_degree, value) in inputs {
        let len = (degree - input_degree + 1) as u64;
        let shift = match divisor {
            Some(inv) => (F::ONE - r_x.pow([len])) * inv,
            None => F::from(len),
        };
        output += r_i * value * shift;
        r_i *= challenge;
    }
    Ok(output)
}

pub struct Reduction<F> {
    samples: Vec<(F, F)>,
    fills: Vec<(F, F)>,
    inverse_lagrange_weights: Vec<F>,
    degree: usize,
}

impl<F: Field> Reduction<F> {
    /// `in_domain` stores (challenge, virtual combination answer, announced quotient fill).
    /// Duplicate challenges are represented once; contradictory answers or fills are rejected.
    pub fn new(
        degree: usize,
        out_of_domain: &[(F, F)],
        in_domain: &[(F, F, F)],
    ) -> Result<Self, &'static str> {
        if out_of_domain.is_empty() || in_domain.is_empty() {
            return Err("Arc requires both challenge kinds");
        }
        let mut samples = Vec::new();
        let mut fills = Vec::new();
        for &(point, value) in out_of_domain {
            insert(&mut samples, point, value)?;
        }
        for &(point, value, fill) in in_domain {
            if out_of_domain.iter().any(|(ood, _)| *ood == point) {
                return Err("Arc challenge appears in both domains");
            }
            insert(&mut samples, point, value)?;
            insert(&mut fills, point, fill)?;
        }
        let degree = degree
            .checked_sub(samples.len())
            .ok_or("Arc quotient degree underflow")?;
        let inverse_lagrange_weights = samples
            .iter()
            .map(|&(x, _)| {
                samples
                    .iter()
                    .filter(|&&(other, _)| other != x)
                    .map(|&(other, _)| x - other)
                    .product::<F>()
                    .inverse()
                    .unwrap()
            })
            .collect();
        Ok(Self {
            samples,
            fills,
            inverse_lagrange_weights,
            degree,
        })
    }

    pub fn degree(&self) -> usize {
        self.degree
    }

    /// Evaluate the reduced rational constraint on an authenticated value of the new oracle.
    pub fn quotient(&self, point: F, committed: F) -> Result<F, &'static str> {
        if let Some(&(_, value)) = self.fills.iter().find(|(x, _)| *x == point) {
            return Ok(value);
        }
        let z: F = self.samples.iter().map(|&(x, _)| point - x).product();
        let inv_z = z
            .inverse()
            .ok_or("Arc quotient is restricted to the evaluation domain")?;
        let mut result = committed * inv_z;
        for (&(x, y), &weight) in self.samples.iter().zip(&self.inverse_lagrange_weights) {
            result -= y * weight * (point - x).inverse().unwrap();
        }
        Ok(result)
    }
}

fn insert<F: Field>(values: &mut Vec<(F, F)>, x: F, value: F) -> Result<(), &'static str> {
    match values.iter().find(|&&(key, _)| key == x) {
        Some(&(_, previous)) if previous != value => Err("inconsistent duplicate Arc sample"),
        Some(_) => Ok(()),
        None => {
            values.push((x, value));
            Ok(())
        }
    }
}

/// The first polynomial message of Construction 7.5 for two children, interpolated on
/// H = {0,1}. `relation_at` evaluates the actual bundled polynomial at the affine
/// interpolation of both child assignments, including their row-challenge coordinates.
/// This produces q such that P(z(X)) = (1-X)e0 + Xe1 + X(X-1)q(X).
pub fn two_child_relation_quotient<F: Field>(
    degree: usize,
    errors: [F; 2],
    relation_at: impl Fn(F) -> F,
) -> Result<Vec<F>, &'static str> {
    if relation_at(F::ZERO) != errors[0] || relation_at(F::ONE) != errors[1] {
        return Err("Arc relation values differ from their child claims");
    }
    let mut coefficients = vec![F::ZERO; degree.saturating_sub(1)];
    for k in 2..=degree {
        let x = F::from(k as u64);
        let mut denominator = x * (x - F::ONE);
        let mut basis = vec![F::ONE];
        for i in (2..=degree).filter(|&i| i != k) {
            let a = F::from(i as u64);
            denominator *= x - a;
            basis.push(F::ZERO);
            for j in (1..basis.len()).rev() {
                basis[j] = basis[j - 1] - a * basis[j];
            }
            basis[0] *= -a;
        }
        let inv = denominator
            .inverse()
            .ok_or("Arc interpolation points collide in this field")?;
        let scale = (relation_at(x) - ((F::ONE - x) * errors[0] + x * errors[1])) * inv;
        for (sum, basis) in coefficients.iter_mut().zip(basis) {
            *sum += scale * basis;
        }
    }
    Ok(coefficients)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;
    use ark_ff::AdditiveGroup;

    #[test]
    fn combines_shifted_degrees_and_handles_the_unit_ratio() {
        let r = Fr::from(5);
        let x = r.inverse().unwrap();
        let a = Fr::from(2) + x;
        let b = x.square() + Fr::from(3);
        let result = combine(3, r, x, &[(1, a), (2, b)]).unwrap();
        assert_eq!(result, r * a * Fr::from(3) + r.square() * b * Fr::from(2));
    }

    #[test]
    fn produces_the_exact_quotient_including_the_sample_hole() {
        let a = Fr::from(2);
        let b = Fr::from(7);
        let remainder = |x: Fr| x + Fr::from(10);
        let q = |x: Fr| x.square() + Fr::from(19);
        let p = |x: Fr| (x - a) * (x - b) * q(x) + remainder(x);
        let samples = [(a, p(a), q(a)), (a, p(a), q(a))];
        let reduction = Reduction::new(4, &[(b, p(b))], &samples).unwrap();
        assert_eq!(reduction.degree(), 2);
        for x in [a, Fr::from(4), Fr::from(17)] {
            assert_eq!(reduction.quotient(x, p(x)), Ok(q(x)));
        }
        assert!(reduction.quotient(b, p(b)).is_err());
        assert!(Reduction::new(
            4,
            &[(b, p(b))],
            &[(a, p(a), q(a)), (a, p(a), q(a) + Fr::from(1))]
        )
        .is_err());
    }

    #[test]
    fn interpolates_the_bundled_r1cs_relation_quotient() {
        let p = |x: Fr| {
            let a = x + Fr::from(2);
            let b = Fr::from(5) - x;
            let c = Fr::from(7) + x;
            (Fr::ONE - x) * (a * b - c) + x * (b * c - a)
        };
        let errors = [p(Fr::ZERO), p(Fr::ONE)];
        let coefficients = two_child_relation_quotient(3, errors, p).unwrap();
        for x in [Fr::from(17), Fr::from(29)] {
            let q = coefficients[0] + x * coefficients[1];
            assert_eq!(
                p(x),
                (Fr::ONE - x) * errors[0] + x * errors[1] + x * (x - Fr::ONE) * q
            );
        }
        assert!(two_child_relation_quotient(3, [Fr::ZERO; 2], p).is_err());
    }
}
