//! A FORS-like stateless forest retained to measure the loss of security as exposure grows.
use zeroize::Zeroizing;

use crate::{
    Error, Hash, Result, Work, append_path, bit_digit, merkle_levels, node, prefix, recover_path,
};

const VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForestParameters {
    width: u8,
    height: u8,
    trees: u8,
}

impl ForestParameters {
    pub fn new(width: u8, height: u8, trees: u8) -> Result<Self> {
        if !matches!(width, 16 | 24 | 32)
            || !(2..=12).contains(&height)
            || !(2..=16).contains(&trees)
        {
            return Err(Error::Parameters);
        }
        Ok(Self {
            width,
            height,
            trees,
        })
    }

    fn width(self) -> usize {
        usize::from(self.width)
    }

    fn encoding(self) -> [u8; 3] {
        [self.width, self.height, self.trees]
    }

    pub fn signature_bytes(self) -> usize {
        1 + self.width() * (1 + usize::from(self.trees) * (1 + usize::from(self.height)))
    }

    /// Negative log of the uniform-selector exposure bound. This is one attack
    /// model with a fixed exposed leaf set and independent uniform selectors.
    pub fn coverage_exponent(self, prior_signatures: u64) -> f64 {
        if prior_signatures == 0 {
            return f64::INFINITY;
        }
        f64::from(self.trees) * (f64::from(self.height) - (prior_signatures as f64).log2()).max(0.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForestPublic {
    parameters: ForestParameters,
    instance: Hash,
    root: Hash,
}

impl ForestPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![VERSION];
        bytes.extend_from_slice(&self.parameters.encoding());
        bytes.extend_from_slice(&self.instance);
        bytes.extend_from_slice(prefix(&self.root, self.parameters.width()));
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let [VERSION, width, height, trees, rest @ ..] = bytes else {
            return Err(Error::Parameters);
        };
        let parameters = ForestParameters::new(*width, *height, *trees)?;
        if rest.len() != 32 + parameters.width() {
            return Err(Error::Parameters);
        }
        let (instance, root) = rest.split_at(32);
        Ok(Self {
            parameters,
            instance: instance.try_into().unwrap(),
            root: node(root),
        })
    }

    fn selector(&self, domain: &Hash, message: &Hash, salt: &[u8], work: &mut Work) -> Hash {
        work.h(
            b"forest-selector",
            &[&self.instance, &self.root, domain, message, salt],
            32,
        )
    }

    fn index(&self, selector: &Hash, tree: u8) -> u32 {
        let height = usize::from(self.parameters.height);
        u32::from(bit_digit(selector, usize::from(tree) * height, height))
    }

    pub fn verify(
        &self,
        domain: &Hash,
        message: &Hash,
        signature: &[u8],
        work: &mut Work,
    ) -> Result<()> {
        if signature.len() != self.parameters.signature_bytes() || signature[0] != VERSION {
            return Err(Error::Signature);
        }
        let parameters = self.parameters;
        let width = parameters.width();
        let (salt, openings) = signature[1..].split_at(width);
        let selector = self.selector(domain, message, salt, work);
        let mut roots = Vec::with_capacity(width * usize::from(parameters.trees));
        let tree_bytes = width * (1 + usize::from(parameters.height));
        for (tree, opening) in openings.chunks_exact(tree_bytes).enumerate() {
            let tree = tree as u8;
            let index = self.index(&selector, tree);
            let (secret, path) = opening.split_at(width);
            let forest = Tree {
                instance: &self.instance,
                tree,
                width,
            };
            let leaf = forest.leaf(index, secret, work);
            let root = recover_path(leaf, index, path, width, |height, index, left, right| {
                forest.parent(height, index, left, right, work)
            });
            roots.extend_from_slice(prefix(&root, width));
        }
        if self.root != work.h(b"forest-public", &[&self.instance, &roots], width) {
            return Err(Error::Signature);
        }
        Ok(())
    }
}

struct Tree<'a> {
    instance: &'a Hash,
    tree: u8,
    width: usize,
}

impl Tree<'_> {
    fn opening(&self, seed: &Hash, index: u32, work: &mut Work) -> Hash {
        work.prf(
            seed,
            b"forest-secret",
            &[self.instance, &[self.tree], &index.to_be_bytes()],
        )
    }

    fn leaf(&self, index: u32, opening: &[u8], work: &mut Work) -> Hash {
        work.h(
            b"forest-leaf",
            &[self.instance, &[self.tree], &index.to_be_bytes(), opening],
            self.width,
        )
    }

    fn parent(&self, height: u8, index: u32, left: &Hash, right: &Hash, work: &mut Work) -> Hash {
        work.h(
            b"forest-parent",
            &[
                self.instance,
                &[self.tree, height],
                &index.to_be_bytes(),
                prefix(left, self.width),
                prefix(right, self.width),
            ],
            self.width,
        )
    }
}

pub struct ForestSigner {
    seed: Zeroizing<Hash>,
    public: ForestPublic,
    trees: Vec<Vec<Vec<Hash>>>,
}

impl ForestSigner {
    /// The tree cache can be rebuilt from the seed. The signer does not enforce a query budget.
    pub fn from_synthetic_seed(seed: Hash, parameters: ForestParameters, work: &mut Work) -> Self {
        let seed = Zeroizing::new(seed);
        let width = parameters.width();
        let instance = work.prf(&seed, b"forest-instance", &[&parameters.encoding()]);
        let mut roots = Vec::with_capacity(width * usize::from(parameters.trees));
        let mut trees = Vec::with_capacity(usize::from(parameters.trees));
        for tree in 0..parameters.trees {
            let forest = Tree {
                instance: &instance,
                tree,
                width,
            };
            let leaves = (0..1 << parameters.height)
                .map(|index| {
                    let opening = forest.opening(&seed, index, work);
                    forest.leaf(index, prefix(&opening, width), work)
                })
                .collect();
            let levels = merkle_levels(leaves, |height, index, left, right| {
                forest.parent(height, index, left, right, work)
            });
            roots.extend_from_slice(prefix(&levels.last().unwrap()[0], width));
            trees.push(levels);
        }
        let root = work.h(b"forest-public", &[&instance, &roots], width);
        Self {
            seed,
            public: ForestPublic {
                parameters,
                instance,
                root,
            },
            trees,
        }
    }

    pub fn public(&self) -> &ForestPublic {
        &self.public
    }

    pub fn cache_bytes(&self) -> usize {
        self.trees
            .iter()
            .flatten()
            .map(|level| level.len() * size_of::<Hash>())
            .sum()
    }

    pub fn sign(&self, domain: &Hash, message: &Hash, work: &mut Work) -> Vec<u8> {
        let parameters = self.public.parameters;
        let width = parameters.width();
        let randomizer = work.prf(
            &self.seed,
            b"forest-randomizer",
            &[&self.public.instance, domain, message],
        );
        let salt = prefix(&randomizer, width);
        let selector = self.public.selector(domain, message, salt, work);
        let mut signature = Vec::with_capacity(parameters.signature_bytes());
        signature.push(VERSION);
        signature.extend_from_slice(salt);
        for (tree, levels) in self.trees.iter().enumerate() {
            let tree = tree as u8;
            let index = self.public.index(&selector, tree);
            let forest = Tree {
                instance: &self.public.instance,
                tree,
                width,
            };
            signature.extend_from_slice(prefix(&forest.opening(&self.seed, index, work), width));
            append_path(levels, index as usize, width, &mut signature);
        }
        signature
    }
}
