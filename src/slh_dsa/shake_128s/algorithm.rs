//! FIPS 205, sections 4–9 and 11.1, specialized to SHAKE-128s.

use zeroize::Zeroizing;

use crate::constant_time::{ct_eq_bytes, ct_eq_u64, ct_mask};
use crate::error::{Error, ErrorContext};
use crate::keccak::{
    DOMAIN_SHAKE, MAX_BATCH_LANES, ParSponge, RATE_256, ROUNDS_FULL, batch_lanes, hash,
    shake256_words,
};
use crate::utils::WideZeroizing;

pub(super) const N: usize = 16;
pub(super) const SEED_BYTES: usize = 3 * N;
pub(super) type Node = [u8; N];

const LAYERS: u32 = 7;
const XMSS_HEIGHT: usize = 9;
const FORS_HEIGHT: usize = 12;
const FORS_TREES: usize = 14;
const FORS_DIGEST_BYTES: usize = FORS_TREES * FORS_HEIGHT / 8;
const TREE_BITS: usize = (LAYERS as usize - 1) * XMSS_HEIGHT;
const TREE_BYTES: usize = TREE_BITS.div_ceil(8);
const LEAF_BYTES: usize = XMSS_HEIGHT.div_ceil(8);
const DIGEST_BYTES: usize = FORS_DIGEST_BYTES + TREE_BYTES + LEAF_BYTES;
const LEAF_MASK: u32 = (1 << XMSS_HEIGHT) - 1;
const WOTS_CHAINS: usize = 2 * N + 3;
const WOTS_STEPS: u8 = 15;
/// The most lanes to compile code for: what [`batch_lanes`] can ask for on the
/// target, and every width in the tests.
const MAX_LANES: usize = if cfg!(test) { 8 } else { MAX_BATCH_LANES };
const FORS_TREE_NODES: usize = 1 + FORS_HEIGHT;
const FORS_NODES: usize = FORS_TREES * FORS_TREE_NODES;
const XMSS_NODES: usize = WOTS_CHAINS + XMSS_HEIGHT;
pub(super) const SIGNATURE_BYTES: usize = (1 + FORS_NODES + LAYERS as usize * XMSS_NODES) * N;

pub(super) struct Message<'a> {
    prefix: [u8; 2],
    context: &'a [u8],
    bytes: &'a [u8],
}

impl<'a> Message<'a> {
    pub(super) fn new(bytes: &'a [u8], context: &'a [u8]) -> Result<Self, Error> {
        validate_length!(max 255, context.len(), ErrorContext::SignatureContext);
        Ok(Self {
            prefix: [0, context.len() as u8],
            context,
            bytes,
        })
    }

    fn randomizer(&self, output: &mut Node, sk_prf: &Node, randomness: &Node) {
        hash::<RATE_256>(
            output,
            DOMAIN_SHAKE,
            &[sk_prf, randomness, &self.prefix, self.context, self.bytes],
        );
    }

    fn digest(&self, output: &mut Digest, randomizer: &Node, pk_seed: &Node, pk_root: &Node) {
        hash::<RATE_256>(
            output,
            DOMAIN_SHAKE,
            &[
                randomizer,
                pk_seed,
                pk_root,
                &self.prefix,
                self.context,
                self.bytes,
            ],
        );
    }
}

type Digest = [u8; DIGEST_BYTES];

fn hypertree_indices(digest: &Digest) -> (u64, u32) {
    let tree = digest[FORS_DIGEST_BYTES..FORS_DIGEST_BYTES + TREE_BYTES]
        .iter()
        .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
    let leaf = u16::from_be_bytes(*digest.last_chunk::<LEAF_BYTES>().unwrap());
    (tree & ((1 << TREE_BITS) - 1), u32::from(leaf) & LEAF_MASK)
}

fn fors_index(digest: &Digest, tree: usize) -> u32 {
    // Each three-byte group holds two consecutive big-endian 12-bit indices.
    let offset = 3 * (tree / 2);
    let pair = u32::from_be_bytes([0, digest[offset], digest[offset + 1], digest[offset + 2]]);
    (pair >> (FORS_HEIGHT * (1 - tree % 2))) & ((1 << FORS_HEIGHT) - 1)
}

#[repr(u32)]
#[derive(Clone, Copy)]
enum AddressType {
    WotsHash  = 0,
    WotsPk    = 1,
    Tree      = 2,
    ForsTree  = 3,
    ForsRoots = 4,
    WotsPrf   = 5,
    ForsPrf   = 6,
}

struct Address(WideZeroizing<[u8; 32]>);

impl Address {
    fn subtree(layer: u32, tree: u64) -> Self {
        let mut address = Self(WideZeroizing::new([0; 32]));
        address.0[..4].copy_from_slice(&layer.to_be_bytes());
        // SHAKE-128s uses 54 of the 96 tree-address bits.
        address.0[8..16].copy_from_slice(&tree.to_be_bytes());
        address
    }

    fn with_type(&self, kind: AddressType, key_pair: u32) -> Self {
        let mut address = Self(WideZeroizing::new([0; 32]));
        address.0[..16].copy_from_slice(&self.0[..16]);
        address.0[16..20].copy_from_slice(&(kind as u32).to_be_bytes());
        address.0[20..24].copy_from_slice(&key_pair.to_be_bytes());
        address
    }

    // The last two words are the chain and step for WOTS+, or height and index
    // for a tree. A freshly typed address starts with both words cleared.
    fn set_chain_or_height(&mut self, value: u32) {
        self.0[24..28].copy_from_slice(&value.to_be_bytes());
    }

    fn set_step_or_index(&mut self, value: u32) {
        self.0[28..32].copy_from_slice(&value.to_be_bytes());
    }
}

/// A node as the two little-endian sponge words the batched hashes take.
type NodeWords = [u64; 2];

fn node_words(node: &Node) -> NodeWords {
    let [a, b] = node.as_chunks::<8>().0 else {
        unreachable!()
    };
    [u64::from_le_bytes(*a), u64::from_le_bytes(*b)]
}

fn node_bytes(words: &NodeWords) -> Node {
    let mut node = [0; N];
    for (bytes, word) in node.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *bytes = word.to_le_bytes();
    }
    node
}

/// Two consecutive big-endian address fields as one sponge word: the type
/// and key pair (sponge word 4), or the last two fields (word 5), whose top
/// byte is then the low byte of the last field.
fn address_word(a: u32, b: u32) -> u64 {
    u64::from(a.swap_bytes()) | (u64::from(b.swap_bytes()) << 32)
}

struct Hashes<'a> {
    seed: &'a Node,
    lanes: usize,
}

impl<'a> Hashes<'a> {
    fn new(seed: &'a Node) -> Self {
        Self {
            seed,
            lanes: batch_lanes(),
        }
    }

    // F, T_l and PRF have the same SHAKE transcript shape with different
    // addresses.
    fn at(&self, output: &mut Node, address: &Address, input: &[u8]) {
        hash::<RATE_256>(output, DOMAIN_SHAKE, &[self.seed, &address.0[..], input]);
    }

    fn parent(&self, output: &mut Node, address: &Address, left: &Node, right: &Node) {
        hash::<RATE_256>(
            output,
            DOMAIN_SHAKE,
            &[self.seed, &address.0[..], left, right],
        );
    }

    /// The four sponge words every hash under `subtree` starts with: the
    /// seed, then the layer and tree address.
    fn prefix(&self, subtree: &Address) -> [u64; 4] {
        let address = subtree.0.first_chunk().expect("32-byte address");
        let ([a, b], [c, d]) = (node_words(self.seed), node_words(address));
        [a, b, c, d]
    }
}

/// Fills in a PRF or F input block: `seed || ADRS || node`, where the last
/// four address fields are `kind`, `key_pair`, `a` and `b`.
fn set_block(
    block: &mut [u64; 8],
    prefix: &[u64; 4],
    kind: AddressType,
    key_pair: u32,
    [a, b]: [u32; 2],
    node: &NodeWords,
) {
    block[..4].copy_from_slice(prefix);
    block[4] = address_word(kind as u32, key_pair);
    block[5] = address_word(a, b);
    block[6..].copy_from_slice(node);
}

/// Calls `$f::<L>` with `L` equal to `$lanes`, one of the listed counts and
/// at most [`MAX_LANES`].
macro_rules! with_lanes {
    ($lanes:expr, [$($count:literal)+], $f:ident $args:tt) => {
        match $lanes {
            $($count if $count <= MAX_LANES => $f::<$count> $args,)+
            _ => unreachable!("unsupported batch"),
        }
    };
}

/// Replaces `output` with `node` when `mask` is all ones and leaves it when
/// `mask` is zero, with the same operations either way.
fn assign_node(output: &mut Node, node: &Node, mask: u64) {
    let mask = mask as u8;
    for (out, value) in output.iter_mut().zip(node) {
        *out ^= mask & (*out ^ value);
    }
}

/// [`assign_node`] on words.
fn assign_words(output: &mut NodeWords, node: &NodeWords, mask: u64) {
    for (out, value) in output.iter_mut().zip(node) {
        *out ^= mask & (*out ^ value);
    }
}

fn wots_digits(digits: &mut [u8; WOTS_CHAINS], message: &Node) {
    let mut checksum = Zeroizing::new(0u16);
    for (pair, &byte) in digits[..2 * N]
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(message)
    {
        *pair = [byte >> 4, byte & 15];
        *checksum += u16::from(2 * WOTS_STEPS - pair[0] - pair[1]);
    }
    digits[2 * N] = (*checksum >> 8) as u8;
    digits[2 * N + 1] = ((*checksum >> 4) & 15) as u8;
    digits[2 * N + 2] = (*checksum & 15) as u8;
}

/// The leaves `first..first + L` of an XMSS tree. All of them run chain by
/// chain in lockstep, so every batch is full whatever `L`, and the chain ends
/// go straight into the sponges that compress them.
fn wots_leaves<const L: usize>(
    leaves: &mut [Node],
    hashes: &Hashes<'_>,
    subtree: &Address,
    first: u32,
    sk_seed: &Node,
) {
    let leaves: &mut [Node; L] = leaves.try_into().expect("one leaf per lane");
    let prefix = hashes.prefix(subtree);
    let secret = Zeroizing::new(node_words(sk_seed));
    let addresses: [Address; L] =
        core::array::from_fn(|i| subtree.with_type(AddressType::WotsPk, first + i as u32));
    let mut compress = ParSponge::<RATE_256, ROUNDS_FULL, L>::new();
    compress.absorb([hashes.seed; L]);
    compress.absorb(addresses.each_ref().map(|address| &address.0[..]));
    let mut blocks = [[0; 8]; L];
    let mut ends = WideZeroizing::new([[0; N]; L]);
    for chain in 0..WOTS_CHAINS as u32 {
        for (leaf, block) in (first..).zip(&mut blocks) {
            let kind = AddressType::WotsPrf;
            set_block(block, &prefix, kind, leaf, [chain, 0], &secret);
        }
        shake256_words(&mut blocks, 1);
        for (leaf, block) in (first..).zip(&mut blocks) {
            block[4] = address_word(AddressType::WotsHash as u32, leaf);
            block[5] = address_word(chain, 0);
        }
        shake256_words(&mut blocks, WOTS_STEPS);
        for (end, block) in ends.iter_mut().zip(&blocks) {
            *end = node_bytes(block.last_chunk().expect("eight words"));
        }
        compress.absorb(ends.each_ref().map(|end| &end[..]));
    }
    compress.pad_lanes([DOMAIN_SHAKE; L]);
    compress.squeeze(leaves.each_mut().map(|leaf| &mut leaf[..]));
    crate::utils::zeroize_u64s(blocks.as_flattened_mut());
}

/// Computes `L` chains at a time. Every chain is completed and the signed
/// element is selected without branching on or indexing by the digit.
fn wots_sign<const L: usize>(
    signature: &mut [Node; WOTS_CHAINS],
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    sk_seed: &Node,
    message: &Node,
) {
    let mut digits = Zeroizing::new([0; WOTS_CHAINS]);
    wots_digits(&mut digits, message);
    let prefix = hashes.prefix(subtree);
    let secret = Zeroizing::new(node_words(sk_seed));
    let mut blocks = [[0; 8]; L];
    let mut selected = Zeroizing::new([[0; 2]; L]);
    for (batch, (signature, digits)) in signature.chunks_mut(L).zip(digits.chunks(L)).enumerate() {
        let blocks = &mut blocks[..signature.len()];
        let chains = (batch * L) as u32..;
        for (chain, block) in chains.clone().zip(&mut *blocks) {
            let kind = AddressType::WotsPrf;
            set_block(block, &prefix, kind, leaf, [chain, 0], &secret);
        }
        shake256_words(blocks, 1);
        for (selected, block) in selected.iter_mut().zip(&mut *blocks) {
            selected.copy_from_slice(&block[6..]);
            block[4] = address_word(AddressType::WotsHash as u32, leaf);
        }
        for step in 0..WOTS_STEPS {
            for (chain, block) in chains.clone().zip(&mut *blocks) {
                block[5] = address_word(chain, u32::from(step));
            }
            shake256_words(blocks, 1);
            for ((selected, block), digit) in selected.iter_mut().zip(&*blocks).zip(digits) {
                let signed = ct_eq_u64(u64::from(step + 1), u64::from(*digit));
                assign_words(selected, &[block[6], block[7]], signed);
            }
        }
        for (node, selected) in signature.iter_mut().zip(selected.iter()) {
            *node = node_bytes(selected);
        }
    }
    crate::utils::zeroize_u64s(blocks.as_flattened_mut());
}

/// Completes the chains of a signature. For verification only: the digits
/// come from public values (the message digest's FORS root or a tree root),
/// so each chain hashes only the steps its signature node is missing. Chains
/// are taken longest first, and a lane that finishes one starts the next, so
/// that the lanes stay full.
fn wots_from_signature<const L: usize>(
    output: &mut Node,
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    signature: &[Node; WOTS_CHAINS],
    message: &Node,
) {
    let mut digits = [0; WOTS_CHAINS];
    wots_digits(&mut digits, message);
    let mut order: [usize; WOTS_CHAINS] = core::array::from_fn(|chain| chain);
    order.sort_unstable_by_key(|&chain| digits[chain]);
    // Chains signed at their last element are already complete.
    let mut endpoints = *signature;
    let mut waiting = order.iter().filter(|&&chain| digits[chain] < WOTS_STEPS);

    let prefix = hashes.prefix(subtree);
    let mut blocks = [[0; 8]; L];
    // The chain and next step of each busy lane.
    let mut lanes = [(0, 0); L];
    let mut busy = 0;
    loop {
        for &chain in waiting.by_ref().take(L - busy) {
            let node = node_words(&signature[chain]);
            let kind = AddressType::WotsHash;
            set_block(&mut blocks[busy], &prefix, kind, leaf, [0; 2], &node);
            lanes[busy] = (chain, digits[chain]);
            busy += 1;
        }
        let Some(count) = lanes[..busy].iter().map(|lane| WOTS_STEPS - lane.1).min() else {
            break;
        };
        for (block, (chain, step)) in blocks.iter_mut().zip(&lanes[..busy]) {
            block[5] = address_word(*chain as u32, u32::from(*step));
        }
        shake256_words(&mut blocks[..busy], count);
        for lane in (0..busy).rev() {
            lanes[lane].1 += count;
            if lanes[lane].1 == WOTS_STEPS {
                let node = blocks[lane].last_chunk().expect("eight words");
                endpoints[lanes[lane].0] = node_bytes(node);
                busy -= 1;
                lanes.swap(lane, busy);
                blocks.swap(lane, busy);
            }
        }
    }
    hashes.at(
        output,
        &subtree.with_type(AddressType::WotsPk, leaf),
        endpoints.as_flattened(),
    );
}

/// The root of the XMSS tree at `subtree`. Visit each node once, retaining
/// one pending left child per height. If requested, collect the sibling of
/// the selected leaf's ancestor at each height.
fn xmss_root(
    root: &mut Node,
    hashes: &Hashes<'_>,
    subtree: &Address,
    sk_seed: &Node,
    mut authentication: Option<(u32, &mut [Node; XMSS_HEIGHT])>,
) {
    let mut address = subtree.with_type(AddressType::Tree, 0);
    let mut leaves = WideZeroizing::new([[0; N]; MAX_LANES]);
    let mut pending = Zeroizing::new([[0; N]; XMSS_HEIGHT]);
    let mut node = Zeroizing::new([0; N]);
    let mut parent = Zeroizing::new([0; N]);
    for leaf_index in 0..1u32 << XMSS_HEIGHT {
        let lane = leaf_index as usize % hashes.lanes;
        if lane == 0 {
            let left = (1 << XMSS_HEIGHT) - leaf_index as usize;
            let batch = &mut leaves[..left.min(hashes.lanes)];
            with_lanes!(
                batch.len(),
                [1 2 3 4 8],
                wots_leaves(batch, hashes, subtree, leaf_index, sk_seed)
            );
        }
        node.copy_from_slice(&leaves[lane]);
        let mut index = leaf_index;
        for (height, left) in pending.iter_mut().enumerate() {
            if let Some((selected_leaf, path)) = &mut authentication {
                let sibling = (*selected_leaf >> height) ^ 1;
                assign_node(
                    &mut path[height],
                    &node,
                    ct_eq_u64(index.into(), sibling.into()),
                );
            }
            if index & 1 == 0 {
                left.copy_from_slice(&node[..]);
                break;
            }
            index >>= 1;
            address.set_chain_or_height((height + 1) as u32);
            address.set_step_or_index(index);
            hashes.parent(&mut parent, &address, left, &node);
            core::mem::swap(&mut node, &mut parent);
        }
    }
    root.copy_from_slice(&node[..]);
}

fn root_from_path(
    node: &mut Node,
    hashes: &Hashes<'_>,
    mut address: Address,
    mut index: u32,
    path: &[Node],
) {
    let mut left = Zeroizing::new([0; N]);
    let mut right = Zeroizing::new([0; N]);
    for (height, sibling) in path.iter().enumerate() {
        let odd = ct_mask((index & 1) as u8);
        left.copy_from_slice(node);
        right.copy_from_slice(sibling);
        assign_node(&mut left, sibling, odd);
        assign_node(&mut right, node, odd);
        index >>= 1;
        address.set_chain_or_height((height + 1) as u32);
        address.set_step_or_index(index);
        hashes.parent(node, &address, &left, &right);
    }
}

/// Fills in the block of a tree node's hash: `seed || ADRS || left || right`
/// for the node of `height` and `index`.
fn set_parent(
    block: &mut [u64; 10],
    prefix: &[u64; 4],
    kind: u64,
    [height, index]: [u32; 2],
    left: &NodeWords,
    right: &NodeWords,
) {
    block[..4].copy_from_slice(prefix);
    block[4] = kind;
    block[5] = address_word(height, index);
    block[6..8].copy_from_slice(left);
    block[8..].copy_from_slice(right);
}

// Walk independent trees in lockstep. Each lane visits the same local index
// and height, but hashes under its own global tree index.
#[allow(clippy::too_many_arguments)]
fn fors_subtrees<const L: usize>(
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    first: usize,
    digest: &Digest,
    sk_seed: &Node,
    signatures: &mut [[Node; FORS_TREE_NODES]],
    roots: &mut [Node],
) {
    let selected = Zeroizing::new(core::array::from_fn::<_, L, _>(|i| {
        fors_index(digest, first + i)
    }));
    // The leftmost node of each tree at height zero.
    let bases: [u32; L] = core::array::from_fn(|i| ((first + i) as u32) << FORS_HEIGHT);
    let prefix = hashes.prefix(subtree);
    let secret = Zeroizing::new(node_words(sk_seed));
    let tree = address_word(AddressType::ForsTree as u32, leaf);
    let mut nodes = Zeroizing::new([[0; 2]; L]);
    let mut pending = Zeroizing::new([[[0; 2]; L]; FORS_HEIGHT]);
    let mut paths = Zeroizing::new([[[0; 2]; FORS_TREE_NODES]; L]);
    let mut parents = [[0; 10]; L];
    let mut blocks = [[0; 8]; L];
    for index in 0..1u32 << FORS_HEIGHT {
        for (block, base) in blocks.iter_mut().zip(&bases) {
            let kind = AddressType::ForsPrf;
            set_block(block, &prefix, kind, leaf, [0, base + index], &secret);
        }
        shake256_words(&mut blocks, 1);
        for ((block, path), selected) in blocks.iter_mut().zip(&mut *paths).zip(&*selected) {
            let signed = ct_eq_u64(index.into(), u64::from(*selected));
            assign_words(&mut path[0], &[block[6], block[7]], signed);
            block[4] = tree;
        }
        shake256_words(&mut blocks, 1);
        for (node, block) in nodes.iter_mut().zip(&blocks) {
            node.copy_from_slice(&block[6..]);
        }
        for (height, left) in pending.iter_mut().enumerate() {
            let local = index >> height;
            for ((path, node), selected) in paths.iter_mut().zip(&*nodes).zip(&*selected) {
                let sibling = ct_eq_u64(local.into(), u64::from((selected >> height) ^ 1));
                assign_words(&mut path[height + 1], node, sibling);
            }
            if local & 1 == 0 {
                left.copy_from_slice(&nodes[..]);
                break;
            }
            let position = |base: u32| {
                let height = height as u32 + 1;
                [height, (base + index) >> height]
            };
            for (i, block) in parents.iter_mut().enumerate() {
                set_parent(
                    block,
                    &prefix,
                    tree,
                    position(bases[i]),
                    &left[i],
                    &nodes[i],
                );
            }
            shake256_words(&mut parents, 1);
            for (node, block) in nodes.iter_mut().zip(&parents) {
                node.copy_from_slice(&block[8..]);
            }
        }
    }
    for (root, node) in roots.iter_mut().zip(&*nodes) {
        *root = node_bytes(node);
    }
    for (signature, path) in signatures.iter_mut().zip(&*paths) {
        *signature = path.each_ref().map(node_bytes);
    }
    crate::utils::zeroize_u64s(blocks.as_flattened_mut());
    crate::utils::zeroize_u64s(parents.as_flattened_mut());
}

fn fors_sign(
    root: &mut Node,
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    sk_seed: &Node,
    digest: &Digest,
    signature: &mut [Node],
) {
    let mut roots = WideZeroizing::new([[0; N]; FORS_TREES]);
    let trees = signature.as_chunks_mut::<FORS_TREE_NODES>().0;
    for (n, (roots, trees)) in roots
        .chunks_mut(hashes.lanes)
        .zip(trees.chunks_mut(hashes.lanes))
        .enumerate()
    {
        let first = n * hashes.lanes;
        with_lanes!(
            roots.len(),
            [1 2 3 4 6 8],
            fors_subtrees(hashes, subtree, leaf, first, digest, sk_seed, trees, roots)
        );
    }
    hashes.at(
        root,
        &subtree.with_type(AddressType::ForsRoots, leaf),
        roots.as_flattened(),
    );
}

// At a given height each FORS tree is independent. Order the children
// without branching on the digest; all lanes absorb equal-length inputs.
fn fors_paths<const L: usize>(
    roots: &mut [Node],
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    first: usize,
    digest: &Digest,
    trees: &[[Node; FORS_TREE_NODES]],
) {
    let mut indices = Zeroizing::new(core::array::from_fn::<_, L, _>(|i| {
        let tree = first + i;
        ((tree as u32) << FORS_HEIGHT) + fors_index(digest, tree)
    }));
    let prefix = hashes.prefix(subtree);
    let kind = AddressType::ForsTree;
    let mut leaves = [[0; 8]; L];
    for ((block, tree), &index) in leaves.iter_mut().zip(trees).zip(&*indices) {
        set_block(
            block,
            &prefix,
            kind,
            leaf,
            [0, index],
            &node_words(&tree[0]),
        );
    }
    shake256_words(&mut leaves, 1);
    let mut nodes = leaves.map(|block| [block[6], block[7]]);
    let mut parents = [[0; 10]; L];
    for height in 1..=FORS_HEIGHT {
        let lanes = parents.iter_mut().zip(&nodes).zip(trees);
        for (((block, node), tree), index) in lanes.zip(&mut *indices) {
            let odd = ct_mask((*index & 1) as u8);
            *index >>= 1;
            let sibling = node_words(&tree[height]);
            let (mut left, mut right) = (*node, sibling);
            for (left, right) in left.iter_mut().zip(&mut right) {
                let swap = odd & (*left ^ *right);
                *left ^= swap;
                *right ^= swap;
            }
            let position = [height as u32, *index];
            let kind = address_word(kind as u32, leaf);
            set_parent(block, &prefix, kind, position, &left, &right);
        }
        shake256_words(&mut parents, 1);
        nodes = parents.map(|block| [block[8], block[9]]);
    }
    for (root, node) in roots.iter_mut().zip(&nodes) {
        *root = node_bytes(node);
    }
}

fn fors_from_signature(
    root: &mut Node,
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    digest: &Digest,
    signature: &[Node],
) {
    let mut roots = Zeroizing::new([[0; N]; FORS_TREES]);
    let trees = signature.as_chunks::<FORS_TREE_NODES>().0;
    for (n, (roots, trees)) in roots
        .chunks_mut(hashes.lanes)
        .zip(trees.chunks(hashes.lanes))
        .enumerate()
    {
        let first = n * hashes.lanes;
        with_lanes!(
            roots.len(),
            [1 2 3 4 6 8],
            fors_paths(roots, hashes, subtree, leaf, first, digest, trees)
        );
    }
    hashes.at(
        root,
        &subtree.with_type(AddressType::ForsRoots, leaf),
        roots.as_flattened(),
    );
}

pub(super) fn key_root(root: &mut Node, sk_seed: &Node, pk_seed: &Node) {
    let hashes = Hashes::new(pk_seed);
    let subtree = Address::subtree(LAYERS - 1, 0);
    xmss_root(root, &hashes, &subtree, sk_seed, None);
}

pub(super) fn sign(
    signature: &mut [u8; SIGNATURE_BYTES],
    message: Message<'_>,
    secret_key: &[u8; super::SECRET_KEY_BYTES],
    randomness: &Node,
) {
    let [sk_seed, sk_prf, pk_seed, pk_root] = secret_key.as_chunks::<N>().0 else {
        unreachable!();
    };
    let (randomizer, signature) = signature.as_chunks_mut::<N>().0.split_first_mut().unwrap();
    message.randomizer(randomizer, sk_prf, randomness);
    let mut digest = Zeroizing::new([0; DIGEST_BYTES]);
    message.digest(&mut digest, randomizer, pk_seed, pk_root);
    let (mut tree, mut leaf) = hypertree_indices(&digest);
    let hashes = Hashes::new(pk_seed);
    let mut root = Zeroizing::new([0; N]);
    let (fors, hypertree) = signature.split_at_mut(FORS_NODES);
    let subtree = Address::subtree(0, tree);
    fors_sign(&mut root, &hashes, &subtree, leaf, sk_seed, &digest, fors);

    for (layer, signature) in (0..LAYERS).zip(hypertree.as_chunks_mut::<XMSS_NODES>().0) {
        let subtree = Address::subtree(layer, tree);
        let (wots, path) = signature.split_first_chunk_mut::<WOTS_CHAINS>().unwrap();
        with_lanes!(
            hashes.lanes,
            [1 2 3 4 8],
            wots_sign(wots, &hashes, &subtree, leaf, sk_seed, &root)
        );
        path.fill([0; N]);
        let path = path.try_into().unwrap();
        xmss_root(&mut root, &hashes, &subtree, sk_seed, Some((leaf, path)));
        leaf = (tree as u32) & LEAF_MASK;
        tree >>= XMSS_HEIGHT;
    }
}

pub(super) fn verify(
    signature: &[u8; SIGNATURE_BYTES],
    message: Message<'_>,
    public_key: &[u8; super::PUBLIC_KEY_BYTES],
) -> bool {
    let [pk_seed, pk_root] = public_key.as_chunks::<N>().0 else {
        unreachable!();
    };
    let (randomizer, signature) = signature.as_chunks::<N>().0.split_first().unwrap();
    let mut digest = Zeroizing::new([0; DIGEST_BYTES]);
    message.digest(&mut digest, randomizer, pk_seed, pk_root);
    let (mut tree, mut leaf) = hypertree_indices(&digest);
    let hashes = Hashes::new(pk_seed);
    let mut root = Zeroizing::new([0; N]);
    let mut next = Zeroizing::new([0; N]);
    let (fors, hypertree) = signature.split_at(FORS_NODES);
    fors_from_signature(
        &mut root,
        &hashes,
        &Address::subtree(0, tree),
        leaf,
        &digest,
        fors,
    );

    for (layer, signature) in (0..LAYERS).zip(hypertree.as_chunks::<XMSS_NODES>().0) {
        let subtree = Address::subtree(layer, tree);
        let (wots, path) = signature.split_first_chunk::<WOTS_CHAINS>().unwrap();
        with_lanes!(
            hashes.lanes,
            [1 2 3 4 8],
            wots_from_signature(&mut next, &hashes, &subtree, leaf, wots, &root)
        );
        root_from_path(
            &mut next,
            &hashes,
            subtree.with_type(AddressType::Tree, 0),
            leaf,
            path,
        );
        core::mem::swap(&mut root, &mut next);
        leaf = (tree as u32) & LEAF_MASK;
        tree >>= XMSS_HEIGHT;
    }
    ct_eq_bytes(&root[..], pk_root)
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    /// Every lane count's leaves, signatures and recovered leaves match one
    /// hash at a time through the sponge.
    #[test]
    fn wots_batches_match_scalar() {
        let seed = [0x72; N];
        let sk_seed = [0x16; N];
        let message = [0xb4; N];
        let subtree = Address::subtree(2, 0x13b5);
        let first = 41;
        let hashes = Hashes::new(&seed);
        let mut digits = [0; WOTS_CHAINS];
        wots_digits(&mut digits, &message);
        let mut leaves = [[0; N]; MAX_LANES];
        let mut signature = [[0; N]; WOTS_CHAINS];
        for (leaf, output) in (first..).zip(&mut leaves) {
            let mut ends = [[0; N]; WOTS_CHAINS];
            for (chain, end) in ends.iter_mut().enumerate() {
                let mut address = subtree.with_type(AddressType::WotsPrf, leaf);
                address.set_chain_or_height(chain as u32);
                hashes.at(end, &address, &sk_seed);
                let mut address = subtree.with_type(AddressType::WotsHash, leaf);
                address.set_chain_or_height(chain as u32);
                for step in 0..WOTS_STEPS {
                    if leaf == first && step == digits[chain] {
                        signature[chain] = *end;
                    }
                    address.set_step_or_index(u32::from(step));
                    let input = *end;
                    hashes.at(end, &address, &input);
                }
                if leaf == first && digits[chain] == WOTS_STEPS {
                    signature[chain] = *end;
                }
            }
            let address = subtree.with_type(AddressType::WotsPk, leaf);
            hashes.at(output, &address, ends.as_flattened());
        }

        for lanes in [1, 2, 3, 4, 8] {
            let hashes = Hashes { seed: &seed, lanes };
            let mut actual = [[0; N]; MAX_LANES];
            let batch = &mut actual[..lanes];
            with_lanes!(
                lanes,
                [1 2 3 4 8],
                wots_leaves(batch, &hashes, &subtree, first, &sk_seed)
            );
            assert_eq!(actual[..lanes], leaves[..lanes], "{lanes} lanes");
            let mut signed = [[0; N]; WOTS_CHAINS];
            with_lanes!(
                lanes,
                [1 2 3 4 8],
                wots_sign(&mut signed, &hashes, &subtree, first, &sk_seed, &message)
            );
            assert_eq!(signed, signature, "{lanes} lanes");
            let mut recovered = [0; N];
            with_lanes!(
                lanes,
                [1 2 3 4 8],
                wots_from_signature(
                    &mut recovered,
                    &hashes,
                    &subtree,
                    first,
                    &signature,
                    &message
                )
            );
            assert_eq!(recovered, leaves[0], "{lanes} lanes");
        }
    }

    #[test]
    fn fors_batches_match_scalar() {
        let sk_seed = [0x16; N];
        let pk_seed = [0x72; N];
        let subtree = Address::subtree(0, 0x13b5);
        let leaf = 41;
        // Include both edges and vary the child order in the two-tree tail.
        let selected: [u16; FORS_TREES] =
            [4094, 4095, 0, 1, 2047, 2048, 3, 4, 7, 8, 15, 16, 0, 4095];
        let mut digest = core::array::from_fn(|i| i as u8);
        for (bytes, &[a, b]) in digest[..FORS_DIGEST_BYTES]
            .as_chunks_mut::<3>()
            .0
            .iter_mut()
            .zip(selected.as_chunks::<2>().0)
        {
            let pair = (u32::from(a) << FORS_HEIGHT) | u32::from(b);
            bytes.copy_from_slice(&pair.to_be_bytes()[1..]);
        }

        // Independent of the batched signer: materialize one tree at a time,
        // taking the sibling directly from each level before reducing it.
        let scalar = Hashes::new(&pk_seed);
        let mut level = vec![[0; N]; 1 << FORS_HEIGHT];
        let mut roots = [[0; N]; FORS_TREES];
        let mut expected_signature = [[0; N]; FORS_NODES];
        for (tree, proof) in expected_signature
            .as_chunks_mut::<FORS_TREE_NODES>()
            .0
            .iter_mut()
            .enumerate()
        {
            let mut index = usize::from(selected[tree]);
            let mut prf = subtree.with_type(AddressType::ForsPrf, leaf);
            let mut address = subtree.with_type(AddressType::ForsTree, leaf);
            let mut width = level.len();
            for (i, node) in level.iter_mut().enumerate() {
                let global = (tree * width + i) as u32;
                prf.set_step_or_index(global);
                address.set_step_or_index(global);
                let mut secret = [0; N];
                scalar.at(&mut secret, &prf, &sk_seed);
                scalar.at(node, &address, &secret);
                if i == index {
                    proof[0] = secret;
                }
            }
            for (h, sibling) in proof[1..].iter_mut().enumerate() {
                *sibling = level[index ^ 1];
                index >>= 1;
                width /= 2;
                address.set_chain_or_height((h + 1) as u32);
                for i in 0..width {
                    address.set_step_or_index((tree * width + i) as u32);
                    let mut parent = [0; N];
                    scalar.parent(&mut parent, &address, &level[2 * i], &level[2 * i + 1]);
                    level[i] = parent;
                }
            }
            roots[tree] = level[0];
        }
        let mut expected_root = [0; N];
        scalar.at(
            &mut expected_root,
            &subtree.with_type(AddressType::ForsRoots, leaf),
            roots.as_flattened(),
        );

        for lanes in [1, 2, 3, 4, 8] {
            let hashes = Hashes {
                seed: &pk_seed,
                lanes,
            };
            let mut root = [0; N];
            let mut signature = [[0; N]; FORS_NODES];
            fors_sign(
                &mut root,
                &hashes,
                &subtree,
                leaf,
                &sk_seed,
                &digest,
                &mut signature,
            );
            assert_eq!(root, expected_root, "{lanes}-lane FORS root");
            assert!(
                signature == expected_signature,
                "{lanes}-lane FORS signature"
            );
            let mut recovered = [0; N];
            fors_from_signature(
                &mut recovered,
                &hashes,
                &subtree,
                leaf,
                &digest,
                &expected_signature,
            );
            assert_eq!(recovered, expected_root, "{lanes}-lane recovery");
        }
    }
}
