//! FIPS 205, sections 4–9 and 11.1, specialized to SHAKE-128s.

use zeroize::Zeroizing;

use crate::constant_time::{ct_eq_bytes, ct_eq_u64, ct_gt_u8, ct_mask};
use crate::error::{Error, ErrorContext};
use crate::keccak::{DOMAIN_SHAKE, RATE_256, hash, shake256_64, shake256_80, shake256_batch_lanes};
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

struct Hashes<'a> {
    seed: &'a Node,
    lanes: usize,
}

impl<'a> Hashes<'a> {
    fn new(seed: &'a Node) -> Self {
        Self {
            seed,
            lanes: shake256_batch_lanes(),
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

    fn pack_prf<const L: usize>(
        &self,
        blocks: &mut [[u64; 8]; L],
        addresses: &[Address; L],
        sk_seed: &Node,
    ) {
        // PRF and F both absorb 64 bytes: seed || ADRS || node. For PRF
        // the same secret seed fills the node field of every lane.
        for (state, address) in blocks.iter_mut().zip(addresses) {
            for (word, bytes) in state.iter_mut().zip(
                self.seed
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .chain(address.0.as_chunks::<8>().0)
                    .chain(sk_seed.as_chunks::<8>().0),
            ) {
                *word = u64::from_le_bytes(*bytes);
            }
        }
    }

    fn unpack<const L: usize>(blocks: &[[u64; 8]; L], nodes: &mut [Node; L]) {
        for (state, out) in blocks.iter().zip(nodes) {
            for (bytes, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&state[6..]) {
                *bytes = word.to_le_bytes();
            }
        }
    }

    // The address type occupies the low four bytes of sponge word 4;
    // preserve the adjacent big-endian key-pair index.
    fn set_type<const L: usize>(blocks: &mut [[u64; 8]; L], kind: AddressType) {
        let field = u64::from((kind as u32).swap_bytes());
        for block in blocks {
            block[4] = (block[4] & !0xffff_ffff) | field;
        }
    }
}

/// Replaces `output` with `node` when `mask` is all ones and leaves it when
/// `mask` is zero, with the same operations either way.
fn assign_node(output: &mut Node, node: &Node, mask: u64) {
    let mask = mask as u8;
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

fn wots_leaf(output: &mut Node, hashes: &Hashes<'_>, subtree: &Address, leaf: u32, sk_seed: &Node) {
    let mut endpoints = WideZeroizing::new([[0; N]; WOTS_CHAINS]);
    wots_endpoints(
        &mut endpoints,
        hashes,
        subtree,
        leaf,
        WotsStart::Secret(sk_seed),
    );
    hashes.at(
        output,
        &subtree.with_type(AddressType::WotsPk, leaf),
        endpoints.as_flattened(),
    );
}

fn wots_sign(
    signature: &mut [Node; WOTS_CHAINS],
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    sk_seed: &Node,
    message: &Node,
) {
    let mut digits = Zeroizing::new([0; WOTS_CHAINS]);
    wots_digits(&mut digits, message);
    let mut prf = subtree.with_type(AddressType::WotsPrf, leaf);
    let mut chain = subtree.with_type(AddressType::WotsHash, leaf);
    let mut value = Zeroizing::new([0; N]);
    let mut next = Zeroizing::new([0; N]);
    let mut selected = Zeroizing::new([0; N]);
    for (index, (signature_node, digit)) in signature.iter_mut().zip(digits.iter()).enumerate() {
        prf.set_chain_or_height(index as u32);
        chain.set_chain_or_height(index as u32);
        hashes.at(&mut value, &prf, sk_seed);
        selected.copy_from_slice(&value[..]);
        // Complete every chain and select the signed element without indexing
        // by the digit.
        for step in 0..WOTS_STEPS {
            chain.set_step_or_index(u32::from(step));
            hashes.at(&mut next, &chain, &value[..]);
            assign_node(
                &mut selected,
                &next,
                ct_eq_u64(u64::from(step + 1), u64::from(*digit)),
            );
            core::mem::swap(&mut value, &mut next);
        }
        signature_node.copy_from_slice(&selected[..]);
    }
}

fn wots_from_signature(
    output: &mut Node,
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    signature: &[Node; WOTS_CHAINS],
    message: &Node,
) {
    let mut digits = Zeroizing::new([0; WOTS_CHAINS]);
    wots_digits(&mut digits, message);
    let mut endpoints = WideZeroizing::new([[0; N]; WOTS_CHAINS]);
    wots_endpoints(
        &mut endpoints,
        hashes,
        subtree,
        leaf,
        WotsStart::Signature(signature, &digits),
    );
    hashes.at(
        output,
        &subtree.with_type(AddressType::WotsPk, leaf),
        endpoints.as_flattened(),
    );
}

#[derive(Clone, Copy)]
enum WotsStart<'a> {
    Secret(&'a Node),
    Signature(&'a [Node; WOTS_CHAINS], &'a [u8; WOTS_CHAINS]),
}

fn wots_endpoints(
    endpoints: &mut [Node; WOTS_CHAINS],
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    start: WotsStart<'_>,
) {
    match hashes.lanes {
        2 => wots_batches::<2, 1>(endpoints, hashes, subtree, leaf, start),
        3 => wots_batches::<3, 2>(endpoints, hashes, subtree, leaf, start),
        4 => wots_batches::<4, 3>(endpoints, hashes, subtree, leaf, start),
        _ => wots_batches::<1, 0>(endpoints, hashes, subtree, leaf, start),
    }
}

fn wots_batches<const LANES: usize, const REST: usize>(
    endpoints: &mut [Node; WOTS_CHAINS],
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    start: WotsStart<'_>,
) {
    const { assert!(WOTS_CHAINS % LANES == REST) };
    let (batches, tail) = endpoints.as_chunks_mut::<LANES>();
    let tail_start = batches.len() * LANES;
    for (index, batch) in batches.iter_mut().enumerate() {
        wots_batch(batch, hashes, subtree, leaf, index * LANES, start);
    }
    if REST != 0 {
        wots_batch::<REST>(
            tail.try_into().unwrap(),
            hashes,
            subtree,
            leaf,
            tail_start,
            start,
        );
    }
}

fn wots_batch<const LANES: usize>(
    batch: &mut [Node; LANES],
    hashes: &Hashes<'_>,
    subtree: &Address,
    leaf: u32,
    first: usize,
    start: WotsStart<'_>,
) {
    let (kind, signed) = match start {
        WotsStart::Secret(_) => (AddressType::WotsPrf, None),
        WotsStart::Signature(signature, digits) => {
            let end = first + LANES;
            (
                AddressType::WotsHash,
                Some((&signature[first..end], &digits[first..end])),
            )
        }
    };
    let mut blocks = [[0; 8]; LANES];
    for (i, block) in blocks.iter_mut().enumerate() {
        let node = match start {
            WotsStart::Secret(sk_seed) => sk_seed,
            WotsStart::Signature(signature, _) => &signature[first + i],
        };
        for (word, bytes) in block[..4].iter_mut().zip(
            hashes
                .seed
                .as_chunks::<8>()
                .0
                .iter()
                .chain(subtree.0[..16].as_chunks::<8>().0),
        ) {
            *word = u64::from_le_bytes(*bytes);
        }
        // ADRS ends in four big-endian fields: type, leaf, chain, step.
        block[4] = u64::from((kind as u32).swap_bytes()) | (u64::from(leaf.swap_bytes()) << 32);
        block[5] = u64::from(((first + i) as u32).swap_bytes());
        for (word, bytes) in block[6..].iter_mut().zip(node.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*bytes);
        }
    }
    if signed.is_none() {
        shake256_64(&mut blocks);
        Hashes::set_type(&mut blocks, AddressType::WotsHash);
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    if signed.is_none()
        && let Ok(three) = blocks.as_mut_slice().try_into()
        && crate::keccak::wots_chain3(three, WOTS_STEPS)
    {
        Hashes::unpack(&blocks, batch);
        crate::utils::zeroize_u64s(blocks.as_flattened_mut());
        return;
    }
    for step in 0..WOTS_STEPS {
        for block in &mut blocks {
            // The low byte of the address step is the high byte of word 5.
            block[5] = (block[5] & 0xffff_ffff) | (u64::from(step) << 56);
        }
        shake256_64(&mut blocks);
        if let Some((originals, digits)) = signed {
            // Before the signed suffix begins, restore the original signature
            // node. There are always 15 hashes, independent of the digits.
            for ((block, original), digit) in blocks.iter_mut().zip(originals).zip(digits) {
                let restore = ct_gt_u8(*digit, step);
                for (word, bytes) in block[6..].iter_mut().zip(original.as_chunks::<8>().0) {
                    *word ^= restore & (*word ^ u64::from_le_bytes(*bytes));
                }
            }
        }
    }
    Hashes::unpack(&blocks, batch);
    crate::utils::zeroize_u64s(blocks.as_flattened_mut());
}

/// Visit each node once, retaining one pending left child per height. If
/// requested, collect the sibling of the selected leaf's ancestor at each
/// height.
fn treehash<const HEIGHT: usize>(
    root: &mut Node,
    hashes: &Hashes<'_>,
    mut address: Address,
    mut leaf: impl FnMut(u32, &mut Node),
    mut authentication: Option<(u32, &mut [Node; HEIGHT])>,
) {
    let mut pending = Zeroizing::new([[0; N]; HEIGHT]);
    let mut node = Zeroizing::new([0; N]);
    let mut parent = Zeroizing::new([0; N]);
    for leaf_index in 0..1 << HEIGHT {
        leaf(leaf_index, &mut node);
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

// Walk independent trees in lockstep. Each lane visits the same local index
// and height, but hashes under its own global tree index.
fn fors_subtrees<const L: usize>(
    hashes: &Hashes<'_>,
    base: &Address,
    first: usize,
    digest: &Digest,
    sk_seed: &Node,
    signatures: &mut [[Node; FORS_TREE_NODES]],
    roots: &mut [Node],
) {
    let selected = Zeroizing::new(core::array::from_fn::<_, L, _>(|i| {
        fors_index(digest, first + i)
    }));
    let mut addresses = core::array::from_fn::<_, L, _>(|_| Address(WideZeroizing::new(*base.0)));
    let mut nodes = WideZeroizing::new([[0; N]; L]);
    let mut pending = Zeroizing::new([[[0; N]; L]; FORS_HEIGHT]);
    let mut parents = WideZeroizing::new([[0; 5 * N]; L]);
    let mut blocks = [[0; 8]; L];
    for (i, addr) in addresses.iter_mut().enumerate() {
        addr.set_step_or_index((((first + i) as u32) << FORS_HEIGHT) + selected[i]);
        signatures[i].fill([0; N]);
        hashes.at(&mut signatures[i][0], addr, sk_seed);
        parents[i][..N].copy_from_slice(hashes.seed);
        parents[i][N..3 * N].copy_from_slice(&addr.0[..]);
        parents[i][2 * N..2 * N + 4].copy_from_slice(&(AddressType::ForsTree as u32).to_be_bytes());
    }
    for index in 0..1u32 << FORS_HEIGHT {
        for (i, addr) in addresses.iter_mut().enumerate() {
            addr.set_step_or_index((((first + i) as u32) << FORS_HEIGHT) + index);
        }
        hashes.pack_prf(&mut blocks, &addresses, sk_seed);
        shake256_64(&mut blocks);
        Hashes::set_type(&mut blocks, AddressType::ForsTree);
        shake256_64(&mut blocks);
        Hashes::unpack(&blocks, &mut nodes);
        for (height, left) in pending.iter_mut().enumerate() {
            let local = index >> height;
            for (i, node) in nodes.iter().enumerate() {
                assign_node(
                    &mut signatures[i][height + 1],
                    node,
                    ct_eq_u64(local.into(), u64::from((selected[i] >> height) ^ 1)),
                );
            }
            if local & 1 == 0 {
                left.copy_from_slice(&nodes[..]);
                break;
            }
            for (i, block) in parents.iter_mut().enumerate() {
                let parent = (((first + i) as u32) << (FORS_HEIGHT - height - 1)) + (local >> 1);
                block[3 * N - 8..3 * N - 4].copy_from_slice(&((height + 1) as u32).to_be_bytes());
                block[3 * N - 4..3 * N].copy_from_slice(&parent.to_be_bytes());
                block[3 * N..4 * N].copy_from_slice(&left[i]);
                block[4 * N..].copy_from_slice(&nodes[i]);
            }
            shake256_80(&mut nodes, &parents);
        }
    }
    roots.copy_from_slice(&nodes[..]);
    crate::utils::zeroize_u64s(blocks.as_flattened_mut());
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
    let base = subtree.with_type(AddressType::ForsPrf, leaf);
    let mut roots = WideZeroizing::new([[0; N]; FORS_TREES]);
    let trees = signature.as_chunks_mut::<FORS_TREE_NODES>().0;
    for (n, (roots, signatures)) in roots
        .chunks_mut(hashes.lanes)
        .zip(trees.chunks_mut(hashes.lanes))
        .enumerate()
    {
        let build = match roots.len() {
            4 => fors_subtrees::<4>,
            3 => fors_subtrees::<3>,
            2 => fors_subtrees::<2>,
            _ => fors_subtrees::<1>,
        };
        build(
            hashes,
            &base,
            n * hashes.lanes,
            digest,
            sk_seed,
            signatures,
            roots,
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
    base: &Address,
    first: usize,
    digest: &Digest,
    trees: &[[Node; FORS_TREE_NODES]],
) {
    let roots: &mut [Node; L] = roots.try_into().unwrap();
    let mut indices = Zeroizing::new(core::array::from_fn::<_, L, _>(|i| {
        let tree = first + i;
        ((tree as u32) << FORS_HEIGHT) + fors_index(digest, tree)
    }));
    let mut blocks = WideZeroizing::new([[0; 5 * N]; L]);
    for (i, (block, root)) in blocks.iter_mut().zip(&mut *roots).enumerate() {
        block[..N].copy_from_slice(hashes.seed);
        block[N..3 * N].copy_from_slice(&base.0[..]);
        block[3 * N - 4..3 * N].copy_from_slice(&indices[i].to_be_bytes());
        hash::<RATE_256>(root, DOMAIN_SHAKE, &[&block[..3 * N], &trees[i][0]]);
    }
    for height in 1..=FORS_HEIGHT as u32 {
        for (i, (block, node)) in blocks.iter_mut().zip(&*roots).enumerate() {
            let odd = ct_mask((indices[i] & 1) as u8);
            indices[i] >>= 1;
            block[3 * N - 8..3 * N - 4].copy_from_slice(&height.to_be_bytes());
            block[3 * N - 4..3 * N].copy_from_slice(&indices[i].to_be_bytes());
            let [left, right] = block[3 * N..].as_chunks_mut::<N>().0 else {
                unreachable!()
            };
            let sibling = &trees[i][height as usize];
            left.copy_from_slice(node);
            right.copy_from_slice(sibling);
            assign_node(left, sibling, odd);
            assign_node(right, node, odd);
        }
        shake256_80(roots, &blocks);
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
    let base = subtree.with_type(AddressType::ForsTree, leaf);
    for (batch, chunk) in roots.chunks_mut(hashes.lanes).enumerate() {
        let first = batch * hashes.lanes;
        let recover = match chunk.len() {
            4 => fors_paths::<4>,
            3 => fors_paths::<3>,
            2 => fors_paths::<2>,
            _ => {
                let index = ((first as u32) << FORS_HEIGHT) + fors_index(digest, first);
                let mut address = subtree.with_type(AddressType::ForsTree, leaf);
                address.set_step_or_index(index);
                hashes.at(&mut chunk[0], &address, &trees[first][0]);
                root_from_path(&mut chunk[0], hashes, address, index, &trees[first][1..]);
                continue;
            }
        };
        recover(chunk, hashes, &base, first, digest, &trees[first..]);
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
    treehash::<XMSS_HEIGHT>(
        root,
        &hashes,
        subtree.with_type(AddressType::Tree, 0),
        |leaf, node| wots_leaf(node, &hashes, &subtree, leaf, sk_seed),
        None,
    );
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
        wots_sign(wots, &hashes, &subtree, leaf, sk_seed, &root);
        path.fill([0; N]);
        treehash::<XMSS_HEIGHT>(
            &mut root,
            &hashes,
            subtree.with_type(AddressType::Tree, 0),
            |leaf, output| wots_leaf(output, &hashes, &subtree, leaf, sk_seed),
            Some((leaf, path.try_into().unwrap())),
        );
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
        wots_from_signature(&mut next, &hashes, &subtree, leaf, wots, &root);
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

    #[test]
    fn wots_batches_match_scalar() {
        let seed = [0x72; N];
        let sk_seed = [0x16; N];
        let message = [0xb4; N];
        let subtree = Address::subtree(2, 0x13b5);
        let leaf = 41;
        let scalar = Hashes {
            seed: &seed,
            lanes: 1,
        };
        let mut expected = [0; N];
        wots_leaf(&mut expected, &scalar, &subtree, leaf, &sk_seed);
        let mut signature = [[0; N]; WOTS_CHAINS];
        wots_sign(&mut signature, &scalar, &subtree, leaf, &sk_seed, &message);
        for lanes in [1, 2, 3, 4] {
            let hashes = Hashes { seed: &seed, lanes };
            let mut actual = [0; N];
            wots_leaf(&mut actual, &hashes, &subtree, leaf, &sk_seed);
            assert_eq!(actual, expected);
            wots_from_signature(&mut actual, &hashes, &subtree, leaf, &signature, &message);
            assert_eq!(actual, expected);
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

        for lanes in [1, 2, 3, 4] {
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
