//! ChaCha20 stream cipher, in the RFC 8439 (`_ietf`) and original 64-bit
//! counter layouts, as used by the ChaCha20-Poly1305 AEADs and the
//! secretstream construction.
//!
//! Bulk keystream comes from a vector kernel where one is available: the
//! runtime-detected NEON/SVE2 kernels on little-endian AArch64, the
//! runtime-detected AVX2/AVX-512 kernels on x86-64 and the `simd128` kernel
//! on WebAssembly builds with that target feature enabled. The portable
//! scalar block function handles everything else. With SVE2 the AEAD and
//! secretstream encryptions also run Poly1305 over the ciphertext inside the
//! keystream runs of the chunk after it (`apply_keystream_poly`), on the
//! integer pipes the vector rounds leave idle.

use crate::stream::{BufferToBuffer, InPlace, Sink};
use crate::utils::{SIGMA, load_u32_le, zeroize_bytes};

mod chacha20_soft;

#[cfg(all(target_arch = "aarch64", not(miri)))]
mod chacha20_aarch64;

#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
mod chacha20_neon;
#[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
use chacha20_neon as vector;
#[cfg(target_arch = "x86_64")]
mod chacha20_x86_64;
/// The scalar block function, as an oracle for the tests of the
/// constructions built on this cipher.
#[cfg(test)]
pub(crate) use chacha20_soft::block as scalar_block;
#[cfg(target_arch = "x86_64")]
use chacha20_x86_64 as vector;
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod chacha20_wasm32;
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
use chacha20_wasm32 as vector;

/// One ChaCha20 double round (a column round followed by a diagonal round)
/// of `$x`: the eight quarter rounds spelled out with the backend's `$qr`
/// macro so every index is a compile-time constant, with `$extra` (such as
/// rotation tables) passed through to each.
macro_rules! chacha20_double_round {
    ($qr:ident, $x:ident $(, $extra:ident)*) => {
        $qr!($x, 0, 4, 8, 12 $(, $extra)*);
        $qr!($x, 1, 5, 9, 13 $(, $extra)*);
        $qr!($x, 2, 6, 10, 14 $(, $extra)*);
        $qr!($x, 3, 7, 11, 15 $(, $extra)*);
        $qr!($x, 0, 5, 10, 15 $(, $extra)*);
        $qr!($x, 1, 6, 11, 12 $(, $extra)*);
        $qr!($x, 2, 7, 8, 13 $(, $extra)*);
        $qr!($x, 3, 4, 9, 14 $(, $extra)*);
    };
}
pub(crate) use chacha20_double_round;

/// A vector kernel producing several keystream blocks per run.
#[cfg(dryoc_stream_kernel)]
trait Kernel: Copy + core::fmt::Debug {
    /// Blocks produced per run.
    fn blocks(self) -> usize;

    /// Bytes produced per run.
    #[inline]
    fn chunk(self) -> usize {
        self.blocks() * 64
    }

    /// Blocks to produce in the next run when `blocks` are left, including a
    /// trailing partial one: by default as many as a run holds.
    #[inline]
    fn run_blocks(self, _blocks: usize) -> usize {
        self.blocks()
    }

    /// Shortest remainder, in blocks including a trailing partial one, worth
    /// one more kernel run rather than dependent scalar blocks.
    fn tail_min_blocks(self) -> usize;

    /// XORs the keystream for blocks `counter..` into `output`, reading the
    /// plaintext/ciphertext from `input` (or from `output` itself when
    /// `input` is `None`). `output` must hold whole blocks, at most
    /// [`Kernel::chunk`] bytes; when it holds fewer than [`Kernel::blocks`],
    /// the next block's raw keystream is XORed into `partial` if given
    /// (zero-fill it to receive the keystream itself). The whole chunk is
    /// computed regardless, so shorter outputs cost the same time.
    fn xor_chunk(
        self,
        state: &[u32; 16],
        counter: u64,
        input: Option<&[u8]>,
        output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
    );

    /// Shortest run, in blocks including a trailing partial one, worth
    /// [`Kernel::xor_small`] rather than dependent scalar blocks; by default
    /// the same as for a full run.
    #[inline]
    fn small_min_blocks(self) -> usize {
        self.tail_min_blocks()
    }

    /// Whether [`Kernel::xor_chunk_with_block`] computes the extra block
    /// alongside the lane set rather than after it, which is what makes a
    /// run with a companion block worth choosing over a run and a scalar
    /// block.
    #[inline]
    fn fuses_extra_block(self) -> bool {
        false
    }

    /// Fewest blocks (the head included) worth producing in one fused small
    /// run through the staging buffer rather than as a scalar head block
    /// followed by the data's own path; by default every run that fits.
    #[inline]
    fn fused_head_min_blocks(self) -> usize {
        1
    }

    /// [`Kernel::xor_chunk`] plus one unrelated block: the raw keystream of
    /// block `extra_counter` is XORed into the zero-filled `extra` (passed
    /// together as `(extra_counter, extra)`); by default a scalar block after
    /// the run.
    #[inline]
    fn xor_chunk_with_block(
        self,
        state: &[u32; 16],
        counter: u64,
        input: Option<&[u8]>,
        output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
        (extra_counter, extra): (u64, &mut [u8; 64]),
    ) {
        self.xor_chunk(state, counter, input, output, partial);
        crate::stream::xor_scalar_block(state, extra_counter, extra, chacha20_soft::block);
    }

    /// [`Kernel::xor_chunk`] for runs of at most [`vector::SMALL_BLOCKS`]
    /// blocks (`output` plus `partial`); by default as many runs as the
    /// blocks need, the partial slot filled by the last one.
    #[inline]
    fn xor_small(
        self,
        state: &[u32; 16],
        counter: u64,
        input: Option<&[u8]>,
        mut output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
    ) {
        debug_assert!(output.len() / 64 + usize::from(partial.is_some()) <= vector::SMALL_BLOCKS);
        let mut input = input;
        let mut counter = counter;
        // Split while the remaining blocks plus the partial slot exceed one
        // run, so the last run always has room for the partial slot. Whole
        // blocks only, so a split always has a full run to take.
        loop {
            let left = output.len() / 64 + usize::from(partial.is_some());
            let blocks = self.run_blocks(left);
            if left <= blocks {
                break;
            }
            let chunk = blocks * 64;
            debug_assert!(output.len() >= chunk);
            let (head, rest) = output.split_at_mut(chunk);
            let head_input = match input {
                Some(whole) => {
                    let (head, rest) = whole.split_at(chunk);
                    input = Some(rest);
                    Some(head)
                }
                None => None,
            };
            self.xor_chunk(state, counter, head_input, head, None);
            counter = counter.wrapping_add(blocks as u64);
            output = rest;
        }
        self.xor_chunk(state, counter, input, output, partial);
    }

    /// Blocks to produce in the first run, head included, when the head and
    /// the data are longer than [`vector::SMALL_BLOCKS`]; `None` to produce
    /// the head on its own or as a companion block.
    #[inline]
    fn head_run_blocks(self) -> Option<usize> {
        None
    }

    /// Writes the keystream of block `counter` into the zero-filled `head`,
    /// and continues with the blocks after it as [`Kernel::xor_small`] does,
    /// for at most [`vector::SMALL_BLOCKS`] blocks together. By default the
    /// data is staged through a contiguous buffer, so that one run sees plain
    /// whole blocks.
    #[inline]
    fn xor_small_with_head(
        self,
        state: &[u32; 16],
        counter: u64,
        head: &mut [u8; 64],
        input: Option<&[u8]>,
        output: &mut [u8],
        partial: Option<&mut [u8; 64]>,
    ) {
        let len = output.len();
        let mut staged = [0u8; vector::SMALL_BLOCKS * 64];
        let staged = &mut staged[..64 + len];
        staged[64..].copy_from_slice(input.unwrap_or(&*output));
        self.xor_small(state, counter, None, staged, partial);
        head.copy_from_slice(&staged[..64]);
        output.copy_from_slice(&staged[64..]);
        // Only this prefix of the buffer ever held keystream.
        zeroize_bytes(staged);
    }
}

/// ChaCha20 keystream generator positioned at a block boundary.
///
/// Every call to [`apply_keystream`](Self::apply_keystream) or
/// [`apply_keystream_b2b`](Self::apply_keystream_b2b) starts at the current
/// block and advances the counter by `ceil(len / 64)` blocks: a trailing
/// partial block consumes a whole counter step and its unused keystream is
/// discarded, matching libsodium's `_xor_ic` functions when chained. All
/// callers work in whole blocks, so no partial-block continuity is kept.
///
/// The driver helpers (`apply_head`, `apply_using`, `kernel`, the scalar
/// block, the slice and `zip` helpers) may be out of line at opt-level `z`
/// and `s`, which adds no copy: they only get `&` or `&mut` to `state`,
/// which is wiped on drop, the caller's buffers, and keystream scratch
/// (`partial`, `staged`, `block`) that is wiped once per call.
pub(crate) struct ChaCha20 {
    /// ChaCha20 input words; words 12 and 13 hold the current 64-bit block
    /// counter (low word first) in both layouts. In the IETF layout word 13
    /// is the first nonce word, which a counter carry alters exactly as
    /// libsodium's `chacha20_ietf_ext` primitive (`chacha20_ref.c`) does.
    /// Callers bound message lengths so the carry is never reached: the IETF
    /// AEAD's `2^38 - 64` bound stops at the final block, and the counter is
    /// only ever advanced past it onto a position that is discarded, never
    /// read back. XChaCha20 uses the legacy layout after HChaCha20 (see
    /// `xchacha20_stream`), so its 64-bit counter is the whole contract.
    state: [u32; 16],
}

impl ChaCha20 {
    /// Bytes per run of [`apply_keystream_poly`](Self::apply_keystream_poly).
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    pub(crate) const POLY_CHUNK: usize = vector::POLY_CHUNK;
    /// Most blocks [`prefix_blocks`](Self::prefix_blocks) returns.
    pub(crate) const PREFIX_BLOCKS: usize = 8;

    /// RFC 8439 / libsodium `_ietf` layout: word 12 is the block counter and
    /// words 13..16 hold the 96-bit nonce.
    pub(crate) fn ietf(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        let [k0, k1, k2, k3, k4, k5, k6, k7] = Self::key_words(key);
        Self {
            state: [
                SIGMA[0],
                SIGMA[1],
                SIGMA[2],
                SIGMA[3],
                k0,
                k1,
                k2,
                k3,
                k4,
                k5,
                k6,
                k7,
                counter,
                load_u32_le(&nonce[0..4]),
                load_u32_le(&nonce[4..8]),
                load_u32_le(&nonce[8..12]),
            ],
        }
    }

    /// Original 64-bit counter layout (libsodium `crypto_stream_chacha20` and
    /// the XChaCha20 inner cipher): words 12 and 13 hold the block counter
    /// and words 14..16 the 64-bit nonce.
    pub(crate) fn legacy(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> Self {
        let [k0, k1, k2, k3, k4, k5, k6, k7] = Self::key_words(key);
        Self {
            state: [
                SIGMA[0],
                SIGMA[1],
                SIGMA[2],
                SIGMA[3],
                k0,
                k1,
                k2,
                k3,
                k4,
                k5,
                k6,
                k7,
                counter as u32,
                (counter >> 32) as u32,
                load_u32_le(&nonce[0..4]),
                load_u32_le(&nonce[4..8]),
            ],
        }
    }

    /// The key as eight little-endian words. Spelled out and inlined so the
    /// constructors build the state in place: a separate keyed state array
    /// (filled through a `zip` and `copy_from_slice`) was a stack copy of the
    /// key words, copied again into the result at opt-level `z` and `s` and
    /// never wiped.
    #[inline(always)]
    fn key_words(key: &[u8; 32]) -> [u32; 8] {
        let k = key.as_chunks::<4>().0;
        [
            u32::from_le_bytes(k[0]),
            u32::from_le_bytes(k[1]),
            u32::from_le_bytes(k[2]),
            u32::from_le_bytes(k[3]),
            u32::from_le_bytes(k[4]),
            u32::from_le_bytes(k[5]),
            u32::from_le_bytes(k[6]),
            u32::from_le_bytes(k[7]),
        ]
    }

    /// XORs the keystream from the current block into `data`.
    pub(crate) fn apply_keystream(&mut self, data: &mut [u8]) {
        self.apply(InPlace(data));
    }

    /// Writes `input` XORed with the keystream from the current block into
    /// `output`. The two slices must have the same length.
    pub(crate) fn apply_keystream_b2b(&mut self, input: &[u8], output: &mut [u8]) {
        debug_assert_eq!(input.len(), output.len());
        self.apply(BufferToBuffer { input, output });
    }

    /// Whether [`apply_keystream_poly`](Self::apply_keystream_poly) runs the
    /// stitched kernel on this CPU (SVE2).
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    pub(crate) fn poly_stitched() -> bool {
        matches!(vector::detect(), Some(vector::Kernel::Sve2(_)))
    }

    /// Encrypts `ciphertext[done..]` (from `message[done..]`, or in place)
    /// in whole [`POLY_CHUNK`](Self::POLY_CHUNK)s, each run also absorbing
    /// the chunk of ciphertext before it, `ciphertext[done - POLY_CHUNK..
    /// done]`, into `mac`, which holds the ciphertext up to `mac_done ==
    /// done - POLY_CHUNK`; then absorbs the last chunk with the stitch key's
    /// powers. Returns the new `(done, mac_done)`, equal: everything before
    /// is in `mac`, nothing from there on is encrypted. Returns them
    /// unchanged without the stitched kernel or a whole chunk on either side.
    /// `mac` must be at a block boundary; the cipher always is.
    #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
    pub(crate) fn apply_keystream_poly(
        &mut self,
        message: Option<&[u8]>,
        ciphertext: &mut [u8],
        mut done: usize,
        mac_done: usize,
        mac: &mut crate::poly1305::Poly1305,
    ) -> (usize, usize) {
        const CHUNK: usize = vector::POLY_CHUNK;
        let Some(kernel) = vector::detect() else {
            return (done, mac_done);
        };
        if done < CHUNK
            || done - mac_done != CHUNK
            || ciphertext.len() - done < CHUNK
            || !Self::poly_stitched()
        {
            return (done, mac_done);
        }
        let key = mac.stitch_key();
        while ciphertext.len() - done >= CHUNK {
            let mut lanes = mac.stitch_lanes();
            let (before, rest) = ciphertext.split_at_mut(done);
            let mac_input = &before[done - CHUNK..].as_chunks::<CHUNK>().0[0];
            let output = &mut rest.as_chunks_mut::<CHUNK>().0[0];
            let input = message.map(|m| &m[done..].as_chunks::<CHUNK>().0[0]);
            let stitched = kernel.xor_chunk_poly(
                &self.state,
                self.counter(),
                input,
                output,
                &mut lanes,
                &key.r,
                mac_input,
            );
            debug_assert!(stitched);
            mac.stitch_join(&lanes, &key);
            zeroize::Zeroize::zeroize(&mut lanes);
            self.advance_counter((CHUNK / 64) as u64);
            done += CHUNK;
        }
        mac.stitch_finish(&key, &ciphertext[done - CHUNK..].as_chunks::<CHUNK>().0[0]);
        (done, done)
    }

    /// Encrypts `message` into `ciphertext` (in place when `message` is
    /// `None`) and absorbs the ciphertext into `mac`, which must be at a
    /// block boundary: with the stitched kernel, every chunk's MAC after the
    /// first runs inside the next chunk's keystream run
    /// (`apply_keystream_poly`).
    pub(crate) fn apply_keystream_and_mac(
        &mut self,
        message: Option<&[u8]>,
        ciphertext: &mut [u8],
        mac: &mut crate::poly1305::Poly1305,
    ) {
        #[allow(unused_mut)]
        let (mut done, mut mac_from) = (0, 0);
        #[cfg(all(target_arch = "aarch64", target_endian = "little", not(miri)))]
        if ciphertext.len() >= 2 * Self::POLY_CHUNK && Self::poly_stitched() {
            let first = Self::POLY_CHUNK;
            match message {
                Some(message) => {
                    self.apply_keystream_b2b(&message[..first], &mut ciphertext[..first])
                }
                None => self.apply_keystream(&mut ciphertext[..first]),
            }
            (done, mac_from) = self.apply_keystream_poly(message, ciphertext, first, 0, mac);
        }
        match message {
            Some(message) => self.apply_keystream_b2b(&message[done..], &mut ciphertext[done..]),
            None => self.apply_keystream(&mut ciphertext[done..]),
        }
        mac.update(&ciphertext[mac_from..]);
    }

    /// HChaCha20: the first and last rows of the permuted state, without the
    /// feed-forward.
    #[inline]
    pub(crate) fn hchacha20(
        constants: [u32; 4],
        key: &[u8; 32],
        input: &[u8; 16],
        output: &mut [u8; 32],
    ) {
        #[cfg(target_arch = "x86_64")]
        if let Some(kernel) = vector::HChaCha20::detect() {
            return kernel.run(constants, key, input, output);
        }
        chacha20_soft::hchacha20(constants, key, input, output);
    }

    /// Vector kernel for this run: the best one the CPU supports.
    #[cfg(dryoc_stream_kernel)]
    #[inline]
    fn kernel() -> Option<vector::Kernel> {
        vector::detect()
    }

    /// How many of the next `blocks` blocks of keystream to produce together
    /// when only the first ones are needed at once, as the MAC key is before a
    /// message is decrypted: those that a vector run adds to them for less
    /// than they cost later. Zero if there are none.
    pub(crate) fn prefix_blocks(blocks: usize) -> usize {
        #[cfg(dryoc_stream_kernel)]
        if let Some(kernel) = Self::kernel() {
            let max = Self::PREFIX_BLOCKS
                .min(vector::SMALL_BLOCKS)
                .min(kernel.blocks());
            return if blocks < kernel.fused_head_min_blocks().max(2) {
                0
            } else if blocks <= max {
                blocks
            } else {
                kernel.head_run_blocks().unwrap_or(0)
            };
        }
        let _ = blocks;
        0
    }

    /// Fills the zeroed `prefix` with the next blocks of keystream, for
    /// [`prefix_blocks`](Self::prefix_blocks) blocks with a single run.
    #[inline]
    pub(crate) fn write_prefix(&mut self, prefix: &mut [[u8; 64]]) {
        #[cfg(dryoc_stream_kernel)]
        if let Some(kernel) = Self::kernel()
            && (kernel.small_min_blocks()..=vector::SMALL_BLOCKS.min(kernel.blocks()))
                .contains(&prefix.len())
        {
            let blocks = prefix.len() as u64;
            let output = prefix.as_flattened_mut();
            kernel.xor_small(&self.state, self.counter(), None, output, None);
            self.advance_counter(blocks);
            return;
        }
        self.apply_keystream(prefix.as_flattened_mut());
    }

    /// Writes `input` (or `data` itself) XORed with `keystream`, a prefix
    /// already produced ([`prefix_blocks`](Self::prefix_blocks)), into the front
    /// of `data`, and returns what is left of both.
    #[inline]
    pub(crate) fn xor_prefix<'a, 'b>(
        keystream: &[u8],
        input: Option<&'a [u8]>,
        data: &'b mut [u8],
    ) -> (Option<&'a [u8]>, &'b mut [u8]) {
        let (front, rest) = data.split_at_mut(keystream.len().min(data.len()));
        let keystream = &keystream[..front.len()];
        match input {
            Some(input) => {
                let (input, input_rest) = input.split_at(front.len());
                for ((out, byte), ks) in front.iter_mut().zip(input).zip(keystream) {
                    *out = byte ^ ks;
                }
                (Some(input_rest), rest)
            }
            None => {
                for (byte, ks) in front.iter_mut().zip(keystream) {
                    *byte ^= ks;
                }
                (None, rest)
            }
        }
    }

    /// Writes the raw keystream of the current block into the zero-filled
    /// `head`, then XORs the keystream of the following blocks into `data`.
    /// When the head and the data together fit one small vector run they
    /// share it, so the AEAD constructions get their Poly1305 key block and a
    /// short message for the price of one run instead of two dependent
    /// scalar blocks.
    pub(crate) fn apply_keystream_with_head(&mut self, head: &mut [u8; 64], data: &mut [u8]) {
        self.apply_with_head(head, InPlace(data));
    }

    /// Buffer-to-buffer variant of
    /// [`apply_keystream_with_head`](Self::apply_keystream_with_head).
    pub(crate) fn apply_keystream_b2b_with_head(
        &mut self,
        head: &mut [u8; 64],
        input: &[u8],
        output: &mut [u8],
    ) {
        debug_assert_eq!(input.len(), output.len());
        self.apply_with_head(head, BufferToBuffer { input, output });
    }

    fn apply_with_head<S: Sink>(&mut self, head: &mut [u8; 64], sink: S) {
        #[cfg(dryoc_stream_kernel)]
        {
            self.apply_with_head_using(Self::kernel(), head, sink);
        }
        #[cfg(not(dryoc_stream_kernel))]
        {
            self.apply_head(head);
            self.apply_scalar(sink);
        }
    }

    /// [`apply_with_head`](Self::apply_with_head) with a chosen vector kernel
    /// (`None` for scalar blocks only).
    #[cfg(dryoc_stream_kernel)]
    fn apply_with_head_using<S: Sink>(
        &mut self,
        kernel: Option<vector::Kernel>,
        head: &mut [u8; 64],
        sink: S,
    ) {
        let sink = match kernel {
            Some(kernel) => match self.apply_with_head_fused(kernel, head, sink) {
                Ok(()) => return,
                // The head does not fit the lane set beside the data: make
                // it the companion block of the first run when the kernel
                // computes that alongside the run.
                Err(sink) if kernel.fuses_extra_block() => {
                    match self.apply_with_head_companion(kernel, head, sink) {
                        Ok(()) => return,
                        Err(sink) => sink,
                    }
                }
                Err(sink) => sink,
            },
            None => sink,
        };
        self.apply_head(head);
        self.apply_using(kernel, sink);
    }

    /// Produces `head` as the companion block of the first vector run over
    /// `sink` ([`Kernel::xor_chunk_with_block`]), for data too long
    /// to share a lane set with the head: a sink of one lane set (whole
    /// blocks and a trailing partial one) is finished by that run; a longer
    /// one continues through the normal driver. Hands the untouched sink back
    /// when it is empty.
    #[cfg(dryoc_stream_kernel)]
    fn apply_with_head_companion<S: Sink>(
        &mut self,
        kernel: vector::Kernel,
        head: &mut [u8; 64],
        mut sink: S,
    ) -> Result<(), S> {
        if sink.is_empty() {
            return Err(sink);
        }
        let chunk = kernel.chunk();
        let head_counter = self.counter();
        self.advance_counter(1);
        let len = (sink.len() / 64 * 64).min(chunk);
        // As in `apply_using`: a run with spare lanes also produces the
        // keystream of a trailing partial block.
        let partial_tail = if len < chunk { sink.len() - len } else { 0 };
        let mut partial = [0u8; 64];
        let (input, output) = sink.take(len);
        kernel.xor_chunk_with_block(
            &self.state,
            self.counter(),
            input,
            output,
            (partial_tail > 0).then_some(&mut partial),
            (head_counter, head),
        );
        self.advance_counter((len / 64) as u64);
        if partial_tail > 0 {
            self.advance_counter(1);
            sink.xor(&partial[..partial_tail]);
            zeroize_bytes(&mut partial);
        }
        self.apply_using(Some(kernel), sink);
        Ok(())
    }

    /// Writes the raw keystream of the current block into the zero-filled
    /// `head` and advances past it.
    fn apply_head(&mut self, head: &mut [u8; 64]) {
        chacha20_soft::block(&self.state, self.counter(), head);
        self.advance_counter(1);
    }

    /// Produces `head` and all of `sink` in small vector runs when they fit
    /// ([`vector::SMALL_BLOCKS`] blocks including a trailing partial one), or
    /// `head` with the first blocks of `sink` where the kernel has a run for
    /// that ([`Kernel::head_run_blocks`]). Hands the untouched sink back
    /// otherwise.
    #[cfg(dryoc_stream_kernel)]
    fn apply_with_head_fused<S: Sink>(
        &mut self,
        kernel: vector::Kernel,
        head: &mut [u8; 64],
        mut sink: S,
    ) -> Result<(), S> {
        let len = sink.len();
        let blocks = 1 + len.div_ceil(64);
        if sink.is_empty() || blocks < kernel.fused_head_min_blocks() {
            return Err(sink);
        }
        let (whole, partial_tail) = if blocks <= vector::SMALL_BLOCKS {
            (len / 64 * 64, len % 64)
        } else if let Some(run) = kernel.head_run_blocks() {
            ((run - 1) * 64, 0)
        } else {
            return Err(sink);
        };
        let mut partial = [0u8; 64];
        let (input, output) = sink.take(whole);
        kernel.xor_small_with_head(
            &self.state,
            self.counter(),
            head,
            input,
            output,
            (partial_tail > 0).then_some(&mut partial),
        );
        self.advance_counter(1 + (whole / 64) as u64);
        if partial_tail > 0 {
            self.advance_counter(1);
            sink.xor(&partial[..partial_tail]);
            zeroize_bytes(&mut partial);
        } else if !sink.is_empty() {
            self.apply_using(Some(kernel), sink);
        }
        Ok(())
    }

    fn apply<S: Sink>(&mut self, sink: S) {
        #[cfg(dryoc_stream_kernel)]
        self.apply_using(Self::kernel(), sink);
        #[cfg(not(dryoc_stream_kernel))]
        self.apply_scalar(sink);
    }

    /// [`apply`](Self::apply) with a chosen vector kernel (`None` for scalar
    /// blocks only): whole chunks through the kernel while enough blocks
    /// remain, a short tail through the kernel's small run, the rest through
    /// scalar blocks; a full chunk followed by exactly one more block (whole
    /// or partial) takes that block as the run's companion block when the
    /// kernel fuses it.
    #[cfg(dryoc_stream_kernel)]
    fn apply_using<S: Sink>(&mut self, kernel: Option<vector::Kernel>, mut sink: S) {
        if let Some(kernel) = kernel {
            // A kernel run costs about the same whatever the number of blocks
            // it is asked for, so from `tail_min_blocks` on (or
            // `small_min_blocks`, for a tail that fits a small run) even a
            // partly used one beats a run of dependent scalar blocks.
            loop {
                let blocks = sink.len().div_ceil(64);
                let chunk = kernel.run_blocks(blocks) * 64;
                let small = blocks <= vector::SMALL_BLOCKS;
                let min_blocks = if small {
                    kernel.small_min_blocks()
                } else {
                    kernel.tail_min_blocks()
                };
                if blocks < min_blocks {
                    break;
                }
                let len = (sink.len() / 64 * 64).min(chunk);
                let companion =
                    kernel.fuses_extra_block() && sink.len() > chunk && sink.len() <= chunk + 64;
                // A final run has spare block slots, so it also produces the
                // keystream of a trailing partial block; with a companion
                // block the tail (up to a whole block) comes from that.
                let partial_tail = if companion {
                    sink.len() - chunk
                } else if len < chunk {
                    sink.len() - len
                } else {
                    0
                };
                let mut partial = [0u8; 64];
                let (input, output) = sink.take(len);
                if companion {
                    kernel.xor_chunk_with_block(
                        &self.state,
                        self.counter(),
                        input,
                        output,
                        None,
                        (
                            self.counter().wrapping_add(kernel.blocks() as u64),
                            &mut partial,
                        ),
                    );
                } else if small {
                    kernel.xor_small(
                        &self.state,
                        self.counter(),
                        input,
                        output,
                        (partial_tail > 0).then_some(&mut partial),
                    );
                } else {
                    kernel.xor_chunk(
                        &self.state,
                        self.counter(),
                        input,
                        output,
                        (partial_tail > 0).then_some(&mut partial),
                    );
                }
                self.advance_counter((len / 64) as u64);
                if partial_tail > 0 {
                    self.advance_counter(1);
                    sink.xor(&partial[..partial_tail]);
                    zeroize_bytes(&mut partial);
                }
            }
        }
        self.apply_scalar(sink);
    }

    /// Whole blocks then a trailing partial block, one scalar block at a time.
    fn apply_scalar<S: Sink>(&mut self, mut sink: S) {
        let mut block = [0u8; 64];
        while sink.len() >= 64 {
            chacha20_soft::block(&self.state, self.counter(), &mut block);
            self.advance_counter(1);
            sink.xor(&block);
        }

        let tail = sink.len();
        if tail > 0 {
            chacha20_soft::block(&self.state, self.counter(), &mut block);
            self.advance_counter(1);
            sink.xor(&block[..tail]);
        }
        zeroize_bytes(&mut block);
    }

    /// The 64-bit block counter held in words 12 and 13.
    #[inline]
    fn counter(&self) -> u64 {
        u64::from(self.state[12]) | (u64::from(self.state[13]) << 32)
    }

    #[inline]
    fn advance_counter(&mut self, blocks: u64) {
        // Wraps like the lane counters of the vector kernels. In the IETF
        // layout a carry out of word 12 alters the first nonce word exactly
        // as libsodium's reference implementation does; wrapping past the
        // final block (`u64::MAX`, reachable only with an all-`ff` nonce
        // prefix) lands on a discarded position that the bounded callers
        // never read, so no keystream can be reused.
        let counter = self.counter().wrapping_add(blocks);
        self.state[12] = counter as u32;
        self.state[13] = (counter >> 32) as u32;
    }
}

impl Drop for ChaCha20 {
    fn drop(&mut self) {
        crate::utils::zeroize_u32s(&mut self.state);
    }
}

#[cfg(test)]
mod tests {
    use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
    use chacha20::{ChaCha20 as RustCryptoChaCha20, ChaCha20Legacy};

    use super::*;
    use crate::test_prelude::*;
    use crate::utils::test_util::hex;
    const LENS: [usize; 15] = [
        0, 1, 63, 64, 65, 255, 256, 257, 511, 512, 513, 1023, 1024, 4096, 65536,
    ];

    /// RFC 8439 section 2.3.2: the block function test vector.
    #[test]
    fn test_rfc8439_block() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = hex("000000090000004a00000000").try_into().unwrap();
        let expected = hex(concat!(
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e",
            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
        ));

        let cipher = ChaCha20::ietf(&key, &nonce, 1);
        let mut block = [0u8; 64];
        chacha20_soft::block(&cipher.state, cipher.counter(), &mut block);
        assert_eq!(block.to_vec(), expected);

        let mut cipher = ChaCha20::ietf(&key, &nonce, 1);
        let mut keystream = [0u8; 64];
        cipher.apply_keystream(&mut keystream);
        assert_eq!(keystream.to_vec(), expected);
        assert_eq!(cipher.counter(), 2 | (0x0900_0000 << 32));
    }

    /// RFC 8439 section 2.4.2: encryption starting at block 1.
    #[test]
    fn test_rfc8439_encryption() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = hex("000000000000004a00000000").try_into().unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one \
                          tip for the future, sunscreen would be it.";
        let expected = hex(concat!(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b",
            "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8",
            "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736",
            "5af90bbf74a35be6b40b8eedf2785e42874d",
        ));
        assert_eq!(plaintext.len(), 114);

        let mut cipher = ChaCha20::ietf(&key, &nonce, 1);
        let mut in_place = plaintext.to_vec();
        cipher.apply_keystream(&mut in_place);
        assert_eq!(in_place, expected);
        // The partial second block still consumed a whole counter step.
        assert_eq!(cipher.counter(), 3);

        let mut cipher = ChaCha20::ietf(&key, &nonce, 1);
        let mut b2b = vec![0u8; plaintext.len()];
        cipher.apply_keystream_b2b(plaintext, &mut b2b);
        assert_eq!(b2b, expected);
    }

    fn rustcrypto_ietf(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
        let mut cipher = RustCryptoChaCha20::new(key.into(), nonce.into());
        cipher.seek(u64::from(counter) * 64);
        cipher.apply_keystream(data);
    }

    fn rustcrypto_legacy(key: &[u8; 32], nonce: &[u8; 8], counter: u64, data: &mut [u8]) {
        let mut cipher = ChaCha20Legacy::new(key.into(), nonce.into());
        cipher.seek(counter * 64);
        cipher.apply_keystream(data);
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len as u32).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// The legacy layout carries the block counter from word 12 into word
    /// 13, which the IETF layout treats as nonce.
    #[test]
    fn test_legacy_counter_carries_into_word_13() {
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 8];
        for start in [u64::from(u32::MAX) - 2, u64::from(u32::MAX), (1 << 40) - 1] {
            for len in [1, 64, 65, 3 * 64, 4 * 64 + 5, 9 * 64 - 1] {
                let plaintext = pattern(len);
                let mut expected = plaintext.clone();
                rustcrypto_legacy(&key, &nonce, start, &mut expected);

                let mut cipher = ChaCha20::legacy(&key, &nonce, start);
                let mut actual = plaintext.clone();
                cipher.apply_keystream(&mut actual);
                assert_eq!(actual, expected, "start {start}, len {len}");
                assert_eq!(cipher.counter(), start + len.div_ceil(64) as u64);
            }
        }
    }

    #[test]
    fn test_ietf_matches_rustcrypto_at_every_length() {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 3 + 1) as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| (i * 5 + 7) as u8);
        let nonce_word = u64::from(load_u32_le(&nonce[0..4])) << 32;
        for len in LENS {
            for counter in [0u32, 1, 7] {
                let plaintext = pattern(len);
                let mut expected = plaintext.clone();
                rustcrypto_ietf(&key, &nonce, counter, &mut expected);

                let mut cipher = ChaCha20::ietf(&key, &nonce, counter);
                let mut actual = plaintext.clone();
                cipher.apply_keystream(&mut actual);
                assert_eq!(actual, expected, "in place, len {len}, counter {counter}");
                assert_eq!(
                    cipher.counter(),
                    nonce_word | (u64::from(counter) + len.div_ceil(64) as u64)
                );

                let mut cipher = ChaCha20::ietf(&key, &nonce, counter);
                let mut actual = vec![0u8; len];
                cipher.apply_keystream_b2b(&plaintext, &mut actual);
                assert_eq!(actual, expected, "b2b, len {len}, counter {counter}");
            }
        }
    }

    /// `apply_keystream_and_mac` gives the keystream and Poly1305 state of
    /// `apply_keystream` then `update`, buffer to buffer and in place, at
    /// lengths around whole stitched chunks, after a head block and with a
    /// MAC already holding one block, as the secretstream push uses it.
    #[test]
    fn test_apply_keystream_and_mac_matches_sequential() {
        use crate::poly1305::{Key as MacKey, Poly1305};
        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let mut mac_key = MacKey::default();
        mac_key.copy_from_slice(&[0x5au8; 32]);
        for len in [0, 100, 1023, 1024, 1025, 1536, 1537, 3000, 8192] {
            let message = pattern(len);
            for in_place in [false, true] {
                let mut reference = ChaCha20::ietf(&key, &nonce, 2);
                let mut expected = message.clone();
                reference.apply_keystream(&mut expected);
                let mut expected_mac = Poly1305::new(&mac_key);
                expected_mac.update(&[7u8; 64]);
                expected_mac.update(&expected);
                let expected_tag = expected_mac.finalize_to_array();

                let mut cipher = ChaCha20::ietf(&key, &nonce, 2);
                let mut mac = Poly1305::new(&mac_key);
                mac.update(&[7u8; 64]);
                let mut ciphertext = if in_place {
                    message.clone()
                } else {
                    vec![0u8; len]
                };
                let input = (!in_place).then_some(&message[..]);
                cipher.apply_keystream_and_mac(input, &mut ciphertext, &mut mac);
                assert_eq!(ciphertext, expected, "len {len}, in place {in_place}");
                assert_eq!(
                    mac.finalize_to_array(),
                    expected_tag,
                    "len {len}, in place {in_place}"
                );
                // The cipher continues right after the data.
                let mut next = [0u8; 64];
                let mut expected_next = [0u8; 64];
                cipher.apply_keystream(&mut next);
                reference.apply_keystream(&mut expected_next);
                assert_eq!(next, expected_next, "len {len}");
            }
        }
    }

    /// Chained calls continue at the next block, like libsodium's `_xor_ic`
    /// with an advanced initial counter.
    #[test]
    fn test_chained_calls_advance_by_whole_blocks() {
        let key = [0x11u8; 32];
        let nonce = [0x22u8; 12];
        let mut expected = vec![0u8; 32 + 64 + 100 + 4096];
        rustcrypto_ietf(&key, &nonce, 0, &mut expected[..32]);
        rustcrypto_ietf(&key, &nonce, 1, &mut expected[32..96]);
        rustcrypto_ietf(&key, &nonce, 2, &mut expected[96..196]);
        rustcrypto_ietf(&key, &nonce, 4, &mut expected[196..]);

        let mut cipher = ChaCha20::ietf(&key, &nonce, 0);
        let mut actual = vec![0u8; expected.len()];
        cipher.apply_keystream(&mut actual[..32]);
        cipher.apply_keystream(&mut actual[32..96]);
        cipher.apply_keystream(&mut actual[96..196]);
        cipher.apply_keystream(&mut actual[196..]);
        assert_eq!(actual, expected);
    }

    #[cfg(dryoc_native_tests)]
    mod libsodium {
        use libc::c_ulonglong;

        use super::*;

        fn sodium_ietf(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
            crate::native_test_util::init();
            // SAFETY: the buffers are valid for the given lengths and libsodium
            // permits `c == m`.
            let rc = unsafe {
                libsodium_sys::crypto_stream_chacha20_ietf_xor_ic(
                    data.as_mut_ptr(),
                    data.as_ptr(),
                    data.len() as c_ulonglong,
                    nonce.as_ptr(),
                    counter,
                    key.as_ptr(),
                )
            };
            assert_eq!(rc, 0);
        }

        fn sodium_legacy(key: &[u8; 32], nonce: &[u8; 8], counter: u64, data: &mut [u8]) {
            crate::native_test_util::init();
            // SAFETY: the buffers are valid for the given lengths and libsodium
            // permits `c == m`.
            let rc = unsafe {
                libsodium_sys::crypto_stream_chacha20_xor_ic(
                    data.as_mut_ptr(),
                    data.as_ptr(),
                    data.len() as c_ulonglong,
                    nonce.as_ptr(),
                    counter,
                    key.as_ptr(),
                )
            };
            assert_eq!(rc, 0);
        }

        #[test]
        fn test_matches_libsodium_stream_chacha20() {
            let key: [u8; 32] = core::array::from_fn(|i| (i * 11 + 3) as u8);
            let ietf_nonce: [u8; 12] = core::array::from_fn(|i| (i * 13 + 5) as u8);
            let legacy_nonce: [u8; 8] = core::array::from_fn(|i| (i * 17 + 9) as u8);
            for len in LENS {
                let plaintext = pattern(len);

                let mut expected = plaintext.clone();
                sodium_ietf(&key, &ietf_nonce, 3, &mut expected);
                let mut actual = vec![0u8; len];
                ChaCha20::ietf(&key, &ietf_nonce, 3).apply_keystream_b2b(&plaintext, &mut actual);
                assert_eq!(actual, expected, "ietf, len {len}");

                let counter = u64::from(u32::MAX) - 1;
                let mut expected = plaintext.clone();
                sodium_legacy(&key, &legacy_nonce, counter, &mut expected);
                let mut actual = plaintext.clone();
                ChaCha20::legacy(&key, &legacy_nonce, counter).apply_keystream(&mut actual);
                assert_eq!(actual, expected, "legacy, len {len}");
            }
        }

        /// libsodium's keystream for the IETF layout positioned at `counter`
        /// past the 32-bit boundary. `crypto_stream_chacha20_ietf_xor_ic`
        /// itself aborts (`sodium_misuse`) when `counter + blocks` exceeds
        /// `2^32`, so the carry into the first nonce word is checked through
        /// the legacy function, whose 64-bit counter occupies exactly those
        /// two words: legacy `(nonce[4..], counter | nonce_word_0 << 32)`.
        fn sodium_ietf_carrying(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
            let start = u64::from(counter) | (u64::from(load_u32_le(&nonce[..4])) << 32);
            sodium_legacy(key, nonce[4..].try_into().unwrap(), start, data);
        }

        /// Both layouts across their counter wraps against libsodium: legacy
        /// from 0, `u32::MAX` (carry into word 13) and `u64::MAX` (wrap to
        /// 0); IETF from `u32::MAX`, with a plain and an all-`ff` nonce (so
        /// the packed counter passes `u64::MAX`). Past its final block the
        /// IETF layout is checked against libsodium's internal
        /// `chacha20_ietf_ext` primitive, which carries word 12 into word 13
        /// (`chacha20_ref.c`); no public dryoc API reaches that carry (the
        /// IETF AEAD's `2^38 - 64` bound stops at the final block), so this
        /// pins the shared 64-bit driver, not a public contract. The final
        /// block itself is also checked against the public
        /// `crypto_stream_chacha20_ietf_xor_ic` (the last position it accepts
        /// before `sodium_misuse`).
        #[test]
        fn test_counter_wraps_match_libsodium() {
            let key: [u8; 32] = core::array::from_fn(|i| (i * 11 + 3) as u8);
            let legacy_nonce: [u8; 8] = core::array::from_fn(|i| (i * 17 + 9) as u8);
            let lens = [1usize, 64, 65, 128, 129, 192, 193, 640, 641, 4096 + 3];
            for start in [0u64, u64::from(u32::MAX), u64::MAX] {
                for len in lens {
                    let plaintext = pattern(len);
                    let mut expected = plaintext.clone();
                    sodium_legacy(&key, &legacy_nonce, start, &mut expected);
                    let mut actual = plaintext.clone();
                    let mut cipher = ChaCha20::legacy(&key, &legacy_nonce, start);
                    cipher.apply_keystream(&mut actual);
                    assert_eq!(actual, expected, "legacy from {start}, len {len}");
                    assert_eq!(
                        cipher.counter(),
                        start.wrapping_add(len.div_ceil(64) as u64),
                        "legacy counter from {start}, len {len}"
                    );
                }
            }
            for nonce in [
                core::array::from_fn::<u8, 12, _>(|i| (i * 13 + 5) as u8),
                [0xffu8; 12],
            ] {
                for len in lens {
                    let plaintext = pattern(len);
                    let mut expected = plaintext.clone();
                    sodium_ietf_carrying(&key, &nonce, u32::MAX, &mut expected);
                    if len <= 64 {
                        let mut ietf = plaintext.clone();
                        sodium_ietf(&key, &nonce, u32::MAX, &mut ietf);
                        assert_eq!(ietf, expected, "libsodium ietf vs legacy, len {len}");
                    }
                    let mut actual = vec![0u8; len];
                    let mut cipher = ChaCha20::ietf(&key, &nonce, u32::MAX);
                    cipher.apply_keystream_b2b(&plaintext, &mut actual);
                    assert_eq!(actual, expected, "ietf nonce {nonce:02x?}, len {len}");
                    let start = u64::from(u32::MAX) | (u64::from(load_u32_le(&nonce[..4])) << 32);
                    assert_eq!(
                        cipher.counter(),
                        start.wrapping_add(len.div_ceil(64) as u64),
                        "ietf counter nonce {nonce:02x?}, len {len}"
                    );
                }
            }
        }
    }

    /// Fixed legacy-layout keystream: RFC 8439 A.1 vectors #1 and #2 (zero
    /// key and nonce, blocks 0 and 1, where both layouts coincide), then two
    /// blocks from `u32::MAX` and from `u64::MAX` as produced by libsodium's
    /// `crypto_stream_chacha20_xor_ic` for key `00..1f` and nonce
    /// `0000000000000002`.
    #[test]
    fn test_legacy_keystream_known_answers() {
        let vectors: [([u8; 32], [u8; 8], u64, &str); 3] = [
            (
                [0u8; 32],
                [0u8; 8],
                0,
                concat!(
                    "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
                    "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
                    "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed",
                    "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f",
                ),
            ),
            (
                core::array::from_fn(|i| i as u8),
                [0, 0, 0, 0, 0, 0, 0, 2],
                u64::from(u32::MAX),
                concat!(
                    "36f3a4a53e1de56d413c81b785ebfb49875b1d31c10a83523c3db1652d95e0c6",
                    "72aca60c51443934a3c2102d80233b5b35096269aba63b6d1416a697a40e0c51",
                    "5deb945a50cf0c407fa1dde08ff12d97ae94412641d731eb750ce30ea92c587d",
                    "253072746ab78e16af0e18d5e3e18cc7f55fb26299a7fcbd8dad4606ed731de7",
                ),
            ),
            (
                core::array::from_fn(|i| i as u8),
                [0, 0, 0, 0, 0, 0, 0, 2],
                u64::MAX,
                concat!(
                    "f3195589f5e2624bf4108275a1e213a3f08b2c735ffbab6fa1949c5e0498e055",
                    "d9d56336aac551ff23f64d6cd332dcde7a89c4edd2924aa608b5afaf6c995760",
                    "129d17a79b52f1b2be1c6d8dfcc83b501998267a2ebf61a5d88866db84806aaf",
                    "e566443ba12f8a725e8776210f4a56d10f9ed7a751f92fa26878f90f3defcce7",
                ),
            ),
        ];
        for (key, nonce, start, expected) in vectors {
            let expected = hex(expected);
            let mut keystream = [0u8; 128];
            let mut cipher = ChaCha20::legacy(&key, &nonce, start);
            cipher.apply_keystream(&mut keystream);
            assert_eq!(keystream.to_vec(), expected, "one call from {start}");
            assert_eq!(cipher.counter(), start.wrapping_add(2));

            // Block by block through the scalar block function.
            let mut block = [0u8; 64];
            let cipher = ChaCha20::legacy(&key, &nonce, start);
            chacha20_soft::block(&cipher.state, start, &mut block);
            assert_eq!(block.to_vec(), expected[..64], "block {start}");
            chacha20_soft::block(&cipher.state, start.wrapping_add(1), &mut block);
            assert_eq!(block.to_vec(), expected[64..], "block {start} + 1");
        }
    }

    #[cfg(dryoc_stream_kernel)]
    mod vector_path {
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        use wasm_bindgen_test::wasm_bindgen_test as test;

        use super::*;
        use crate::stream::test_util::{check_kernel_chunk, xor_scalar_blocks};

        /// Every kernel the CPU supports. Every little-endian AArch64 CPU
        /// has NEON; an x86-64 CPU without AVX2 leaves this empty and the
        /// driver tests below cover the scalar path only.
        fn kernels() -> Vec<vector::Kernel> {
            let kernels = vector::Kernel::all();
            #[cfg(target_arch = "aarch64")]
            assert!(!kernels.is_empty(), "NEON path must run on this machine");
            kernels
        }

        /// Keystream for blocks `counter..` (wrapping) computed with the
        /// scalar block function only, XORed into `data`.
        fn scalar_xor(state: &[u32; 16], counter: u64, data: &mut [u8]) {
            xor_scalar_blocks(chacha20_soft::block, state, counter, data);
        }

        /// One chunk of each kernel against the scalar block function; the
        /// counters straddling the 32-bit boundary check the carry into
        /// word 13.
        #[test]
        fn test_kernel_chunk_matches_scalar_blocks() {
            let cipher = ChaCha20::legacy(&[0x11u8; 32], &[0x22u8; 8], 0);
            for kernel in kernels() {
                check_kernel_chunk(
                    &kernel,
                    kernel.blocks(),
                    &cipher.state,
                    chacha20_soft::block,
                    |counter, input, output, partial| {
                        kernel.xor_chunk(&cipher.state, counter, input, output, partial)
                    },
                );
            }
        }

        /// The small run of each kernel, for the two blocks that have a path
        /// of their own on NEON and for as many as a small run holds.
        #[test]
        fn test_kernel_small_run_matches_scalar_blocks() {
            let cipher = ChaCha20::legacy(&[0x11u8; 32], &[0x22u8; 8], 0);
            for kernel in kernels() {
                for blocks in [2, vector::SMALL_BLOCKS.min(kernel.blocks())] {
                    check_kernel_chunk(
                        &(kernel, "small run"),
                        blocks,
                        &cipher.state,
                        chacha20_soft::block,
                        |counter, input, output, partial| {
                            kernel.xor_small(&cipher.state, counter, input, output, partial)
                        },
                    );
                }
            }
        }

        /// Every kernel the CPU supports plus the scalar-only path, each
        /// driven through the production driver.
        fn drivers() -> Vec<Option<vector::Kernel>> {
            let mut drivers = vec![None];
            drivers.extend(kernels().into_iter().map(Some));
            drivers
        }

        /// Lengths around every kernel's chunk and tail thresholds, so the
        /// bulk, partial-slot and scalar-tail paths are all crossed.
        fn threshold_lens() -> Vec<usize> {
            let mut lens: Vec<usize> = LENS.into();
            lens.extend([31, 127, 128, 200, 1024 + 32]);
            lens.extend((0..=vector::SMALL_BLOCKS).flat_map(|b| [b * 64, b * 64 + 1, b * 64 + 63]));
            for kernel in kernels() {
                let tail_min = kernel.tail_min_blocks() * 64;
                let chunk = kernel.chunk();
                lens.extend([
                    tail_min.saturating_sub(65),
                    tail_min.saturating_sub(64),
                    tail_min.saturating_sub(63),
                    tail_min - 1,
                    tail_min,
                    tail_min + 32,
                    tail_min + 33,
                    chunk - 65,
                    chunk - 64,
                    chunk - 63,
                    chunk - 1,
                    chunk,
                    chunk + 1,
                    chunk + 31,
                    chunk + 63,
                    chunk + 64,
                    chunk + 65,
                    chunk + tail_min - 64,
                    chunk + tail_min - 1,
                    chunk + tail_min + 32,
                    2 * chunk - 64,
                    2 * chunk + 1,
                    2 * chunk + 32,
                    2 * chunk + 64,
                    2 * chunk + 65,
                ]);
            }
            lens.sort_unstable();
            lens.dedup();
            lens
        }

        /// The driver must XOR exactly the scalar keystream for blocks
        /// `counter..` and advance the counter by `ceil(len / 64)` whichever
        /// kernel it runs (or none), in place and buffer to buffer.
        #[test]
        fn test_driver_matches_scalar_keystream_for_every_kernel() {
            let key = [0x33u8; 32];
            let nonce = [0x44u8; 8];
            let lens = threshold_lens();
            for kernel in drivers() {
                for &len in &lens {
                    let plaintext = pattern(len);
                    let cipher = ChaCha20::legacy(&key, &nonce, 5);
                    let mut expected = plaintext.clone();
                    scalar_xor(&cipher.state, cipher.counter(), &mut expected);
                    let expected_counter = 5 + len.div_ceil(64) as u64;

                    let mut cipher = ChaCha20::legacy(&key, &nonce, 5);
                    let mut actual = plaintext.clone();
                    cipher.apply_using(kernel, InPlace(&mut actual));
                    assert_eq!(actual, expected, "{kernel:?} in place, len {len}");
                    assert_eq!(
                        cipher.counter(),
                        expected_counter,
                        "{kernel:?} counter, len {len}"
                    );

                    let mut cipher = ChaCha20::legacy(&key, &nonce, 5);
                    let mut actual = vec![0u8; len];
                    cipher.apply_using(
                        kernel,
                        BufferToBuffer {
                            input: &plaintext,
                            output: &mut actual,
                        },
                    );
                    assert_eq!(actual, expected, "{kernel:?} b2b, len {len}");
                    assert_eq!(
                        cipher.counter(),
                        expected_counter,
                        "{kernel:?} counter, len {len}"
                    );
                }
            }
        }

        /// The head-block driver must equal the scalar keystream for block
        /// `counter` (the head) followed by the data, for every kernel and
        /// every data length around the fused-run and kernel thresholds
        /// (including no data at all).
        #[test]
        fn test_head_driver_matches_scalar_keystream_for_every_kernel() {
            let key = [0x77u8; 32];
            let nonce = [0x88u8; 8];
            let lens = threshold_lens();
            for kernel in drivers() {
                for &len in &lens {
                    let plaintext = pattern(len);
                    let cipher = ChaCha20::legacy(&key, &nonce, 3);
                    let mut expected_head = [0u8; 64];
                    chacha20_soft::block(&cipher.state, 3, &mut expected_head);
                    let mut expected = plaintext.clone();
                    scalar_xor(&cipher.state, 4, &mut expected);
                    let expected_counter = 4 + len.div_ceil(64) as u64;

                    let mut head = [0u8; 64];
                    let mut in_place = plaintext.clone();
                    let mut cipher = ChaCha20::legacy(&key, &nonce, 3);
                    cipher.apply_with_head_using(kernel, &mut head, InPlace(&mut in_place));
                    assert_eq!(head, expected_head, "{kernel:?} in place head, len {len}");
                    assert_eq!(in_place, expected, "{kernel:?} in place, len {len}");
                    assert_eq!(
                        cipher.counter(),
                        expected_counter,
                        "{kernel:?} counter, len {len}"
                    );

                    let mut head = [0u8; 64];
                    let mut b2b = vec![0u8; len];
                    let mut cipher = ChaCha20::legacy(&key, &nonce, 3);
                    cipher.apply_with_head_using(
                        kernel,
                        &mut head,
                        BufferToBuffer {
                            input: &plaintext,
                            output: &mut b2b,
                        },
                    );
                    assert_eq!(head, expected_head, "{kernel:?} b2b head, len {len}");
                    assert_eq!(b2b, expected, "{kernel:?} b2b, len {len}");
                    assert_eq!(
                        cipher.counter(),
                        expected_counter,
                        "{kernel:?} counter, len {len}"
                    );
                }
            }
        }

        /// The public entry points pick a kernel on this machine and equal
        /// the driver forced to that kernel, output and counter, with and
        /// without a head block, in place and buffer to buffer.
        #[test]
        fn test_default_dispatch_uses_detected_kernel() {
            let kernel = ChaCha20::kernel();
            #[cfg(target_arch = "aarch64")]
            assert!(kernel.is_some(), "NEON path must run on this machine");
            let key = [0x99u8; 32];
            let nonce = [0xaau8; 8];
            for len in [0, 1, 63, 64, 65, 200, 1024 + 32] {
                let plaintext = pattern(len);
                let mut expected_head = [0u8; 64];
                let mut expected = plaintext.clone();
                let mut forced = ChaCha20::legacy(&key, &nonce, 9);
                forced.apply_with_head_using(kernel, &mut expected_head, InPlace(&mut expected));

                let mut head = [0u8; 64];
                let mut in_place = plaintext.clone();
                let mut cipher = ChaCha20::legacy(&key, &nonce, 9);
                cipher.apply_keystream_with_head(&mut head, &mut in_place);
                assert_eq!(
                    (head, &in_place, cipher.counter()),
                    (expected_head, &expected, forced.counter()),
                    "head, len {len}"
                );

                let mut head = [0u8; 64];
                let mut b2b = vec![0u8; len];
                let mut cipher = ChaCha20::legacy(&key, &nonce, 9);
                cipher.apply_keystream_b2b_with_head(&mut head, &plaintext, &mut b2b);
                assert_eq!(
                    (head, &b2b, cipher.counter()),
                    (expected_head, &expected, forced.counter()),
                    "b2b head, len {len}"
                );

                let mut expected = plaintext.clone();
                let mut forced = ChaCha20::legacy(&key, &nonce, 9);
                forced.apply_using(kernel, InPlace(&mut expected));
                let mut in_place = plaintext.clone();
                let mut cipher = ChaCha20::legacy(&key, &nonce, 9);
                cipher.apply_keystream(&mut in_place);
                assert_eq!(
                    (&in_place, cipher.counter()),
                    (&expected, forced.counter()),
                    "len {len}"
                );
                let mut b2b = vec![0u8; len];
                let mut cipher = ChaCha20::legacy(&key, &nonce, 9);
                cipher.apply_keystream_b2b(&plaintext, &mut b2b);
                assert_eq!(
                    (&b2b, cipher.counter()),
                    (&expected, forced.counter()),
                    "b2b, len {len}"
                );
            }
        }

        /// Which state words hold the counter: the legacy layout's 64-bit
        /// counter, or the IETF layout's 32-bit counter whose carry lands in
        /// the first nonce word (word 13) as in libsodium's reference
        /// implementation, so both are positioned by one packed 64-bit value.
        #[derive(Clone, Copy, Debug)]
        enum Layout {
            Legacy,
            Ietf,
        }

        impl Layout {
            fn at(self, start: u64) -> ChaCha20 {
                let key = [0x5au8; 32];
                match self {
                    Layout::Legacy => ChaCha20::legacy(&key, &[0x66u8; 8], start),
                    Layout::Ietf => {
                        let mut nonce = [0x77u8; 12];
                        nonce[..4].copy_from_slice(&((start >> 32) as u32).to_le_bytes());
                        ChaCha20::ietf(&key, &nonce, start as u32)
                    }
                }
            }
        }

        /// Start counters for a kernel of `blocks` blocks per run whose runs
        /// cross the 32-bit boundary (the carry into word 13) and the 64-bit
        /// boundary (the wrap to 0): inside the second run, inside the first
        /// run, and at the first lane of a run.
        fn wrap_starts(blocks: u64) -> [u64; 6] {
            let low = u64::from(u32::MAX);
            [
                low - (blocks + 1),
                low - 1,
                low,
                u64::MAX - (blocks + 1),
                u64::MAX - blocks,
                u64::MAX - 1,
            ]
        }

        /// The driver forced to `kernel` on `layout` from counter `start`
        /// over `len` bytes must XOR exactly the scalar keystream of blocks
        /// `start..` (wrapping) and land on `start + ceil(len / 64)`: one
        /// shot in place and buffer to buffer, split at block boundaries so
        /// the wrap falls in either call, and with a head block at `start`
        /// followed by the data from `start + 1`.
        fn check_driver_across_wrap(
            kernel: Option<vector::Kernel>,
            layout: Layout,
            start: u64,
            len: usize,
        ) {
            let plaintext = pattern(len);
            let reference = layout.at(start);
            let mut expected = plaintext.clone();
            scalar_xor(&reference.state, start, &mut expected);
            let blocks = len.div_ceil(64) as u64;
            let end = start.wrapping_add(blocks);
            let ctx = format!("{kernel:?} {layout:?} from {start:#x}, len {len}");

            let mut cipher = layout.at(start);
            let mut actual = plaintext.clone();
            cipher.apply_using(kernel, InPlace(&mut actual));
            assert_eq!(actual, expected, "{ctx}, in place");
            assert_eq!(cipher.counter(), end, "{ctx}, in place counter");

            let mut cipher = layout.at(start);
            let mut actual = vec![0u8; len];
            cipher.apply_using(
                kernel,
                BufferToBuffer {
                    input: &plaintext,
                    output: &mut actual,
                },
            );
            assert_eq!(actual, expected, "{ctx}, b2b");
            assert_eq!(cipher.counter(), end, "{ctx}, b2b counter");

            let mut splits = vec![64, len / 128 * 64];
            if let Some(kernel) = kernel {
                splits.extend([kernel.chunk() - 64, kernel.chunk()]);
            }
            for split in splits.into_iter().filter(|&split| split > 0 && split < len) {
                let mut cipher = layout.at(start);
                let mut actual = plaintext.clone();
                cipher.apply_using(kernel, InPlace(&mut actual[..split]));
                cipher.apply_using(kernel, InPlace(&mut actual[split..]));
                assert_eq!(actual, expected, "{ctx}, split {split}");
                assert_eq!(cipher.counter(), end, "{ctx}, split {split} counter");
            }

            let mut expected_head = [0u8; 64];
            chacha20_soft::block(&reference.state, start, &mut expected_head);
            let mut expected_data = plaintext.clone();
            scalar_xor(&reference.state, start.wrapping_add(1), &mut expected_data);
            let head_end = start.wrapping_add(1 + blocks);

            let mut cipher = layout.at(start);
            let mut head = [0u8; 64];
            let mut actual = plaintext.clone();
            cipher.apply_with_head_using(kernel, &mut head, InPlace(&mut actual));
            assert_eq!(head, expected_head, "{ctx}, in place head");
            assert_eq!(actual, expected_data, "{ctx}, in place after head");
            assert_eq!(cipher.counter(), head_end, "{ctx}, in place head counter");

            let mut cipher = layout.at(start);
            let mut head = [0u8; 64];
            let mut actual = vec![0u8; len];
            cipher.apply_with_head_using(
                kernel,
                &mut head,
                BufferToBuffer {
                    input: &plaintext,
                    output: &mut actual,
                },
            );
            assert_eq!(head, expected_head, "{ctx}, b2b head");
            assert_eq!(actual, expected_data, "{ctx}, b2b after head");
            assert_eq!(cipher.counter(), head_end, "{ctx}, b2b head counter");
        }

        /// Every kernel (and the scalar path) on both layouts, from every
        /// start in [`wrap_starts`], over the lengths around the kernel
        /// thresholds up to two chunks and a block.
        #[test]
        fn test_driver_matches_scalar_keystream_across_counter_wraps() {
            let max_chunk = kernels().iter().map(|k| k.chunk()).max().unwrap_or(64);
            let lens: Vec<usize> = threshold_lens()
                .into_iter()
                .filter(|&len| len <= 2 * max_chunk + 65)
                // Other tests cover every dispatch threshold. Under Miri,
                // combine counter wraps with empty, partial and full blocks,
                // one kernel chunk and a run that spans two chunks.
                .filter(|&len| {
                    !cfg!(miri)
                        || [
                            0,
                            1,
                            64,
                            65,
                            max_chunk - 1,
                            max_chunk,
                            max_chunk + 1,
                            2 * max_chunk + 65,
                        ]
                        .contains(&len)
                })
                .collect();
            for kernel in drivers() {
                let blocks = kernel.map_or(1, |kernel| kernel.blocks() as u64);
                for start in wrap_starts(blocks) {
                    for layout in [Layout::Legacy, Layout::Ietf] {
                        for &len in &lens {
                            check_driver_across_wrap(kernel, layout, start, len);
                        }
                    }
                }
            }
        }

        /// Every data length from one byte to a chunk and a block, for every
        /// kernel on both layouts, from the starts that put the 32-bit and
        /// 64-bit wraps inside the first run (second block).
        #[test]
        fn test_driver_every_length_to_a_chunk_across_counter_wraps() {
            for kernel in kernels() {
                for start in [u64::from(u32::MAX) - 1, u64::MAX - 1] {
                    for layout in [Layout::Legacy, Layout::Ietf] {
                        // Native tests sweep every byte; Miri keeps both
                        // sides of every block and kernel boundary.
                        for len in (1..=kernel.chunk() + 64)
                            .filter(|len| !cfg!(miri) || matches!(len % 64, 0 | 1 | 63))
                        {
                            check_driver_across_wrap(Some(kernel), layout, start, len);
                        }
                    }
                }
            }
        }
    }
}
