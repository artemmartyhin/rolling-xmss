//! The scheme the project started from: WOTS+ with checksum chains and 32-byte hash values under a Merkle
//! tree. Its verifiers are the contracts in `earlier/`; the account does not use it.

use crate::{be32, keccak, H};

pub(crate) const W: u32 = 16; // Winternitz parameter: each chain encodes one nibble (0..15)
pub(crate) const LEN1: usize = 64; // 256-bit message = 64 nibbles
pub(crate) const LEN2: usize = 3; // checksum ≤ 64*15 = 960 < 16^3
pub(crate) const LEN: usize = LEN1 + LEN2; // 67 chains

/// Tweakable hash: T(pubSeed, leaf, chain, step, x) = keccak256(pubSeed ‖ leaf ‖ chain ‖ step ‖ x), all u32 big-endian.
pub(crate) fn t(pub_seed: &H, leaf: u32, chain: u32, step: u32, x: &H) -> H {
    keccak(&[pub_seed, &be32(leaf), &be32(chain), &be32(step), x])
}
/// Walk a chain `steps` times starting at position `start`.
pub(crate) fn chain(pub_seed: &H, leaf: u32, chain_idx: u32, start: u32, steps: u32, mut x: H) -> H {
    for j in start..start + steps {
        x = t(pub_seed, leaf, chain_idx, j, &x);
    }
    x
}
pub(crate) fn sk_i(sk_seed: &H, leaf: u32, i: u32) -> H {
    keccak(&[sk_seed, &be32(leaf), &be32(i)])
}
/// Message → 67 base-16 digits: 64 nibbles (high nibble first) + 3-nibble checksum Σ(15−d_i), big-endian.
pub(crate) fn digits(msg: &H) -> [u8; LEN] {
    let mut d = [0u8; LEN];
    for (i, b) in msg.iter().enumerate() {
        d[2 * i] = b >> 4;
        d[2 * i + 1] = b & 15;
    }
    let csum: u32 = d[..LEN1].iter().map(|&x| (W - 1) - x as u32).sum();
    d[LEN1] = ((csum >> 8) & 15) as u8;
    d[LEN1 + 1] = ((csum >> 4) & 15) as u8;
    d[LEN1 + 2] = (csum & 15) as u8;
    d
}
pub(crate) fn wots_pk(sk_seed: &H, pub_seed: &H, leaf: u32) -> Vec<H> {
    (0..LEN as u32)
        .map(|i| chain(pub_seed, leaf, i, 0, W - 1, sk_i(sk_seed, leaf, i)))
        .collect()
}
/// Compressed public key: keccak256(pubSeed ‖ leaf ‖ pk_0 ‖ … ‖ pk_66).
pub(crate) fn wots_pk_hash(pub_seed: &H, leaf: u32, pk: &[H]) -> H {
    let mut parts: Vec<&[u8]> = vec![pub_seed, &[]];
    let l = be32(leaf);
    parts[1] = &l;
    for p in pk {
        parts.push(p);
    }
    keccak(&parts)
}
pub(crate) fn wots_sign(sk_seed: &H, pub_seed: &H, leaf: u32, msg: &H) -> Vec<H> {
    let d = digits(msg);
    (0..LEN as u32)
        .map(|i| chain(pub_seed, leaf, i, 0, d[i as usize] as u32, sk_i(sk_seed, leaf, i)))
        .collect()
}
/// Verifier reference (what the Solidity side must reproduce): finish every chain and hash the result.
pub(crate) fn wots_pk_from_sig(pub_seed: &H, leaf: u32, msg: &H, sig: &[H]) -> H {
    let d = digits(msg);
    let pk: Vec<H> = (0..LEN as u32)
        .map(|i| {
            chain(
                pub_seed,
                leaf,
                i,
                d[i as usize] as u32,
                (W - 1) - d[i as usize] as u32,
                sig[i as usize],
            )
        })
        .collect();
    wots_pk_hash(pub_seed, leaf, &pk)
}

/// Merkle node: keccak256(pubSeed ‖ height ‖ index ‖ left ‖ right), height = 1..h of the PARENT, index = parent index.
pub(crate) fn node(pub_seed: &H, height: u32, index: u32, left: &H, right: &H) -> H {
    keccak(&[pub_seed, &be32(height), &be32(index), left, right])
}
pub(crate) fn xmss_leaves(sk_seed: &H, pub_seed: &H, height: u32) -> Vec<H> {
    (0..1u32 << height)
        .map(|leaf| wots_pk_hash(pub_seed, leaf, &wots_pk(sk_seed, pub_seed, leaf)))
        .collect()
}
pub(crate) fn xmss_tree(pub_seed: &H, leaves: &[H]) -> Vec<Vec<H>> {
    let mut levels = vec![leaves.to_vec()];
    let mut hgt = 1u32;
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<H> = (0..prev.len() / 2)
            .map(|i| node(pub_seed, hgt, i as u32, &prev[2 * i], &prev[2 * i + 1]))
            .collect();
        levels.push(next);
        hgt += 1;
    }
    levels
}
pub(crate) fn auth_path(levels: &[Vec<H>], leaf: u32) -> Vec<H> {
    let mut idx = leaf as usize;
    let mut path = vec![];
    for lvl in &levels[..levels.len() - 1] {
        path.push(lvl[idx ^ 1]);
        idx >>= 1;
    }
    path
}
/// XMSS signature bytes: be32(leaf) ‖ sig[67] ‖ auth[h]
pub(crate) fn xmss_sign_bytes(sk_seed: &H, pub_seed: &H, height: u32, leaf: u32, msg: &H) -> Vec<u8> {
    let levels = xmss_tree(pub_seed, &xmss_leaves(sk_seed, pub_seed, height));
    let mut out = be32(leaf).to_vec();
    for s in wots_sign(sk_seed, pub_seed, leaf, msg) {
        out.extend_from_slice(&s);
    }
    for a in auth_path(&levels, leaf) {
        out.extend_from_slice(&a);
    }
    out
}
pub(crate) fn xmss_root_from_leaf(pub_seed: &H, leaf: u32, leaf_hash: H, auth: &[H]) -> H {
    let mut n = leaf_hash;
    let mut idx = leaf;
    for (k, sib) in auth.iter().enumerate() {
        let h = k as u32 + 1;
        n = if idx & 1 == 0 {
            node(pub_seed, h, idx >> 1, &n, sib)
        } else {
            node(pub_seed, h, idx >> 1, sib, &n)
        };
        idx >>= 1;
    }
    n
}
