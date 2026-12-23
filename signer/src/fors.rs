//! The recovery key: FORS, the few-time signature inside SLH-DSA, on the same tweakable hash as ts.rs.
//! Verified on chain by src/libraries/TSFORS.sol.
//!
//! Why a second scheme. Everything in ts.rs is one-time: the signer must know which keys it has used.
//! A recovery key is what is left when that knowledge is gone, so it must work from its seed alone. FORS
//! needs no state: which secret values a signature reveals is decided by the message. Each signature
//! reveals one leaf in each of FORS_K trees; a forger needs a message all of whose FORS_K indices fall
//! on revealed leaves. After q signatures of different messages that has probability
//! (1 - (1 - 2^-FORS_A)^q)^FORS_K per try: 2^-128 at q = 16 with 16 trees of 4096 leaves, 2^-112 at 32.
//! Signing the same message again gives the same signature and reveals nothing new.
//!
//! tweak (32 bytes) = pubSeed ‖ type(1) ‖ a(be32) ‖ b(be32) ‖ c(1) ‖ 0…     (same layout as ts.rs, types 4..7)
//!   leaf      type 4  a = tree     b = leaf index            L = H_N(tweak ‖ secret value)
//!   node      type 5  a = tree     b = node index  c = height N = H_N(tweak ‖ left ‖ right), height 1..FORS_A
//!   key       type 6                                         PK = H_N(tweak ‖ root_0 ‖ … ‖ root_{K-1})
//!   message   type 7                                         D = keccak256(tweak ‖ R ‖ msg32)
//! index of tree i = bits [i·FORS_A, (i+1)·FORS_A) of D, from the top
//! signature = R(RHO_LEN) ‖ for each tree: secret value(N) ‖ auth[FORS_A] × N
use crate::ts::{Rho, Seed, V};
use crate::ts_params::{FORS_A, FORS_K, N, RHO_LEN, SEED_LEN};
use crate::{be32, keccak, H};

pub const SIG_LEN: usize = RHO_LEN + FORS_K * (FORS_A + 1) * N;

fn trunc(h: H) -> V {
    h[..N].try_into().unwrap()
}
fn tweak(ps: &Seed, ty: u8, a: u32, b: u32, c: u8) -> [u8; 32] {
    let mut t = [0u8; 32];
    t[..SEED_LEN].copy_from_slice(ps);
    t[SEED_LEN] = ty;
    t[SEED_LEN + 1..SEED_LEN + 5].copy_from_slice(&be32(a));
    t[SEED_LEN + 5..SEED_LEN + 9].copy_from_slice(&be32(b));
    t[SEED_LEN + 9] = c;
    t
}
fn secret(sk: &H, tree: u32, leaf: u32) -> V {
    trunc(keccak(&[sk, b"fors-sk", &be32(tree), &be32(leaf)]))
}
fn leaf(ps: &Seed, tree: u32, index: u32, value: &V) -> V {
    trunc(keccak(&[&tweak(ps, 4, tree, index, 0), value]))
}
fn node(ps: &Seed, tree: u32, height: u32, index: u32, l: &V, r: &V) -> V {
    trunc(keccak(&[&tweak(ps, 5, tree, index, height as u8), l, r]))
}
fn key_hash(ps: &Seed, roots: &[V]) -> V {
    let t = tweak(ps, 6, 0, 0, 0);
    let mut parts: Vec<&[u8]> = vec![&t];
    for r in roots {
        parts.push(r);
    }
    trunc(keccak(&parts))
}
/// The FORS_K leaf indices a message selects.
pub fn indices(ps: &Seed, r: &Rho, msg: &H) -> [u32; FORS_K] {
    let d = keccak(&[&tweak(ps, 7, 0, 0, 0), r, msg]);
    let mut out = [0u32; FORS_K];
    for (i, o) in out.iter_mut().enumerate() {
        let mut x = 0u32;
        for b in i * FORS_A..(i + 1) * FORS_A {
            x = (x << 1) | ((d[b / 8] >> (7 - b % 8)) & 1) as u32;
        }
        *o = x;
    }
    out
}
/// All levels of tree `tree`: levels[0] = leaf hashes, levels[FORS_A] = [root].
fn levels(sk: &H, ps: &Seed, tree: u32) -> Vec<Vec<V>> {
    let mut lv: Vec<Vec<V>> = vec![(0..1u32 << FORS_A)
        .map(|j| leaf(ps, tree, j, &secret(sk, tree, j)))
        .collect()];
    for h in 1..=FORS_A as u32 {
        let prev = lv.last().unwrap();
        let next = (0..prev.len() / 2)
            .map(|i| node(ps, tree, h, i as u32, &prev[2 * i], &prev[2 * i + 1]))
            .collect();
        lv.push(next);
    }
    lv
}
pub fn public_key(sk: &H, ps: &Seed) -> V {
    let roots: Vec<V> = (0..FORS_K as u32).map(|i| levels(sk, ps, i)[FORS_A][0]).collect();
    key_hash(ps, &roots)
}
/// The randomizer is a PRF of the secret seed and the message: no state, no grinding, and the same
/// message always selects the same leaves.
fn randomizer(sk: &H, msg: &H) -> Rho {
    keccak(&[sk, b"fors-r", msg])[..RHO_LEN].try_into().unwrap()
}
pub fn sign(sk: &H, ps: &Seed, msg: &H) -> Vec<u8> {
    let r = randomizer(sk, msg);
    let idx = indices(ps, &r, msg);
    let mut out = r.to_vec();
    for i in 0..FORS_K as u32 {
        let lv = levels(sk, ps, i);
        let mut j = idx[i as usize];
        out.extend_from_slice(&secret(sk, i, j));
        for level in &lv[..FORS_A] {
            out.extend_from_slice(&level[(j ^ 1) as usize]);
            j >>= 1;
        }
    }
    out
}
/// Reference verifier: what src/libraries/TSFORS.sol must reproduce.
pub fn verify(ps: &Seed, pk: &V, msg: &H, sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let r: Rho = sig[..RHO_LEN].try_into().unwrap();
    let idx = indices(ps, &r, msg);
    let at = |k: usize| -> V { sig[RHO_LEN + N * k..RHO_LEN + N * (k + 1)].try_into().unwrap() };
    let mut roots = vec![];
    for (i, &first) in idx.iter().enumerate() {
        let base = i * (FORS_A + 1);
        let mut j = first;
        let mut n = leaf(ps, i as u32, j, &at(base));
        for h in 1..=FORS_A {
            let sib = at(base + h);
            n = if j & 1 == 0 {
                node(ps, i as u32, h as u32, j >> 1, &n, &sib)
            } else {
                node(ps, i as u32, h as u32, j >> 1, &sib, &n)
            };
            j >>= 1;
        }
        roots.push(n);
    }
    &key_hash(ps, &roots) == pk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_determinism() {
        let (sk, ps) = ([5u8; 32], [6u8; SEED_LEN]);
        let pk = public_key(&sk, &ps);
        let (m1, m2) = ([1u8; 32], [2u8; 32]);
        let s1 = sign(&sk, &ps, &m1);
        assert_eq!(s1.len(), SIG_LEN);
        assert!(verify(&ps, &pk, &m1, &s1));
        assert!(!verify(&ps, &pk, &m2, &s1));
        assert_eq!(
            sign(&sk, &ps, &m1),
            s1,
            "no state and no randomness: the same message gives the same signature"
        );
        let mut bad = s1.clone();
        bad[RHO_LEN + 3] ^= 1;
        assert!(!verify(&ps, &pk, &m1, &bad));
        // another key under the same public seed
        assert!(!verify(&ps, &public_key(&[7u8; 32], &ps), &m1, &s1));
    }

    /// Several signatures of different messages do not let a forger open a new one: after FORS_SIGS
    /// signatures the chance that a fresh message has all its leaves revealed is far out of reach.
    #[test]
    fn few_signatures_do_not_cover_a_new_message() {
        let (sk, ps) = ([5u8; 32], [6u8; SEED_LEN]);
        let mut revealed = vec![std::collections::HashSet::new(); FORS_K];
        for q in 0..crate::ts_params::FORS_SIGS as u8 {
            let m = [100 + q; 32];
            let idx = indices(&ps, &randomizer(&sk, &m), &m);
            for (set, i) in revealed.iter_mut().zip(idx) {
                set.insert(i);
            }
        }
        let mut best = 0;
        for c in 0..200_000u32 {
            let r: Rho = keccak(&[b"forger", &be32(c)])[..RHO_LEN].try_into().unwrap();
            let idx = indices(&ps, &r, &[9u8; 32]);
            best = best.max(idx.iter().zip(&revealed).filter(|(i, set)| set.contains(i)).count());
        }
        // a forgery needs all FORS_K; in 200,000 tries not even a quarter of the trees line up
        assert!(best < FORS_K / 4, "{best} of {FORS_K} trees covered");
    }
}
