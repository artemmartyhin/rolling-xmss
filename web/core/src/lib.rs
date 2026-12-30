//! The signing code of `signer/`, built for a browser.
//!
//! Nothing is reimplemented: `ts.rs`, `fors.rs` and `ts_params.rs` are the files of the command line
//! signer, included by path. A signature made here is byte for byte the one that signer makes from the
//! same seeds, and the parameter set follows `tools/profile.py` like the rest of the repository.
//!
//! What this crate adds is the mapping the wallet of the signer does in `wallet.rs`: transaction number
//! `nonce` is signed by a leaf of tree `nonce`, in the epoch that `nonce` falls into.
//!
//! The secret a wallet hands in is the one for its chain, and after the first tree for its account:
//! `rx_chain_secret`, `rx_chain_pub_seed` and `rx_account_secret` are the signer's own derivations of
//! them, and the caller decides which secret belongs to which transaction, as `wallet.rs` does.
//!
//! What it leaves out, on purpose: files, randomness and state. Seeds come from the caller. Which
//! leaves have signed what is the caller's to record, and to record BEFORE it asks for a signature:
//! this code will sign any message with any leaf it is asked to.
//!
//! The exported functions take pointers into the module's memory. Buffers are obtained with `rx_alloc`
//! and given back with `rx_free`. Sizes are fixed by the parameter set and reported by `rx_size`.
#![allow(dead_code)]

#[path = "../../../signer/src/fors.rs"]
mod fors;
#[path = "../../../signer/src/ts.rs"]
mod ts;
#[path = "../../../signer/src/ts_params.rs"]
mod ts_params;

use sha3::{Digest, Keccak256};

type H = [u8; 32];

fn keccak(parts: &[&[u8]]) -> H {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
fn be32(x: u32) -> [u8; 4] {
    x.to_be_bytes()
}

/// Tallest tree the wallet of the signer handles.
pub const MAX_HEIGHT: u32 = 16;

/// Keys and first leaf of the tree that signs transaction `nonce`: (secret seed, public seed, leaf).
/// The same derivation as `Wallet::tree_of` in signer/src/wallet.rs.
fn tree_of(sk: &H, ps: &ts::Seed, height: u32, nonce: u64) -> Option<(H, ts::Seed, u32)> {
    if height > MAX_HEIGHT || nonce >> (ts::LOG_LIFETIME - height) > u32::MAX as u64 {
        return None;
    }
    let (epoch, tree) = ts::locate(nonce, height);
    let (sk, ps) = ts::epoch_keys(sk, ps, epoch);
    Some((sk, ps, tree << height))
}

/// Leaf that slot `slot` of transaction `nonce` signs with, and the keys of its epoch.
fn leaf_of(sk: &H, ps: &ts::Seed, height: u32, nonce: u64, slot: u32) -> Option<(H, ts::Seed, u32)> {
    let (sk, ps, base) = tree_of(sk, ps, height, nonce)?;
    (slot < 1 << height).then_some((sk, ps, base + slot))
}

/// Root of the tree that signs transaction `nonce`.
pub fn hot_root(sk: &H, ps: &ts::Seed, height: u32, nonce: u64) -> Option<ts::V> {
    let (sk, ps, base) = tree_of(sk, ps, height, nonce)?;
    Some(ts::root(&sk, &ps, height, base >> height))
}

/// Randomizer for `msg` under slot `slot` of transaction `nonce`, or None if none is found within the
/// cap of the parameter set.
pub fn hot_rho(sk: &H, ps: &ts::Seed, height: u32, nonce: u64, slot: u32, msg: &H) -> Option<ts::Rho> {
    let (sk, ps, leaf) = leaf_of(sk, ps, height, nonce, slot)?;
    ts::try_find_rho(&sk, &ps, leaf, msg, 0).map(|(rho, _)| rho)
}

/// Signature of `msg` by slot `slot` of transaction `nonce` with randomizer `rho`. None if the
/// randomizer does not bring the message to the target sum: such a signature would not verify.
pub fn hot_sign(sk: &H, ps: &ts::Seed, height: u32, nonce: u64, slot: u32, msg: &H, rho: &ts::Rho) -> Option<Vec<u8>> {
    let (sk, ps, leaf) = leaf_of(sk, ps, height, nonce, slot)?;
    if ts::digit_sum(&ts::digits(&ps, leaf, rho, msg)) != ts::TARGET {
        return None;
    }
    Some(ts::sign_with_rho(&sk, &ps, height, leaf, msg, rho))
}

/// What the account checks: `sig` is a signature of `msg` under `root`, the key of transaction `nonce`.
pub fn hot_verify(ps: &ts::Seed, height: u32, nonce: u64, root: &ts::V, msg: &H, sig: &[u8]) -> bool {
    if height > MAX_HEIGHT {
        return false;
    }
    let (epoch, _) = ts::locate(nonce, height);
    let (_, ps) = ts::epoch_keys(&[0u8; 32], ps, epoch);
    ts::verify(&ps, height, root, msg, sig)
}

// ---------------------------------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------------------------------

/// Sizes of the parameter set, by number: 0 hash value, 1 public seed, 2 randomizer, 3 hot signature
/// without its authentication path, 4 recovery signature, 5 tallest tree, 6 recovery budget.
#[no_mangle]
pub extern "C" fn rx_size(which: u32) -> u32 {
    (match which {
        0 => ts::N,
        1 => ts::SEED_LEN,
        2 => ts::RHO_LEN,
        3 => ts::SIG_FIXED,
        4 => fors::SIG_LEN,
        5 => MAX_HEIGHT as usize,
        6 => ts_params::FORS_SIGS,
        _ => 0,
    }) as u32
}

/// Name of the parameter set, written to `out` (at most `cap` bytes). Returns its length.
///
/// # Safety
/// `out` must be valid for `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn rx_profile(out: *mut u8, cap: usize) -> usize {
    let p = ts::PROFILE.as_bytes();
    let n = p.len().min(cap);
    core::ptr::copy_nonoverlapping(p.as_ptr(), out, n);
    n
}

#[no_mangle]
pub extern "C" fn rx_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

/// Give back a buffer of `rx_alloc`, after wiping it.
///
/// # Safety
/// `p` must come from `rx_alloc(len)` and must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn rx_free(p: *mut u8, len: usize) {
    core::ptr::write_bytes(p, 0, len);
    drop(Vec::from_raw_parts(p, 0, len.max(1)));
}

unsafe fn arr<const L: usize>(p: *const u8) -> [u8; L] {
    let mut a = [0u8; L];
    core::ptr::copy_nonoverlapping(p, a.as_mut_ptr(), L);
    a
}
unsafe fn put(out: *mut u8, bytes: &[u8]) -> u32 {
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    bytes.len() as u32
}

/// Root of the tree of transaction `nonce`, written to `out` (hash value size). Returns 0 on refusal.
///
/// # Safety
/// `sk` is 32 bytes, `ps` a public seed, `out` a hash value.
#[no_mangle]
pub unsafe extern "C" fn rx_root(sk: *const u8, ps: *const u8, height: u32, nonce: u64, out: *mut u8) -> u32 {
    match hot_root(&arr(sk), &arr(ps), height, nonce) {
        Some(r) => put(out, &r),
        None => 0,
    }
}

/// Randomizer for `msg` (32 bytes) under `slot` of transaction `nonce`, written to `out`. Returns 0 on
/// refusal.
///
/// # Safety
/// `sk` and `msg` are 32 bytes, `ps` a public seed, `out` a randomizer.
#[no_mangle]
pub unsafe extern "C" fn rx_rho(
    sk: *const u8,
    ps: *const u8,
    height: u32,
    nonce: u64,
    slot: u32,
    msg: *const u8,
    out: *mut u8,
) -> u32 {
    match hot_rho(&arr(sk), &arr(ps), height, nonce, slot, &arr(msg)) {
        Some(r) => put(out, &r),
        None => 0,
    }
}

/// Signature written to `out` (hot signature size plus `height` hash values). Returns its length, or 0
/// on refusal.
///
/// # Safety
/// `sk` and `msg` are 32 bytes, `ps` a public seed, `rho` a randomizer, `out` large enough.
#[no_mangle]
pub unsafe extern "C" fn rx_sign(
    sk: *const u8,
    ps: *const u8,
    height: u32,
    nonce: u64,
    slot: u32,
    msg: *const u8,
    rho: *const u8,
    out: *mut u8,
) -> u32 {
    match hot_sign(&arr(sk), &arr(ps), height, nonce, slot, &arr(msg), &arr(rho)) {
        Some(s) => put(out, &s),
        None => 0,
    }
}

/// 1 if `sig` verifies as the account would check it, else 0.
///
/// # Safety
/// `ps` is a public seed, `root` a hash value, `msg` 32 bytes, `sig` valid for `sig_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn rx_verify(
    ps: *const u8,
    height: u32,
    nonce: u64,
    root: *const u8,
    msg: *const u8,
    sig: *const u8,
    sig_len: usize,
) -> u32 {
    let sig = core::slice::from_raw_parts(sig, sig_len);
    hot_verify(&arr(ps), height, nonce, &arr(root), &arr(msg), sig) as u32
}

/// The secret a wallet uses on chain `chain_id`, from the secret seed it keeps, written to `out` (32
/// bytes).
///
/// # Safety
/// `sk` and `out` are 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn rx_chain_secret(sk: *const u8, chain_id: u64, out: *mut u8) -> u32 {
    put(out, &ts::chain_secret(&arr(sk), chain_id))
}

/// The public seed of the account a hot wallet has on a chain, from its secret for that chain, written
/// to `out` (public seed size).
///
/// # Safety
/// `chain_sk` is 32 bytes, `out` a public seed.
#[no_mangle]
pub unsafe extern "C" fn rx_chain_pub_seed(chain_sk: *const u8, out: *mut u8) -> u32 {
    put(out, &ts::chain_pub_seed(&arr(chain_sk)))
}

/// The secret behind every tree after the first, for the account at `account` (20 bytes), written to
/// `out` (32 bytes).
///
/// # Safety
/// `chain_sk` and `out` are 32 bytes, `account` is 20.
#[no_mangle]
pub unsafe extern "C" fn rx_account_secret(chain_sk: *const u8, account: *const u8, out: *mut u8) -> u32 {
    put(out, &ts::account_secret(&arr(chain_sk), &arr(account)))
}

/// Recovery key of a recovery seed, written to `out` (hash value size).
///
/// # Safety
/// `sk` is 32 bytes, `ps` a public seed, `out` a hash value.
#[no_mangle]
pub unsafe extern "C" fn rx_recovery_key(sk: *const u8, ps: *const u8, out: *mut u8) -> u32 {
    put(out, &fors::public_key(&arr(sk), &arr(ps)))
}

/// Recovery signature of `msg`, written to `out` (recovery signature size). Returns its length.
///
/// # Safety
/// `sk` and `msg` are 32 bytes, `ps` a public seed, `out` a recovery signature.
#[no_mangle]
pub unsafe extern "C" fn rx_recovery_sign(sk: *const u8, ps: *const u8, msg: *const u8, out: *mut u8) -> u32 {
    put(out, &fors::sign(&arr(sk), &arr(ps), &arr(msg)))
}

#[cfg(test)]
mod core_tests {
    use super::*;

    const SK: H = [7u8; 32];
    const PS: ts::Seed = [9u8; ts::SEED_LEN];

    #[test]
    fn a_signature_verifies_under_the_root_of_its_transaction_and_no_other() {
        let msg = [3u8; 32];
        for nonce in [0u64, 1, 5] {
            let root = hot_root(&SK, &PS, 2, nonce).unwrap();
            for slot in 0..4 {
                let rho = hot_rho(&SK, &PS, 2, nonce, slot, &msg).unwrap();
                let sig = hot_sign(&SK, &PS, 2, nonce, slot, &msg, &rho).unwrap();
                assert_eq!(sig.len(), ts::SIG_FIXED + 2 * ts::N);
                assert!(hot_verify(&PS, 2, nonce, &root, &msg, &sig));
                assert!(!hot_verify(&PS, 2, nonce, &root, &[4u8; 32], &sig));
                let other = hot_root(&SK, &PS, 2, nonce + 1).unwrap();
                assert!(!hot_verify(&PS, 2, nonce, &other, &msg, &sig));
            }
        }
    }

    #[test]
    fn refusals() {
        let msg = [3u8; 32];
        assert!(hot_rho(&SK, &PS, 2, 0, 4, &msg).is_none(), "slot outside the tree");
        assert!(hot_root(&SK, &PS, MAX_HEIGHT + 1, 0).is_none(), "tree too tall");
        let rho = hot_rho(&SK, &PS, 2, 0, 0, &msg).unwrap();
        assert!(
            hot_sign(&SK, &PS, 2, 0, 1, &msg, &rho).is_none(),
            "randomizer of another leaf"
        );
    }

    /// The first transaction of the second epoch: other seeds, leaf indices from 0 again.
    #[test]
    fn epochs() {
        let msg = [3u8; 32];
        let first = 1u64 << (ts::LOG_LIFETIME - 2);
        let root = hot_root(&SK, &PS, 2, first).unwrap();
        assert_ne!(root, hot_root(&SK, &PS, 2, 0).unwrap());
        let rho = hot_rho(&SK, &PS, 2, first, 0, &msg).unwrap();
        let sig = hot_sign(&SK, &PS, 2, first, 0, &msg, &rho).unwrap();
        assert_eq!(&sig[..4], &[0, 0, 0, 0]);
        assert!(hot_verify(&PS, 2, first, &root, &msg, &sig));
    }
}
