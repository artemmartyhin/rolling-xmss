//! Signer for rolling-xmss: the stateful wallet (wallet.rs) on top of TS-XMSS (ts.rs) and the FORS recovery
//! key (fors.rs), the generators of the test vectors, and the reference WOTS+ / XMSS scheme the project
//! started from (verifiers in src/reference). `signer help` prints the commands.

const USAGE: &str = "\
Stateful wallet. These are the commands to use for anything that touches a chain:
  signer wallet-new <file> hot <height>                 new hot wallet with fresh random seeds; prints the public seed
  signer wallet-new <file> recovery <pubSeed>           new recovery wallet: own secret, shared public seed
  signer wallet-info <file>                             kind, public seed, height, transaction number, leaves
  signer wallet-seed <file>                             the public seed
  signer wallet-root <file> [nonce]                     root of the hot tree of transaction `nonce`, or the recovery key
  signer wallet-sign <file> <chainNonce> <msg32> [chainKey]
                                                        sign; the file is updated before the signature is printed.
                                                        With chainKey, refuse unless it is the key this wallet derives
  signer wallet-seal <file>                             encrypt the secret seed under a password
  signer wallet-split <file> <newFile>                  give half of the leaves of every tree to a second file, for a second device
  signer wallet-adopt <file> <chainNonce>               accept that the account moved without this wallet
  signer wallet-export <file>                           print what wallet-restore needs, the secret seed included. Write it down
  signer wallet-restore <file> hot <height> <skSeed> <pubSeed> <chainNonce> <chainKey> whole
  signer wallet-restore <file> hot <height> <skSeed> <pubSeed> <chainNonce> <chainKey> <leafFirst> <leafCount>
  signer wallet-restore <file> recovery <skSeed> <pubSeed>
                                                        rebuild a lost wallet from its seeds. chainNonce and chainKey are the
                                                        account's keyState(); the last argument says whether the lost file owned
                                                        whole trees or the leaves wallet-split gave it. `-` as skSeed asks for it
  signer wallet-upgrade <file>                          give an integrity code to a file written before it existed
A sealed wallet takes its password from SIGNER_PASSWORD, from the first line of SIGNER_PASSWORD_FILE, or from the terminal.

Raw keys, for tests and vectors. The secret seed is an argument and nothing is remembered:
  signer ts-root <skSeed> <pubSeed> <height> <tree>     TS-XMSS root of tree k
  signer ts-sign <skSeed> <pubSeed> <height> <leaf> <msg32>
  signer ts-epoch <skSeed> <pubSeed> <epoch>            secret and public seed of an epoch, abi-encoded
  signer fors-pk <skSeed> <pubSeed>                     the FORS recovery key
  signer fors-sign <skSeed> <pubSeed> <msg32>
  signer ts-vectors | fors-vectors | vectors [dir]      write ts.json, fors.json, or wots.json and xmss.json
  signer ts-fuzz <count> <seed>                         random valid and damaged signatures with the reference verdict, JSON lines
  signer ts-fuzz-case <seed> <i>                        case i of that sequence, abi-encoded for a Solidity test
  signer cost [height] [samples]                        hashes the signer needs per transaction
  signer root <skSeed> <pubSeed> <height>               reference XMSS root
  signer sign <skSeed> <pubSeed> <height> <leaf> <msg32>
  signer selftest";

mod fors;
mod ts;
mod ts_params;
mod wallet;
use serde::Serialize;
use sha3::{Digest, Keccak256};
use std::fmt::Write as _;

const W: u32 = 16; // Winternitz parameter: each chain encodes one nibble (0..15)
const LEN1: usize = 64; // 256-bit message = 64 nibbles
const LEN2: usize = 3; // checksum ≤ 64*15 = 960 < 16^3
const LEN: usize = LEN1 + LEN2; // 67 chains

type H = [u8; 32];

/// Number of keccak256 calls made so far, for `signer cost`.
static HASHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn hashes() -> u64 {
    HASHES.load(std::sync::atomic::Ordering::Relaxed)
}

fn keccak(parts: &[&[u8]]) -> H {
    HASHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
fn be32(x: u32) -> [u8; 4] {
    x.to_be_bytes()
}

/// Tweakable hash: T(pubSeed, leaf, chain, step, x) = keccak256(pubSeed ‖ leaf ‖ chain ‖ step ‖ x), all u32 big-endian.
fn t(pub_seed: &H, leaf: u32, chain: u32, step: u32, x: &H) -> H {
    keccak(&[pub_seed, &be32(leaf), &be32(chain), &be32(step), x])
}
/// Walk a chain `steps` times starting at position `start`.
fn chain(pub_seed: &H, leaf: u32, chain_idx: u32, start: u32, steps: u32, mut x: H) -> H {
    for j in start..start + steps {
        x = t(pub_seed, leaf, chain_idx, j, &x);
    }
    x
}
fn sk_i(sk_seed: &H, leaf: u32, i: u32) -> H {
    keccak(&[sk_seed, &be32(leaf), &be32(i)])
}
/// Message → 67 base-16 digits: 64 nibbles (high nibble first) + 3-nibble checksum Σ(15−d_i), big-endian.
fn digits(msg: &H) -> [u8; LEN] {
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
fn wots_pk(sk_seed: &H, pub_seed: &H, leaf: u32) -> Vec<H> {
    (0..LEN as u32).map(|i| chain(pub_seed, leaf, i, 0, W - 1, sk_i(sk_seed, leaf, i))).collect()
}
/// Compressed public key: keccak256(pubSeed ‖ leaf ‖ pk_0 ‖ … ‖ pk_66).
fn wots_pk_hash(pub_seed: &H, leaf: u32, pk: &[H]) -> H {
    let mut parts: Vec<&[u8]> = vec![pub_seed, &[]];
    let l = be32(leaf);
    parts[1] = &l;
    for p in pk {
        parts.push(p);
    }
    keccak(&parts)
}
fn wots_sign(sk_seed: &H, pub_seed: &H, leaf: u32, msg: &H) -> Vec<H> {
    let d = digits(msg);
    (0..LEN as u32).map(|i| chain(pub_seed, leaf, i, 0, d[i as usize] as u32, sk_i(sk_seed, leaf, i))).collect()
}
/// Verifier reference (what the Solidity side must reproduce): finish every chain and hash the result.
fn wots_pk_from_sig(pub_seed: &H, leaf: u32, msg: &H, sig: &[H]) -> H {
    let d = digits(msg);
    let pk: Vec<H> = (0..LEN as u32)
        .map(|i| chain(pub_seed, leaf, i, d[i as usize] as u32, (W - 1) - d[i as usize] as u32, sig[i as usize]))
        .collect();
    wots_pk_hash(pub_seed, leaf, &pk)
}

/// Merkle node: keccak256(pubSeed ‖ height ‖ index ‖ left ‖ right), height = 1..h of the PARENT, index = parent index.
fn node(pub_seed: &H, height: u32, index: u32, left: &H, right: &H) -> H {
    keccak(&[pub_seed, &be32(height), &be32(index), left, right])
}
fn xmss_leaves(sk_seed: &H, pub_seed: &H, height: u32) -> Vec<H> {
    (0..1u32 << height).map(|leaf| wots_pk_hash(pub_seed, leaf, &wots_pk(sk_seed, pub_seed, leaf))).collect()
}
fn xmss_tree(pub_seed: &H, leaves: &[H]) -> Vec<Vec<H>> {
    let mut levels = vec![leaves.to_vec()];
    let mut hgt = 1u32;
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next: Vec<H> = (0..prev.len() / 2).map(|i| node(pub_seed, hgt, i as u32, &prev[2 * i], &prev[2 * i + 1])).collect();
        levels.push(next);
        hgt += 1;
    }
    levels
}
fn auth_path(levels: &[Vec<H>], leaf: u32) -> Vec<H> {
    let mut idx = leaf as usize;
    let mut path = vec![];
    for lvl in &levels[..levels.len() - 1] {
        path.push(lvl[idx ^ 1]);
        idx >>= 1;
    }
    path
}
/// XMSS signature bytes: be32(leaf) ‖ sig[67] ‖ auth[h]
fn xmss_sign_bytes(sk_seed: &H, pub_seed: &H, height: u32, leaf: u32, msg: &H) -> Vec<u8> {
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
fn xmss_root_from_leaf(pub_seed: &H, leaf: u32, leaf_hash: H, auth: &[H]) -> H {
    let mut n = leaf_hash;
    let mut idx = leaf;
    for (k, sib) in auth.iter().enumerate() {
        let h = k as u32 + 1;
        n = if idx & 1 == 0 { node(pub_seed, h, idx >> 1, &n, sib) } else { node(pub_seed, h, idx >> 1, sib, &n) };
        idx >>= 1;
    }
    n
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn hxs(v: &[H]) -> Vec<String> {
    v.iter().map(|x| hx(x)).collect()
}
fn flat(v: &[H]) -> String {
    let mut s = String::from("0x");
    for x in v {
        write!(s, "{}", hex::encode(x)).unwrap();
    }
    s
}
/// Hex arguments. The errors say what was expected and never repeat the value: it may be a secret.
fn parse_hex<const L: usize>(s: &str, what: &str) -> Result<[u8; L], String> {
    hex::decode(s.trim_start_matches("0x"))
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| format!("{what} must be {L} bytes of hex"))
}
fn parse32(s: &str) -> Result<H, String> {
    parse_hex(s, "a 32-byte argument")
}
fn parse_seed(s: &str) -> Result<ts::Seed, String> {
    parse_hex(s, "the public seed")
}
fn number<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, String> {
    s.parse().map_err(|_| format!("{what} must be a number"))
}
fn det_seed(tag: &str, i: u32) -> ts::Seed {
    det(tag, i)[..ts::SEED_LEN].try_into().unwrap()
}

#[derive(Serialize)]
struct TsVec { name: String, pubSeed: String, height: u32, root: String, leaf: u32, msg: String, sigBytes: String, valid: bool }

fn ts_vectors(out: &str) {
    let sk = det("ts-sk", 1); let ps = det_seed("ts-pub", 1); let h = 4u32;
    let roots = [ts::root(&sk, &ps, h, 0), ts::root(&sk, &ps, h, 1), ts::root(&sk, &ps, h, 3)];
    let root_of = |leaf: u32| match leaf >> h { 0 => roots[0], 1 => roots[1], _ => roots[2] };
    let mut v = vec![];
    let mut push = |name: &str, hh: u32, root: ts::V, leaf: u32, msg: H, sig: Vec<u8>, valid: bool| {
        assert_eq!(ts::verify(&ps, hh, &root, &msg, &sig), valid, "{name}");
        v.push(TsVec { name: name.into(), pubSeed: hx(&ps), height: hh, root: hx(&root), leaf, msg: hx(&msg), sigBytes: hx(&sig), valid });
    };
    // leaves of tree 0, tree 1 (16..31) and tree 3 (48..63): global indices, one root per tree
    for leaf in [0u32, 1, 6, 15, 16, 29, 63] {
        let msg = det("ts-msg", leaf);
        push(&format!("ok_leaf{leaf}"), h, root_of(leaf), leaf, msg, ts::sign(&sk, &ps, h, leaf, &msg), true);
    }
    { // a taller tree, the size the account uses
        let r10 = ts::root(&sk, &ps, 10, 0); let msg = det("ts-msg", 777);
        push("ok_h10_leaf777", 10, r10, 777, msg, ts::sign(&sk, &ps, 10, 777, &msg), true);
    }
    let msg3 = det("ts-msg", 3);
    let good = ts::sign(&sk, &ps, h, 3, &msg3);
    push("bad_wrong_msg", h, roots[0], 3, det("ts-msg", 4), good.clone(), false);
    { // randomizer replaced: digits no longer sum to the target
        let mut ctr = 0; let mut sig = good.clone();
        loop {
            let rho = ts::rho_candidate(&det("other", 0), 3, &msg3, ctr);
            if ts::digit_sum(&ts::digits(&ps, 3, &rho, &msg3)) != ts::TARGET { sig[4..ts::CHAINS_OFF].copy_from_slice(&rho); break; }
            ctr += 1;
        }
        push("bad_rho_wrong_sum", h, roots[0], 3, msg3, sig, false);
    }
    { // another randomizer that DOES hit the target sum, with chain values made for the first one
        let (rho0, c0) = ts::find_rho(&sk, &ps, 3, &msg3, 0);
        let (rho1, _) = ts::find_rho(&sk, &ps, 3, &msg3, c0 + 1);
        assert_ne!(rho0, rho1);
        let mut sig = good.clone(); sig[4..ts::CHAINS_OFF].copy_from_slice(&rho1);
        push("bad_rho_same_sum", h, roots[0], 3, msg3, sig, false);
    }
    { // auth path of a different leaf
        let mut sig = ts::sign(&sk, &ps, h, 5, &det("ts-msg", 5));
        let other = ts::sign(&sk, &ps, h, 9, &det("ts-msg", 9));
        let off = ts::SIG_FIXED; sig[off..].copy_from_slice(&other[off..]);
        push("bad_wrong_auth", h, roots[0], 5, det("ts-msg", 5), sig, false);
    }
    { // valid signature of tree 1 checked against the root of tree 0
        let msg = det("ts-msg", 16);
        push("bad_wrong_tree_root", h, roots[0], 16, msg, ts::sign(&sk, &ps, h, 16, &msg), false);
    }
    { // one chain value flipped
        let mut sig = good.clone(); sig[ts::CHAINS_OFF + ts::N * 7] ^= 1;
        push("bad_chain_value", h, roots[0], 3, msg3, sig, false);
    }
    { // truncated
        let mut sig = good.clone(); sig.truncate(sig.len() - ts::N);
        push("bad_length", h, roots[0], 3, msg3, sig, false);
    }
    std::fs::write(format!("{out}/ts.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
    eprintln!("wrote {out}/ts.json ({} vectors, profile {})", v.len(), ts::PROFILE);
}

fn det(tag: &str, i: u32) -> H {
    keccak(&[tag.as_bytes(), &be32(i)])
}

#[derive(Serialize)]
struct WotsVec { name: String, skSeed: String, pubSeed: String, leaf: u32, pk: Vec<String>, pkHash: String, msg: String, sig: Vec<String>, sigBytes: String, valid: bool }
#[derive(Serialize)]
struct XmssVec { name: String, skSeed: String, pubSeed: String, height: u32, root: String, leaf: u32, msg: String, sigBytes: String, valid: bool }

fn vectors(out: &str) {
    let mut wv = vec![];
    for i in 0..4u32 {
        let sk = det("sk", i);
        let ps = det("pub", i);
        let msg = det("msg", i);
        let pk = wots_pk(&sk, &ps, 0);
        let pkh = wots_pk_hash(&ps, 0, &pk);
        let sig = wots_sign(&sk, &ps, 0, &msg);
        assert_eq!(wots_pk_from_sig(&ps, 0, &msg, &sig), pkh);
        wv.push(WotsVec { name: format!("ok_{i}"), skSeed: hx(&sk), pubSeed: hx(&ps), leaf: 0, pk: hxs(&pk), pkHash: hx(&pkh), msg: hx(&msg), sig: hxs(&sig), sigBytes: flat(&sig), valid: true });
    }
    // edge messages: all zero nibbles (max checksum 960) and all 0xf (checksum 0)
    for (name, msg) in [("edge_zero", [0u8; 32]), ("edge_ff", [0xffu8; 32])] {
        let sk = det("sk", 9); let ps = det("pub", 9);
        let pk = wots_pk(&sk, &ps, 0); let pkh = wots_pk_hash(&ps, 0, &pk); let sig = wots_sign(&sk, &ps, 0, &msg);
        wv.push(WotsVec { name: name.into(), skSeed: hx(&sk), pubSeed: hx(&ps), leaf: 0, pk: hxs(&pk), pkHash: hx(&pkh), msg: hx(&msg), sig: hxs(&sig), sigBytes: flat(&sig), valid: true });
    }
    // negative: signature of msg A presented for msg B (forgery attempt must fail)
    {
        let sk = det("sk", 0); let ps = det("pub", 0);
        let pk = wots_pk(&sk, &ps, 0); let pkh = wots_pk_hash(&ps, 0, &pk);
        let sig = wots_sign(&sk, &ps, 0, &det("msg", 0)); let other = det("msg", 1);
        wv.push(WotsVec { name: "bad_wrong_msg".into(), skSeed: hx(&sk), pubSeed: hx(&ps), leaf: 0, pk: hxs(&pk), pkHash: hx(&pkh), msg: hx(&other), sig: hxs(&sig), sigBytes: flat(&sig), valid: false });
    }
    std::fs::write(format!("{out}/wots.json"), serde_json::to_string_pretty(&wv).unwrap()).unwrap();

    let mut xv = vec![];
    let sk = det("xsk", 1); let ps = det("xpub", 1); let h = 4u32;
    let levels = xmss_tree(&ps, &xmss_leaves(&sk, &ps, h)); let root = levels.last().unwrap()[0];
    for leaf in [0u32, 1, 7, 15] {
        let msg = det("xmsg", leaf); let sb = xmss_sign_bytes(&sk, &ps, h, leaf, &msg);
        xv.push(XmssVec { name: format!("ok_leaf{leaf}"), skSeed: hx(&sk), pubSeed: hx(&ps), height: h, root: hx(&root), leaf, msg: hx(&msg), sigBytes: hx(&sb), valid: true });
    }
    { // negative: valid sig for leaf 3, but message swapped
        let sb = xmss_sign_bytes(&sk, &ps, h, 3, &det("xmsg", 3));
        xv.push(XmssVec { name: "bad_wrong_msg".into(), skSeed: hx(&sk), pubSeed: hx(&ps), height: h, root: hx(&root), leaf: 3, msg: hx(&det("xmsg", 4)), sigBytes: hx(&sb), valid: false });
    }
    { // negative: auth path from another leaf
        let mut sb = xmss_sign_bytes(&sk, &ps, h, 5, &det("xmsg", 5));
        let other = xmss_sign_bytes(&sk, &ps, h, 6, &det("xmsg", 6));
        let off = 4 + LEN * 32; sb[off..].copy_from_slice(&other[off..]);
        xv.push(XmssVec { name: "bad_wrong_auth".into(), skSeed: hx(&sk), pubSeed: hx(&ps), height: h, root: hx(&root), leaf: 5, msg: hx(&det("xmsg", 5)), sigBytes: hx(&sb), valid: false });
    }
    std::fs::write(format!("{out}/xmss.json"), serde_json::to_string_pretty(&xv).unwrap()).unwrap();
    eprintln!("wrote {out}/wots.json ({} vectors) and {out}/xmss.json ({} vectors), root {}", wv.len(), xv.len(), hx(&root));
}

#[derive(Serialize)]
struct ForsVec { name: String, pubSeed: String, pk: String, msg: String, sigBytes: String, valid: bool }

fn fors_vectors(out: &str) {
    let sk = det("fors-sk", 1); let ps = det_seed("fors-pub", 1);
    let pk = fors::public_key(&sk, &ps);
    let mut v = vec![];
    let mut push = |name: &str, ps: ts::Seed, pk: ts::V, msg: H, sig: Vec<u8>, valid: bool| {
        assert_eq!(fors::verify(&ps, &pk, &msg, &sig), valid, "{name}");
        v.push(ForsVec { name: name.into(), pubSeed: hx(&ps), pk: hx(&pk), msg: hx(&msg), sigBytes: hx(&sig), valid });
    };
    for i in 0..4u32 {
        let msg = det("fors-msg", i);
        push(&format!("ok_{i}"), ps, pk, msg, fors::sign(&sk, &ps, &msg), true);
    }
    let m0 = det("fors-msg", 0);
    let good = fors::sign(&sk, &ps, &m0);
    push("bad_wrong_msg", ps, pk, det("fors-msg", 1), good.clone(), false);
    { let mut s = good.clone(); s[0] ^= 1; push("bad_randomizer", ps, pk, m0, s, false); }
    { let mut s = good.clone(); s[ts::RHO_LEN] ^= 1; push("bad_secret_value", ps, pk, m0, s, false); }
    { let mut s = good.clone(); let n = s.len(); s[n - 1] ^= 1; push("bad_last_sibling", ps, pk, m0, s, false); }
    { let mut s = good.clone(); s.truncate(s.len() - 1); push("bad_length", ps, pk, m0, s, false); }
    { // another key under the same public seed
        let other = fors::public_key(&det("fors-sk", 2), &ps);
        push("bad_other_key", ps, other, m0, good.clone(), false);
    }
    { let mut p2 = ps; p2[0] ^= 1; push("bad_other_seed", p2, pk, m0, good.clone(), false); }
    std::fs::write(format!("{out}/fors.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
    eprintln!("wrote {out}/fors.json ({} vectors, profile {})", v.len(), ts::PROFILE);
}

/// One case of the differential test: a signature, valid or damaged in one of several ways, together
/// with what the reference verifier says about it. Deterministic in (seed, i).
struct FuzzCase { ps: ts::Seed, height: u32, root: ts::V, msg: H, sig: Vec<u8>, valid: bool }

fn fuzz_case(seed: u32, i: u32) -> FuzzCase {
    let r = |tag: &str| keccak(&[b"fuzz", &be32(seed), &be32(i), tag.as_bytes()]);
    let pick = |tag: &str, n: u32| u32::from_be_bytes(r(tag)[..4].try_into().unwrap()) % n;
    let sk = r("sk");
    let mut ps: ts::Seed = r("ps")[..ts::SEED_LEN].try_into().unwrap();
    let height = pick("h", 5);
    let tree = pick("tree", 1000);
    let leaf = (tree << height) + pick("leaf", 1 << height);
    let mut msg = r("msg");
    let mut root = ts::root(&sk, &ps, height, tree);
    let mut sig = ts::sign(&sk, &ps, height, leaf, &msg);
    let at = pick("pos", sig.len() as u32) as usize;
    let bit = 1u8 << pick("bit", 8);
    match pick("kind", 10) {
        0..=2 => {}                                                  // untouched
        3 => sig[at] ^= bit,                                          // one bit anywhere in the signature
        4 => msg[at % 32] ^= bit,                                     // another message
        5 => root[at % ts::N] ^= bit,                                 // another root
        6 => ps[at % ts::SEED_LEN] ^= bit,                            // another public seed
        7 => sig.truncate(sig.len() - 1 - at % ts::N),                // too short
        8 => sig.extend_from_slice(&r("tail")[..1 + at % ts::N]),     // too long
        _ => {                                                        // right signature, a sibling leaf's index
            let other = (tree << height) + (leaf + 1) % (1 << height).max(2);
            sig[..4].copy_from_slice(&be32(other));
        }
    }
    let valid = ts::verify(&ps, height, &root, &msg, &sig);
    FuzzCase { ps, height, root, msg, sig, valid }
}

/// Password of a sealed wallet: SIGNER_PASSWORD, or the first line of the file named by
/// SIGNER_PASSWORD_FILE, or typed at the terminal without echo.
fn password_from_env() -> Result<Option<String>, String> {
    if let Ok(p) = std::env::var("SIGNER_PASSWORD") {
        return Ok(Some(p));
    }
    if let Ok(f) = std::env::var("SIGNER_PASSWORD_FILE") {
        let text = std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?;
        return Ok(Some(text.lines().next().unwrap_or("").to_string()));
    }
    Ok(None)
}
fn ask_password() -> Result<String, String> {
    match password_from_env()? {
        Some(p) => Ok(p),
        None => rpassword::prompt_password("wallet password: ").map_err(|e| format!("cannot read a password: {e}")),
    }
}
/// Password for a new seal: from the environment, or typed twice. None when there is neither an
/// environment variable nor a terminal, which leaves the wallet unsealed.
fn new_password() -> Result<Option<String>, String> {
    use std::io::IsTerminal;
    if let Some(p) = password_from_env()? {
        return Ok(Some(p));
    }
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    let a = rpassword::prompt_password("new wallet password (empty: keep the secret in the clear): ").map_err(|e| e.to_string())?;
    if a.is_empty() {
        return Ok(None);
    }
    if a != rpassword::prompt_password("again: ").map_err(|e| e.to_string())? {
        return Err("the two passwords differ".into());
    }
    Ok(Some(a))
}
fn seal_if_asked(w: &mut wallet::Wallet) -> Result<(), String> {
    match new_password()? {
        Some(p) => w.seal(&p, wallet::SCRYPT_LOG_N),
        None => {
            eprintln!("warning: no password given, the secret seed is stored in the clear. Use wallet-seal for anything real.");
            Ok(())
        }
    }
}

fn wallet_cmd(cmd: &str, a: &[String]) -> Result<(), String> {
    use std::path::Path;
    const COMMANDS: [&str; 11] = [
        "wallet-new", "wallet-restore", "wallet-info", "wallet-seed", "wallet-root", "wallet-sign", "wallet-seal",
        "wallet-adopt", "wallet-split", "wallet-export", "wallet-upgrade",
    ];
    if !COMMANDS.contains(&cmd) {
        return Err(format!("unknown command {cmd}; `signer help` lists them"));
    }
    let arg = |i: usize, what: &str| a.get(i).map(|s| s.as_str()).ok_or_else(|| format!("missing argument: {what}"));
    let path = Path::new(arg(2, "the wallet file")?);
    let fresh = |p: &Path| {
        if p.exists() {
            Err(format!("{} already exists; refusing to overwrite a wallet", p.display()))
        } else {
            Ok(())
        }
    };
    match cmd {
        "wallet-new" => {
            fresh(path)?;
            let kind = arg(3, "hot or recovery")?;
            let (height, pub_seed): (u32, ts::Seed) = if kind == "recovery" {
                (0, parse_seed(arg(4, "the public seed")?)?)
            } else {
                (number(arg(4, "the tree height")?, "the tree height")?, wallet::random32()?[..ts::SEED_LEN].try_into().unwrap())
            };
            let mut w = wallet::Wallet::new(kind, height, wallet::random32()?, pub_seed)?;
            seal_if_asked(&mut w)?;
            w.save(path)?;
            eprintln!("the seeds are the only way back if this file is lost: wallet-export prints them");
            print!("{}", hx(&w.seed()?));
        }
        "wallet-restore" => {
            fresh(path)?;
            let kind = arg(3, "hot or recovery")?;
            let secret = |i: usize| -> Result<H, String> {
                match arg(i, "the secret seed, or - to be asked for it")? {
                    "-" => parse32(&rpassword::prompt_password("secret seed: ").map_err(|e| format!("cannot read the seed: {e}"))?),
                    typed => parse32(typed),
                }
            };
            let mut w = if kind == "recovery" {
                wallet::Wallet::restore(kind, 0, secret(4)?, parse_seed(arg(5, "the public seed")?)?, None, None)?
            } else {
                let height: u32 = number(arg(4, "the tree height")?, "the tree height")?;
                let (sk, seed) = (secret(5)?, parse_seed(arg(6, "the public seed")?)?);
                let nonce: u64 = number(arg(7, "the account's transaction number")?, "the transaction number")?;
                let key = hex::decode(arg(8, "the key in force on chain")?.trim_start_matches("0x")).map_err(|_| "the key in force must be hex")?;
                let range = match arg(9, "`whole`, or the first leaf and the number of leaves the lost file owned")? {
                    "whole" => None,
                    first => Some((number(first, "the first leaf")?, number(arg(10, "the number of leaves")?, "the number of leaves")?)),
                };
                wallet::Wallet::restore(kind, height, sk, seed, Some((nonce, &key)), range)?
            };
            seal_if_asked(&mut w)?;
            w.save(path)?;
            println!("restored; {} one-time keys are treated as spent", w.signed.len());
        }
        "wallet-info" => {
            let w = wallet::Wallet::load(path)?;
            let (first, count) = w.range();
            println!(
                "kind {}\nprofile {}\npubSeed {}\nheight {}\nnonce {}\nsigned {}\nsealed {}\nleaves of each tree {}..{}\nstate {}",
                w.kind,
                w.profile,
                w.pub_seed,
                w.height,
                w.nonce,
                w.signed.len(),
                if w.is_sealed() { "yes" } else { "no" },
                first,
                first + count,
                if w.is_sealed() { "not checked: that needs the password" } else { "matches its integrity code" }
            );
        }
        "wallet-seed" => {
            print!("{}", hx(&wallet::Wallet::load(path)?.seed()?));
        }
        "wallet-root" => {
            let w = wallet::Wallet::open(path, ask_password)?;
            let nonce: u64 = a.get(3).map(|s| number(s, "the transaction number")).transpose()?.unwrap_or(0);
            print!("{}", hx(&w.root(nonce)?));
        }
        "wallet-sign" => {
            let nonce: u64 = number(arg(3, "the account's transaction number")?, "the transaction number")?;
            let msg = parse32(arg(4, "the message")?)?;
            let key = match a.get(5) {
                Some(k) => Some(hex::decode(k.trim_start_matches("0x")).map_err(|_| "the key in force must be hex")?),
                None => None,
            };
            let _lock = wallet::Lock::acquire(path)?;
            let mut w = wallet::Wallet::open(path, ask_password)?;
            print!("{}", hx(&w.sign_checked(path, nonce, &msg, key.as_deref())?));
        }
        "wallet-seal" => {
            let _lock = wallet::Lock::acquire(path)?;
            let mut w = wallet::Wallet::load(path)?;
            if w.is_sealed() {
                return Err("already sealed".into());
            }
            let p = new_password()?.ok_or("no password given: set SIGNER_PASSWORD or run in a terminal")?;
            w.seal(&p, wallet::SCRYPT_LOG_N)?;
            w.save(path)?;
            println!("sealed; copies of the old file still hold the secret in the clear");
        }
        "wallet-adopt" => {
            let nonce: u64 = number(arg(3, "the account's transaction number")?, "the transaction number")?;
            let _lock = wallet::Lock::acquire(path)?;
            let mut w = wallet::Wallet::open(path, ask_password)?;
            w.adopt(nonce)?;
            w.save(path)?;
            println!("the wallet is at transaction {}", w.nonce);
        }
        "wallet-split" => {
            let other_path = Path::new(arg(3, "the file for the second device")?);
            let _lock = wallet::Lock::acquire(path)?;
            let mut w = wallet::Wallet::open(path, ask_password)?;
            let other = w.split()?;
            // The new file's place is taken before this file gives anything up: a path that cannot be
            // written must fail here, while nothing is lost yet.
            std::fs::OpenOptions::new().write(true).create_new(true).open(other_path).map_err(|e| {
                match e.kind() {
                    std::io::ErrorKind::AlreadyExists => format!("{} already exists; refusing to overwrite a wallet", other_path.display()),
                    _ => format!("{}: {e}", other_path.display()),
                }
            })?;
            // This file gives up the leaves first; only then does the file that owns them come to exist.
            if let Err(e) = w.save(path) {
                let _ = std::fs::remove_file(other_path);
                return Err(e);
            }
            let (a0, an) = w.range();
            let (b0, bn) = other.range();
            other.save(other_path).map_err(|e| {
                format!(
                    "{e}\n{} gave up leaves {b0}..{} of each tree and the second file was not written. \
                     Those leaves are not lost: wallet-restore with `{b0} {bn}` as its last arguments makes that file",
                    path.display(),
                    b0 + bn
                )
            })?;
            println!("{} keeps leaves {}..{} of each tree, {} has {}..{}", path.display(), a0, a0 + an, other_path.display(), b0, b0 + bn);
            println!("if {} is ever lost, wallet-restore needs `{b0} {bn}` as its last arguments; for {} it is `{a0} {an}`", other_path.display(), path.display());
        }
        "wallet-export" => {
            let w = wallet::Wallet::open(path, ask_password)?;
            let (first, count) = w.range();
            eprintln!("whoever reads the next lines owns this key. Keep them offline");
            println!("kind {}\nheight {}\nskSeed {}\npubSeed {}", w.kind, w.height, hx(&w.secret_seed()?), w.pub_seed);
            if w.kind == "hot" {
                println!("leaves {}", if w.shared() { format!("{first} {count}") } else { "whole".into() });
            }
        }
        "wallet-upgrade" => {
            let _lock = wallet::Lock::acquire(path)?;
            let w = wallet::Wallet::upgrade(path, ask_password)?;
            println!("the file now carries an integrity code; it is at transaction {} with {} messages signed", w.nonce, w.signed.len());
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match run(&a) {
        Ok(()) => {}
        Err(Failure::Usage(e)) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
        Err(Failure::Refused(e)) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

/// Why a command did not run: it was called wrongly, or the wallet said no.
enum Failure {
    Usage(String),
    Refused(String),
}
impl From<String> for Failure {
    fn from(e: String) -> Failure {
        Failure::Usage(e)
    }
}

fn run(a: &[String]) -> Result<(), Failure> {
    let arg = |i: usize| a.get(i).map(|s| s.as_str()).ok_or_else(|| format!("missing argument {}; `signer help` lists the commands", i - 1));
    let int = |i: usize| -> Result<u32, String> { number(arg(i)?, "a numeric argument") };
    match a.get(1).map(|s| s.as_str()) {
        Some("vectors") => vectors(a.get(2).map(|s| s.as_str()).unwrap_or("test/vectors")),
        Some("help") | Some("--help") | Some("-h") => println!("{USAGE}"),
        Some(c) if c.starts_with("wallet-") => wallet_cmd(c, a).map_err(Failure::Refused)?,
        Some("cost") => {
            let h: u32 = if a.len() > 2 { int(2)? } else { 2 };
            let n: u32 = if a.len() > 3 { int(3)? } else { 50 };
            let sk = det("cost-sk", 0);
            let ps = det_seed("cost-pub", 0);
            let t0 = hashes();
            ts::root(&sk, &ps, h, 0);
            let tree = hashes() - t0;
            let (mut grind, mut rest) = (0u64, 0u64);
            for i in 0..n {
                let msg = det("cost-msg", i);
                let a0 = hashes();
                let (rho, _) = ts::find_rho(&sk, &ps, i << h, &msg, 0);
                let a1 = hashes();
                ts::sign_with_rho(&sk, &ps, h, i << h, &msg, &rho);
                grind += a1 - a0;
                rest += hashes() - a1;
            }
            let (grind, rest) = (grind / n as u64, rest / n as u64);
            println!("profile {}, tree height {} ({} one-time keys per tree), averaged over {} signatures", ts::PROFILE, h, 1u32 << h, n);
            println!("build one tree (the next root, or the current tree if it is not cached): {tree} hashes");
            println!("grind the randomizer until the digits hit the target sum:                {grind} hashes");
            println!("sign, including rebuilding the current tree for the authentication path:  {rest} hashes");
            println!("per transaction, nothing cached (next root + grind + sign):               {} hashes", tree + grind + rest);
            println!("per transaction, current tree cached from the previous transaction:       {} hashes", grind + rest);
        }
        Some("ts-vectors") => ts_vectors(a.get(2).map(|s| s.as_str()).unwrap_or("test/vectors")),
        Some("ts-fuzz") => {
            let (n, seed) = (int(2)?, int(3)?);
            for i in 0..n {
                let c = fuzz_case(seed, i);
                println!(
                    "{{\"pubSeed\":\"{}\",\"height\":{},\"root\":\"{}\",\"msg\":\"{}\",\"sigBytes\":\"{}\",\"valid\":{}}}",
                    hx(&c.ps), c.height, hx(&c.root), hx(&c.msg), hx(&c.sig), c.valid
                );
            }
        }
        Some("ts-fuzz-case") => {
            // abi.encode(bytes32 pubSeed, uint256 height, bytes32 root, bytes32 msg, bool valid, bytes sig)
            let c = fuzz_case(int(2)?, int(3)?);
            let word = |b: &[u8], left: bool| {
                let mut w = [0u8; 32];
                if left { w[..b.len()].copy_from_slice(b) } else { w[32 - b.len()..].copy_from_slice(b) }
                hex::encode(w)
            };
            let mut out = String::from("0x");
            out += &word(&c.ps, true);
            out += &word(&be32(c.height), false);
            out += &word(&c.root, true);
            out += &word(&c.msg, true);
            out += &word(&[c.valid as u8], false);
            out += &word(&be32(6 * 32), false);
            out += &word(&be32(c.sig.len() as u32), false);
            out += &hex::encode(&c.sig);
            out += &"00".repeat((32 - c.sig.len() % 32) % 32);
            print!("{out}");
        }
        Some("fors-pk") => print!("{}", hx(&fors::public_key(&parse32(arg(2)?)?, &parse_seed(arg(3)?)?))),
        Some("fors-sign") => print!("{}", hx(&fors::sign(&parse32(arg(2)?)?, &parse_seed(arg(3)?)?, &parse32(arg(4)?)?))),
        Some("fors-vectors") => fors_vectors(a.get(2).map(|s| s.as_str()).unwrap_or("test/vectors")),
        Some("ts-epoch") => {
            let (sk, ps, e) = (parse32(arg(2)?)?, parse_seed(arg(3)?)?, int(4)?);
            let (sk_e, ps_e) = ts::epoch_keys(&sk, &ps, e);
            let mut word = [0u8; 32];
            word[..ts::SEED_LEN].copy_from_slice(&ps_e);
            print!("0x{}{}", hex::encode(sk_e), hex::encode(word));
        }
        Some("ts-root") => {
            let (sk, ps, h, tree) = (parse32(arg(2)?)?, parse_seed(arg(3)?)?, int(4)?, int(5)?);
            print!("{}", hx(&ts::root(&sk, &ps, h, tree)));
        }
        Some("ts-sign") => {
            let (sk, ps, h, leaf, msg) = (parse32(arg(2)?)?, parse_seed(arg(3)?)?, int(4)?, int(5)?, parse32(arg(6)?)?);
            print!("{}", hx(&ts::sign(&sk, &ps, h, leaf, &msg)));
        }
        Some("root") => {
            let (sk, ps, h) = (parse32(arg(2)?)?, parse32(arg(3)?)?, int(4)?);
            let levels = xmss_tree(&ps, &xmss_leaves(&sk, &ps, h));
            print!("{}", hx(&levels.last().unwrap()[0]));
        }
        Some("sign") => {
            let (sk, ps, h, leaf, msg) = (parse32(arg(2)?)?, parse32(arg(3)?)?, int(4)?, int(5)?, parse32(arg(6)?)?);
            print!("{}", hx(&xmss_sign_bytes(&sk, &ps, h, leaf, &msg)));
        }
        Some("selftest") => {
            let sk = det("t", 1); let ps = det("p", 1);
            for leaf in 0..4 {
                let msg = det("m", leaf);
                let sb = xmss_sign_bytes(&sk, &ps, 2, leaf, &msg);
                let sig: Vec<H> = (0..LEN).map(|i| sb[4 + 32 * i..4 + 32 * (i + 1)].try_into().unwrap()).collect();
                let auth: Vec<H> = (0..2).map(|k| sb[4 + LEN * 32 + 32 * k..4 + LEN * 32 + 32 * (k + 1)].try_into().unwrap()).collect();
                let root = xmss_root_from_leaf(&ps, leaf, wots_pk_from_sig(&ps, leaf, &msg, &sig), &auth);
                assert_eq!(root, xmss_tree(&ps, &xmss_leaves(&sk, &ps, 2)).last().unwrap()[0]);
            }
            let ps16 = det_seed("p", 1);
            for tree in 0..2u32 {
                let r = ts::root(&sk, &ps16, 3, tree);
                for leaf in (tree << 3)..((tree + 1) << 3) {
                    let msg = det("m", leaf);
                    let sig = ts::sign(&sk, &ps16, 3, leaf, &msg);
                    assert_eq!(sig.len(), ts::SIG_FIXED + ts::N * 3);
                    assert!(ts::verify(&ps16, 3, &r, &msg, &sig));
                    assert!(!ts::verify(&ps16, 3, &r, &det("m", leaf + 100), &sig));
                }
            }
            println!("selftest ok");
        }
        Some(other) => return Err(Failure::Usage(format!("unknown command {other}; `signer help` lists them"))),
        None => return Err(Failure::Usage(format!("no command given\n\n{USAGE}"))),
    }
    Ok(())
}
