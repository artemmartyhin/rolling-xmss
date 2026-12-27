//! Test vectors for the Solidity tests and for tools/ref_verify.py, and the cases of the differential
//! test. Everything here is deterministic: the same build writes the same files.

use crate::args::{flat, hx, hxs};
use crate::earlier::{
    wots_pk, wots_pk_from_sig, wots_pk_hash, wots_sign, xmss_leaves, xmss_sign_bytes, xmss_tree, LEN,
};
use crate::{be32, fors, keccak, ts, H};
use serde::Serialize;

pub(crate) fn det_seed(tag: &str, i: u32) -> ts::Seed {
    det(tag, i)[..ts::SEED_LEN].try_into().unwrap()
}

pub(crate) fn det(tag: &str, i: u32) -> H {
    keccak(&[tag.as_bytes(), &be32(i)])
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TsVec {
    name: String,
    pub_seed: String,
    height: u32,
    root: String,
    leaf: u32,
    msg: String,
    sig_bytes: String,
    valid: bool,
}

pub(crate) fn ts_vectors(out: &str) {
    let sk = det("ts-sk", 1);
    let ps = det_seed("ts-pub", 1);
    let h = 4u32;
    let roots = [
        ts::root(&sk, &ps, h, 0),
        ts::root(&sk, &ps, h, 1),
        ts::root(&sk, &ps, h, 3),
    ];
    let root_of = |leaf: u32| match leaf >> h {
        0 => roots[0],
        1 => roots[1],
        _ => roots[2],
    };
    let mut v = vec![];
    let mut push = |name: &str, hh: u32, root: ts::V, leaf: u32, msg: H, sig: Vec<u8>, valid: bool| {
        assert_eq!(ts::verify(&ps, hh, &root, &msg, &sig), valid, "{name}");
        v.push(TsVec {
            name: name.into(),
            pub_seed: hx(&ps),
            height: hh,
            root: hx(&root),
            leaf,
            msg: hx(&msg),
            sig_bytes: hx(&sig),
            valid,
        });
    };
    // leaves of tree 0, tree 1 (16..31) and tree 3 (48..63): global indices, one root per tree
    for leaf in [0u32, 1, 6, 15, 16, 29, 63] {
        let msg = det("ts-msg", leaf);
        push(
            &format!("ok_leaf{leaf}"),
            h,
            root_of(leaf),
            leaf,
            msg,
            ts::sign(&sk, &ps, h, leaf, &msg),
            true,
        );
    }
    {
        // a taller tree, the size the comparison in bench/ uses for every scheme that has a tree
        let r10 = ts::root(&sk, &ps, 10, 0);
        let msg = det("ts-msg", 777);
        push(
            "ok_h10_leaf777",
            10,
            r10,
            777,
            msg,
            ts::sign(&sk, &ps, 10, 777, &msg),
            true,
        );
    }
    let msg3 = det("ts-msg", 3);
    let good = ts::sign(&sk, &ps, h, 3, &msg3);
    push("bad_wrong_msg", h, roots[0], 3, det("ts-msg", 4), good.clone(), false);
    {
        // randomizer replaced: digits no longer sum to the target
        let mut ctr = 0;
        let mut sig = good.clone();
        loop {
            let rho = ts::rho_candidate(&det("other", 0), 3, &msg3, ctr);
            if ts::digit_sum(&ts::digits(&ps, 3, &rho, &msg3)) != ts::TARGET {
                sig[4..ts::CHAINS_OFF].copy_from_slice(&rho);
                break;
            }
            ctr += 1;
        }
        push("bad_rho_wrong_sum", h, roots[0], 3, msg3, sig, false);
    }
    {
        // another randomizer that DOES hit the target sum, with chain values made for the first one
        let (rho0, c0) = ts::find_rho(&sk, &ps, 3, &msg3, 0);
        let (rho1, _) = ts::find_rho(&sk, &ps, 3, &msg3, c0 + 1);
        assert_ne!(rho0, rho1);
        let mut sig = good.clone();
        sig[4..ts::CHAINS_OFF].copy_from_slice(&rho1);
        push("bad_rho_same_sum", h, roots[0], 3, msg3, sig, false);
    }
    {
        // auth path of a different leaf
        let mut sig = ts::sign(&sk, &ps, h, 5, &det("ts-msg", 5));
        let other = ts::sign(&sk, &ps, h, 9, &det("ts-msg", 9));
        let off = ts::SIG_FIXED;
        sig[off..].copy_from_slice(&other[off..]);
        push("bad_wrong_auth", h, roots[0], 5, det("ts-msg", 5), sig, false);
    }
    {
        // valid signature of tree 1 checked against the root of tree 0
        let msg = det("ts-msg", 16);
        push(
            "bad_wrong_tree_root",
            h,
            roots[0],
            16,
            msg,
            ts::sign(&sk, &ps, h, 16, &msg),
            false,
        );
    }
    {
        // one chain value flipped
        let mut sig = good.clone();
        sig[ts::CHAINS_OFF + ts::N * 7] ^= 1;
        push("bad_chain_value", h, roots[0], 3, msg3, sig, false);
    }
    {
        // truncated
        let mut sig = good.clone();
        sig.truncate(sig.len() - ts::N);
        push("bad_length", h, roots[0], 3, msg3, sig, false);
    }
    {
        // the tree the account uses: four leaves. Appended last so that the vectors above keep their places.
        let r2 = ts::root(&sk, &ps, 2, 0);
        let msg = det("ts-msg", 2);
        push("ok_h2_leaf2", 2, r2, 2, msg, ts::sign(&sk, &ps, 2, 2, &msg), true);
    }
    std::fs::write(format!("{out}/ts.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
    eprintln!("wrote {out}/ts.json ({} vectors, profile {})", v.len(), ts::PROFILE);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WotsVec {
    name: String,
    sk_seed: String,
    pub_seed: String,
    leaf: u32,
    pk: Vec<String>,
    pk_hash: String,
    msg: String,
    sig: Vec<String>,
    sig_bytes: String,
    valid: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct XmssVec {
    name: String,
    sk_seed: String,
    pub_seed: String,
    height: u32,
    root: String,
    leaf: u32,
    msg: String,
    sig_bytes: String,
    valid: bool,
}

pub(crate) fn vectors(out: &str) {
    let mut wv = vec![];
    for i in 0..4u32 {
        let sk = det("sk", i);
        let ps = det("pub", i);
        let msg = det("msg", i);
        let pk = wots_pk(&sk, &ps, 0);
        let pkh = wots_pk_hash(&ps, 0, &pk);
        let sig = wots_sign(&sk, &ps, 0, &msg);
        assert_eq!(wots_pk_from_sig(&ps, 0, &msg, &sig), pkh);
        wv.push(WotsVec {
            name: format!("ok_{i}"),
            sk_seed: hx(&sk),
            pub_seed: hx(&ps),
            leaf: 0,
            pk: hxs(&pk),
            pk_hash: hx(&pkh),
            msg: hx(&msg),
            sig: hxs(&sig),
            sig_bytes: flat(&sig),
            valid: true,
        });
    }
    // edge messages: all zero nibbles (max checksum 960) and all 0xf (checksum 0)
    for (name, msg) in [("edge_zero", [0u8; 32]), ("edge_ff", [0xffu8; 32])] {
        let sk = det("sk", 9);
        let ps = det("pub", 9);
        let pk = wots_pk(&sk, &ps, 0);
        let pkh = wots_pk_hash(&ps, 0, &pk);
        let sig = wots_sign(&sk, &ps, 0, &msg);
        wv.push(WotsVec {
            name: name.into(),
            sk_seed: hx(&sk),
            pub_seed: hx(&ps),
            leaf: 0,
            pk: hxs(&pk),
            pk_hash: hx(&pkh),
            msg: hx(&msg),
            sig: hxs(&sig),
            sig_bytes: flat(&sig),
            valid: true,
        });
    }
    // negative: signature of msg A presented for msg B (forgery attempt must fail)
    {
        let sk = det("sk", 0);
        let ps = det("pub", 0);
        let pk = wots_pk(&sk, &ps, 0);
        let pkh = wots_pk_hash(&ps, 0, &pk);
        let sig = wots_sign(&sk, &ps, 0, &det("msg", 0));
        let other = det("msg", 1);
        wv.push(WotsVec {
            name: "bad_wrong_msg".into(),
            sk_seed: hx(&sk),
            pub_seed: hx(&ps),
            leaf: 0,
            pk: hxs(&pk),
            pk_hash: hx(&pkh),
            msg: hx(&other),
            sig: hxs(&sig),
            sig_bytes: flat(&sig),
            valid: false,
        });
    }
    std::fs::write(format!("{out}/wots.json"), serde_json::to_string_pretty(&wv).unwrap()).unwrap();

    let mut xv = vec![];
    let sk = det("xsk", 1);
    let ps = det("xpub", 1);
    let h = 4u32;
    let levels = xmss_tree(&ps, &xmss_leaves(&sk, &ps, h));
    let root = levels.last().unwrap()[0];
    for leaf in [0u32, 1, 7, 15] {
        let msg = det("xmsg", leaf);
        let sb = xmss_sign_bytes(&sk, &ps, h, leaf, &msg);
        xv.push(XmssVec {
            name: format!("ok_leaf{leaf}"),
            sk_seed: hx(&sk),
            pub_seed: hx(&ps),
            height: h,
            root: hx(&root),
            leaf,
            msg: hx(&msg),
            sig_bytes: hx(&sb),
            valid: true,
        });
    }
    {
        // negative: valid sig for leaf 3, but message swapped
        let sb = xmss_sign_bytes(&sk, &ps, h, 3, &det("xmsg", 3));
        xv.push(XmssVec {
            name: "bad_wrong_msg".into(),
            sk_seed: hx(&sk),
            pub_seed: hx(&ps),
            height: h,
            root: hx(&root),
            leaf: 3,
            msg: hx(&det("xmsg", 4)),
            sig_bytes: hx(&sb),
            valid: false,
        });
    }
    {
        // negative: auth path from another leaf
        let mut sb = xmss_sign_bytes(&sk, &ps, h, 5, &det("xmsg", 5));
        let other = xmss_sign_bytes(&sk, &ps, h, 6, &det("xmsg", 6));
        let off = 4 + LEN * 32;
        sb[off..].copy_from_slice(&other[off..]);
        xv.push(XmssVec {
            name: "bad_wrong_auth".into(),
            sk_seed: hx(&sk),
            pub_seed: hx(&ps),
            height: h,
            root: hx(&root),
            leaf: 5,
            msg: hx(&det("xmsg", 5)),
            sig_bytes: hx(&sb),
            valid: false,
        });
    }
    std::fs::write(format!("{out}/xmss.json"), serde_json::to_string_pretty(&xv).unwrap()).unwrap();
    eprintln!(
        "wrote {out}/wots.json ({} vectors) and {out}/xmss.json ({} vectors), root {}",
        wv.len(),
        xv.len(),
        hx(&root)
    );
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ForsVec {
    name: String,
    pub_seed: String,
    pk: String,
    msg: String,
    sig_bytes: String,
    valid: bool,
}

pub(crate) fn fors_vectors(out: &str) {
    let sk = det("fors-sk", 1);
    let ps = det_seed("fors-pub", 1);
    let pk = fors::public_key(&sk, &ps);
    let mut v = vec![];
    let mut push = |name: &str, ps: ts::Seed, pk: ts::V, msg: H, sig: Vec<u8>, valid: bool| {
        assert_eq!(fors::verify(&ps, &pk, &msg, &sig), valid, "{name}");
        v.push(ForsVec {
            name: name.into(),
            pub_seed: hx(&ps),
            pk: hx(&pk),
            msg: hx(&msg),
            sig_bytes: hx(&sig),
            valid,
        });
    };
    for i in 0..4u32 {
        let msg = det("fors-msg", i);
        push(&format!("ok_{i}"), ps, pk, msg, fors::sign(&sk, &ps, &msg), true);
    }
    let m0 = det("fors-msg", 0);
    let good = fors::sign(&sk, &ps, &m0);
    push("bad_wrong_msg", ps, pk, det("fors-msg", 1), good.clone(), false);
    {
        let mut s = good.clone();
        s[0] ^= 1;
        push("bad_randomizer", ps, pk, m0, s, false);
    }
    {
        let mut s = good.clone();
        s[ts::RHO_LEN] ^= 1;
        push("bad_secret_value", ps, pk, m0, s, false);
    }
    {
        let mut s = good.clone();
        let n = s.len();
        s[n - 1] ^= 1;
        push("bad_last_sibling", ps, pk, m0, s, false);
    }
    {
        let mut s = good.clone();
        s.truncate(s.len() - 1);
        push("bad_length", ps, pk, m0, s, false);
    }
    {
        // another key under the same public seed
        let other = fors::public_key(&det("fors-sk", 2), &ps);
        push("bad_other_key", ps, other, m0, good.clone(), false);
    }
    {
        let mut p2 = ps;
        p2[0] ^= 1;
        push("bad_other_seed", p2, pk, m0, good.clone(), false);
    }
    std::fs::write(format!("{out}/fors.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
    eprintln!("wrote {out}/fors.json ({} vectors, profile {})", v.len(), ts::PROFILE);
}

/// One case of the differential test: a signature, valid or damaged in one of several ways, together
/// with what the reference verifier says about it. Deterministic in (seed, i).
pub(crate) struct FuzzCase {
    pub ps: ts::Seed,
    pub height: u32,
    pub root: ts::V,
    pub msg: H,
    pub sig: Vec<u8>,
    pub valid: bool,
}

pub(crate) fn fuzz_case(seed: u32, i: u32) -> FuzzCase {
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
        0..=2 => {}                                               // untouched
        3 => sig[at] ^= bit,                                      // one bit anywhere in the signature
        4 => msg[at % 32] ^= bit,                                 // another message
        5 => root[at % ts::N] ^= bit,                             // another root
        6 => ps[at % ts::SEED_LEN] ^= bit,                        // another public seed
        7 => sig.truncate(sig.len() - 1 - at % ts::N),            // too short
        8 => sig.extend_from_slice(&r("tail")[..1 + at % ts::N]), // too long
        _ => {
            // right signature, a sibling leaf's index
            let other = (tree << height) + (leaf + 1) % (1 << height).max(2);
            sig[..4].copy_from_slice(&be32(other));
        }
    }
    let valid = ts::verify(&ps, height, &root, &msg, &sig);
    FuzzCase {
        ps,
        height,
        root,
        msg,
        sig,
        valid,
    }
}
