//! A stateful wallet on top of ts.rs: the part that must never hand out two signatures for one leaf.
//!
//! The rule that makes a one-time signature safe is enforced here, not on chain: the state file is
//! written and flushed to disk BEFORE a signature leaves the process. If the process dies in between,
//! a leaf is wasted, never reused.
//!
//! Two kinds of wallet share one file format:
//!   hot       transaction number n is signed by a leaf of tree n (leaves n << h .. (n+1) << h). The
//!             leaves of a tree are a budget for signing DIFFERENT messages for the same n. Asking again
//!             for a message already signed returns the same signature and spends nothing.
//!   recovery  a single tree of 2^h leaves starting at RECOVERY_BASE, used strictly in order.
//!
//! The secret seed sits in the file in the clear. That is fine for a test tool and not for real funds.
use crate::ts;
use crate::H;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

pub const RECOVERY_BASE: u32 = 0x8000_0000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Wallet {
    pub version: u32,
    /// Parameter set the keys were made for. Signing with another one would produce garbage.
    pub profile: String,
    /// "hot" or "recovery"
    pub kind: String,
    pub sk_seed: String,
    pub pub_seed: String,
    pub height: u32,
    /// hot: transaction number the entries of `signed` belong to. recovery: unused.
    pub nonce: u64,
    /// Messages already signed, as hex. hot: for transaction `nonce`, position = leaf offset in the tree.
    /// recovery: all of them, position = leaf offset from RECOVERY_BASE.
    pub signed: Vec<String>,
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn unhex<const L: usize>(s: &str) -> Result<[u8; L], String> {
    let v = hex::decode(s.trim_start_matches("0x")).map_err(|e| format!("bad hex: {e}"))?;
    v.try_into().map_err(|_| format!("expected {L} bytes"))
}

impl Wallet {
    pub fn new(kind: &str, height: u32, sk_seed: H, pub_seed: ts::Seed) -> Result<Wallet, String> {
        if kind != "hot" && kind != "recovery" {
            return Err("kind must be hot or recovery".into());
        }
        if height > 16 {
            return Err("height above 16".into());
        }
        Ok(Wallet {
            version: 1,
            profile: ts::PROFILE.into(),
            kind: kind.into(),
            sk_seed: hx(&sk_seed),
            pub_seed: hx(&pub_seed),
            height,
            nonce: 0,
            signed: vec![],
        })
    }

    pub fn load(path: &Path) -> Result<Wallet, String> {
        let w: Wallet = serde_json::from_slice(&fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if w.profile != ts::PROFILE {
            return Err(format!("wallet was made for profile {}, this signer is built for {}", w.profile, ts::PROFILE));
        }
        Ok(w)
    }

    /// Write to a temporary file, flush it to disk, then replace the wallet file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let tmp = path.with_extension("tmp");
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(&serde_json::to_vec_pretty(self).unwrap()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    fn sk(&self) -> Result<H, String> {
        unhex::<32>(&self.sk_seed)
    }
    pub fn seed(&self) -> Result<ts::Seed, String> {
        unhex::<{ ts::SEED_LEN }>(&self.pub_seed)
    }

    /// Root of hot tree `tree`, or of the recovery tree (argument ignored).
    pub fn root(&self, tree: u32) -> Result<ts::V, String> {
        let t = if self.kind == "recovery" { RECOVERY_BASE >> self.height } else { tree };
        if self.kind == "hot" && (t as u64) << self.height >= RECOVERY_BASE as u64 {
            return Err("hot leaf space exhausted".into());
        }
        Ok(ts::root(&self.sk()?, &self.seed()?, self.height, t))
    }

    /// Decide which leaf signs `msg` and record it. Returns (leaf, state changed).
    /// `chain_nonce` is the account's on-chain transaction number (ignored for a recovery wallet).
    fn reserve(&mut self, chain_nonce: u64, msg: &H) -> Result<(u32, bool), String> {
        let m = hx(msg);
        let capacity = 1usize << self.height;
        if self.kind == "recovery" {
            if let Some(k) = self.signed.iter().position(|x| *x == m) {
                return Ok((RECOVERY_BASE + k as u32, false));
            }
            if self.signed.len() >= capacity {
                return Err("the recovery tree is used up".into());
            }
            self.signed.push(m);
            return Ok((RECOVERY_BASE + self.signed.len() as u32 - 1, true));
        }
        if chain_nonce < self.nonce {
            return Err(format!(
                "the chain is at transaction {chain_nonce} but this wallet already signed for {}: wrong chain or wrong wallet file",
                self.nonce
            ));
        }
        let mut changed = false;
        if chain_nonce > self.nonce {
            // a transaction landed: its tree is dead, start on the next one
            self.nonce = chain_nonce;
            self.signed.clear();
            changed = true;
        }
        if (self.nonce + 1) << self.height > RECOVERY_BASE as u64 {
            return Err("hot leaf space exhausted".into());
        }
        let base = (self.nonce << self.height) as u32;
        if let Some(k) = self.signed.iter().position(|x| *x == m) {
            return Ok((base + k as u32, changed));
        }
        if self.signed.len() >= capacity {
            return Err(format!(
                "all {capacity} one-time keys for transaction {} have signed different messages. \
                 Send one of those, or use the recovery wallet",
                self.nonce
            ));
        }
        self.signed.push(m);
        Ok((base + self.signed.len() as u32 - 1, true))
    }

    /// Sign `msg`. The wallet file at `path` is updated and flushed before the signature is computed.
    pub fn sign(&mut self, path: &Path, chain_nonce: u64, msg: &H) -> Result<Vec<u8>, String> {
        let (leaf, changed) = self.reserve(chain_nonce, msg)?;
        if changed {
            self.save(path)?;
        }
        Ok(ts::sign(&self.sk()?, &self.seed()?, self.height, leaf, msg))
    }
}

pub fn random32() -> Result<H, String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| format!("no system randomness: {e}"))?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("rolling-xmss-{}-{}.json", name, std::process::id()));
        let _ = fs::remove_file(&p);
        p
    }
    fn msg(i: u8) -> H {
        [i; 32]
    }
    fn hot(h: u32) -> Wallet {
        Wallet::new("hot", h, [7; 32], [9; ts::SEED_LEN]).unwrap()
    }
    fn leaf_of(sig: &[u8]) -> u32 {
        u32::from_be_bytes(sig[..4].try_into().unwrap())
    }

    #[test]
    fn same_message_same_signature_no_leaf_spent() {
        let p = tmp("same");
        let mut w = hot(2);
        let a = w.sign(&p, 0, &msg(1)).unwrap();
        let b = w.sign(&p, 0, &msg(1)).unwrap();
        assert_eq!(a, b);
        assert_eq!(w.signed.len(), 1);
    }

    #[test]
    fn different_messages_take_different_leaves_until_the_tree_is_full() {
        let p = tmp("full");
        let mut w = hot(2);
        let leaves: Vec<u32> = (1..=4).map(|i| leaf_of(&w.sign(&p, 0, &msg(i)).unwrap())).collect();
        assert_eq!(leaves, vec![0, 1, 2, 3]);
        assert!(w.sign(&p, 0, &msg(5)).is_err());
        // an already signed message is still available
        assert_eq!(leaf_of(&w.sign(&p, 0, &msg(2)).unwrap()), 1);
    }

    #[test]
    fn a_landed_transaction_moves_to_the_next_tree() {
        let p = tmp("next");
        let mut w = hot(2);
        w.sign(&p, 0, &msg(1)).unwrap();
        w.sign(&p, 0, &msg(2)).unwrap();
        assert_eq!(leaf_of(&w.sign(&p, 1, &msg(3)).unwrap()), 4);
        assert_eq!(w.nonce, 1);
        assert_eq!(w.signed.len(), 1);
        // the chain cannot go backwards
        assert!(w.sign(&p, 0, &msg(4)).is_err());
    }

    #[test]
    fn state_is_on_disk_before_the_signature_is_returned() {
        let p = tmp("disk");
        let mut w = hot(2);
        w.save(&p).unwrap();
        w.sign(&p, 0, &msg(1)).unwrap();
        // a second process that reloads the file must see the leaf as spent and take the next one
        let mut again = Wallet::load(&p).unwrap();
        assert_eq!(again.signed.len(), 1);
        assert_eq!(leaf_of(&again.sign(&p, 0, &msg(2)).unwrap()), 1);
        assert_eq!(Wallet::load(&p).unwrap().signed.len(), 2);
    }

    #[test]
    fn signatures_verify_and_recovery_wallet_counts_up() {
        let p = tmp("rec");
        let mut w = hot(2);
        let sig = w.sign(&p, 3, &msg(1)).unwrap();
        assert!(ts::verify(&w.seed().unwrap(), 2, &w.root(3).unwrap(), &msg(1), &sig));

        let mut r = Wallet::new("recovery", 2, [8; 32], [9; ts::SEED_LEN]).unwrap();
        let s0 = r.sign(&p, 0, &msg(1)).unwrap();
        let s1 = r.sign(&p, 0, &msg(2)).unwrap();
        assert_eq!(leaf_of(&s0), RECOVERY_BASE);
        assert_eq!(leaf_of(&s1), RECOVERY_BASE + 1);
        assert!(ts::verify(&r.seed().unwrap(), 2, &r.root(0).unwrap(), &msg(2), &s1));
        r.sign(&p, 0, &msg(3)).unwrap();
        r.sign(&p, 0, &msg(4)).unwrap();
        assert!(r.sign(&p, 0, &msg(5)).is_err());
    }
}
