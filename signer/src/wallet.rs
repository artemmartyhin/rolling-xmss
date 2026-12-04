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
//!   recovery  a FORS key (fors.rs). It has no state that matters for safety: the message decides what a
//!             signature reveals. The file only counts the different messages signed, because the key
//!             weakens gradually once there are more than FORS_SIGS of them.
//!
//! The secret seed sits in the file in the clear. That is fine for a test tool and not for real funds.
use crate::fors;
use crate::ts;
use crate::H;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Entry of `signed` that stands for "this leaf may have signed something; nobody knows what".
pub const UNKNOWN: &str = "unknown";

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
    /// recovery: every different message signed so far.
    pub signed: Vec<String>,
    /// Randomizer used for each entry of `signed`. Signing a message again must reproduce the very same
    /// signature: the same leaf with another randomizer would be a second, different one-time signature.
    /// So the randomizer is stored, not recomputed, and survives changes in how the signer searches for it.
    #[serde(default)]
    pub rhos: Vec<String>,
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
            rhos: vec![],
        })
    }

    /// Rebuild a wallet from its seeds when the state file is lost.
    ///
    /// The seeds say which keys exist, not which of them have signed. The only safe reading of a lost
    /// state is that every leaf that could have signed did:
    ///   hot       all leaves of the tree of the current transaction number are treated as spent. The
    ///             wallet cannot sign until the chain moves on, by a pending transaction landing or by
    ///             the recovery wallet installing the next root.
    ///   recovery  nothing to reconstruct: a FORS key signs from its seed alone. The count of earlier
    ///             signatures is lost, which only matters for the advice about FORS_SIGS.
    pub fn restore(kind: &str, height: u32, sk_seed: H, pub_seed: ts::Seed, chain_nonce: u64) -> Result<Wallet, String> {
        let mut w = Wallet::new(kind, height, sk_seed, pub_seed)?;
        if kind == "hot" {
            w.nonce = chain_nonce;
            w.signed = vec![UNKNOWN.to_string(); 1usize << height];
            w.rhos = vec![String::new(); 1usize << height];
        }
        Ok(w)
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

    /// Secret seed, public seed and first leaf index for the tree of transaction number `nonce`.
    fn tree_of(&self, nonce: u64) -> Result<(H, ts::Seed, u32), String> {
        let (epoch, tree) = ts::locate(nonce, self.height);
        let (sk, seed) = ts::epoch_keys(&self.sk()?, &self.seed()?, epoch);
        Ok((sk, seed, tree << self.height))
    }

    /// Root of the hot tree of transaction number `nonce`, or the FORS recovery key (argument ignored).
    pub fn root(&self, nonce: u64) -> Result<ts::V, String> {
        if self.kind == "recovery" {
            return Ok(fors::public_key(&self.sk()?, &self.seed()?));
        }
        let (sk, seed, base) = self.tree_of(nonce)?;
        Ok(ts::root(&sk, &seed, self.height, base >> self.height))
    }

    /// Position of `msg` among the messages already signed with the current key set, if any.
    fn position(&self, msg: &H) -> Option<usize> {
        let m = hx(msg);
        self.signed.iter().position(|x| *x == m)
    }

    /// Bring a hot wallet in line with the chain: a landed transaction kills its tree.
    /// Returns whether the state changed.
    fn sync(&mut self, chain_nonce: u64) -> Result<bool, String> {
        if self.kind == "recovery" {
            return Ok(false);
        }
        if chain_nonce < self.nonce {
            return Err(format!(
                "the chain is at transaction {chain_nonce} but this wallet already signed for {}: wrong chain or wrong wallet file",
                self.nonce
            ));
        }
        if chain_nonce > self.nonce {
            self.nonce = chain_nonce;
            self.signed.clear();
            self.rhos.clear();
            return Ok(true);
        }
        Ok(false)
    }

    /// Sign `msg`. `chain_nonce` is the account's on-chain transaction number (ignored for a recovery
    /// wallet). The leaf and the randomizer are written to `path` and flushed before the signature is
    /// computed; asking again for the same message reproduces the same signature and spends nothing.
    pub fn sign(&mut self, path: &Path, chain_nonce: u64, msg: &H) -> Result<Vec<u8>, String> {
        if self.kind == "recovery" {
            return self.sign_recovery(path, msg);
        }
        let mut changed = self.sync(chain_nonce)?;
        let (sk, seed, base) = self.tree_of(self.nonce)?;
        let (leaf, rho) = match self.position(msg) {
            Some(k) => {
                let rho = self.rhos.get(k).filter(|r| !r.is_empty()).ok_or(
                    "this message was signed by an older signer that did not record its randomizer;                      signing it again could reuse a one-time key with a different signature. Refusing",
                )?;
                (base + k as u32, unhex::<{ ts::RHO_LEN }>(rho)?)
            }
            None => {
                let capacity = 1usize << self.height;
                if self.signed.len() >= capacity {
                    return Err(format!(
                        "all {capacity} one-time keys for transaction {} have signed different messages; send one of those, or use the recovery wallet",
                        self.nonce
                    ));
                }
                let leaf = base + self.signed.len() as u32;
                let (rho, _) = ts::try_find_rho(&sk, &seed, leaf, msg, 0)
                    .ok_or("no randomizer found within the cap; this message cannot be signed with this key")?;
                self.signed.push(hx(msg));
                self.rhos.push(hx(&rho));
                changed = true;
                (leaf, rho)
            }
        };
        if changed {
            self.save(path)?;
        }
        Ok(ts::sign_with_rho(&sk, &seed, self.height, leaf, msg, &rho))
    }
}

impl Wallet {
    /// FORS signature of `msg`. Nothing here is needed for safety: the same message always gives the same
    /// signature, and a new message reveals a little more of the key. The file keeps count because past
    /// FORS_SIGS different messages the key drops below full strength, and the owner should know.
    fn sign_recovery(&mut self, path: &Path, msg: &H) -> Result<Vec<u8>, String> {
        if self.position(msg).is_none() {
            if self.signed.len() >= crate::ts_params::FORS_SIGS {
                return Err(format!(
                    "this recovery key has signed {} different messages, the number it keeps full strength for. \
                     Move the account to a new recovery key instead of signing more with this one",
                    self.signed.len()
                ));
            }
            self.signed.push(hx(msg));
            self.rhos.push(String::new());
            self.save(path)?;
        }
        Ok(fors::sign(&self.sk()?, &self.seed()?, msg))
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
    fn a_resigned_message_uses_the_recorded_randomizer() {
        let p = tmp("rho");
        let mut w = hot(2);
        let a = w.sign(&p, 0, &msg(1)).unwrap();
        // Pretend the signer's search changed: any other valid randomizer must not be used on re-sign.
        let (other, _) = ts::find_rho(&[7; 32], &[9; ts::SEED_LEN], 0, &msg(1), 100_000);
        assert_ne!(hx(&other), w.rhos[0]);
        assert_eq!(w.sign(&p, 0, &msg(1)).unwrap(), a);
        // An entry without a recorded randomizer (older wallet file) is refused, not guessed.
        w.rhos.clear();
        assert!(w.sign(&p, 0, &msg(1)).is_err());
        // ... while a new message still gets the next leaf
        assert_eq!(leaf_of(&w.sign(&p, 1, &msg(2)).unwrap()), 4);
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
    fn a_restored_hot_wallet_waits_for_the_chain_to_move() {
        let p = tmp("restore");
        let mut w = Wallet::restore("hot", 2, [7; 32], [9; ts::SEED_LEN], 5).unwrap();
        // transaction 5 may have been signed with any of its four leaves before the state was lost
        assert!(w.sign(&p, 5, &msg(1)).is_err());
        // once the chain is at 6 the wallet knows that tree is untouched
        assert_eq!(leaf_of(&w.sign(&p, 6, &msg(1)).unwrap()), 6 << 2);
        // and it produces what the original wallet would have produced there
        let mut original = hot(2);
        assert_eq!(original.sign(&tmp("restore-o"), 6, &msg(1)).unwrap(), w.sign(&p, 6, &msg(1)).unwrap());
    }

    #[test]
    fn a_recovery_wallet_needs_no_state() {
        let p = tmp("rec");
        let mut r = Wallet::new("recovery", 0, [8; 32], [9; ts::SEED_LEN]).unwrap();
        let pk = r.root(0).unwrap();
        let s1 = r.sign(&p, 0, &msg(1)).unwrap();
        assert!(fors::verify(&r.seed().unwrap(), &pk, &msg(1), &s1));
        assert_eq!(r.sign(&p, 0, &msg(1)).unwrap(), s1);
        assert_eq!(r.signed.len(), 1);

        // a wallet rebuilt from the seeds, knowing nothing of the past, produces the same signature
        let mut again = Wallet::restore("recovery", 0, [8; 32], [9; ts::SEED_LEN], 0).unwrap();
        assert_eq!(again.root(0).unwrap(), pk);
        assert_eq!(again.sign(&tmp("rec2"), 0, &msg(1)).unwrap(), s1);

        // the count is advice, enforced so that it is not ignored by accident
        for i in 2..=crate::ts_params::FORS_SIGS as u8 {
            r.sign(&p, 0, &msg(i)).unwrap();
        }
        assert!(r.sign(&p, 0, &msg(200)).is_err());
        assert_eq!(r.sign(&p, 0, &msg(1)).unwrap(), s1);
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
    fn hot_signatures_verify() {
        let p = tmp("ver");
        let mut w = hot(2);
        let sig = w.sign(&p, 3, &msg(1)).unwrap();
        assert!(ts::verify(&w.seed().unwrap(), 2, &w.root(3).unwrap(), &msg(1), &sig));
    }
}
