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
//! What the file protects against, and what it does not:
//!   * the secret seed can be sealed with a password (scrypt, then ChaCha20-Poly1305). An unsealed file
//!     holds it in the clear, which is for tests only;
//!   * the state carries a MAC keyed by the secret, so a file edited by someone without the secret, or
//!     damaged, is refused instead of trusted;
//!   * a lock file keeps two processes on one machine from signing from the same state;
//!   * a wallet that sees the chain move without having signed for it reports another signer instead of
//!     following silently;
//!   * a wallet can be split for a second device: each half owns its own leaves of every tree, so the two
//!     can sign at the same moment and never share a one-time key.
//! What nothing here can prevent: a raw copy of the file, or an old backup put back, used to sign a
//! different message for the same transaction number. The copy looks exactly like the original.
use crate::fors;
use crate::ts;
use crate::{keccak, H};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Entry of `signed` that stands for "this leaf may have signed something; nobody knows what".
pub const UNKNOWN: &str = "unknown";

/// scrypt cost used for new wallets: 2^15 blocks of 1 KiB, about 32 MiB and a tenth of a second.
pub const SCRYPT_LOG_N: u8 = 15;

/// The secret seed, encrypted under a password.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Sealed {
    pub kdf: String,
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Wallet {
    pub version: u32,
    /// Parameter set the keys were made for. Signing with another one would produce garbage.
    pub profile: String,
    /// "hot" or "recovery"
    pub kind: String,
    /// The secret seed in the clear. Present only in an unsealed wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sk_seed: Option<String>,
    /// The secret seed under a password. Present only in a sealed wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Sealed>,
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
    /// The leaves of every tree this file may use: offsets `leaf_first .. leaf_first + leaf_count`.
    /// A count of 0 means the whole tree. Smaller ranges come from `split`.
    #[serde(default)]
    pub leaf_first: u32,
    #[serde(default)]
    pub leaf_count: u32,
    /// keccak256 over the state, keyed by the secret. Empty in files written before it existed.
    #[serde(default)]
    pub mac: String,
    /// The secret seed once the wallet is open. Never written.
    #[serde(skip)]
    unlocked: Option<H>,
}

/// Held while a command reads, changes and writes a wallet file. Two signers started at the same moment
/// would otherwise both read the same state and give the same leaf to two messages.
pub struct Lock(std::path::PathBuf);
impl Lock {
    pub fn acquire(wallet: &Path) -> Result<Lock, String> {
        let p = wallet.with_extension("lock");
        match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(_) => Ok(Lock(p)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                "{} exists: another signer is using this wallet. If none is running, a signer crashed; delete that file",
                p.display()
            )),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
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
            sk_seed: Some(hx(&sk_seed)),
            secret: None,
            pub_seed: hx(&pub_seed),
            height,
            nonce: 0,
            signed: vec![],
            rhos: vec![],
            leaf_first: 0,
            leaf_count: 0,
            mac: String::new(),
            unlocked: Some(sk_seed),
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

    /// Read a wallet file. A sealed wallet comes back closed: call `unlock` before anything that needs
    /// the secret. An unsealed one is open and its MAC has been checked.
    pub fn load(path: &Path) -> Result<Wallet, String> {
        let mut w: Wallet = serde_json::from_slice(&fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if w.profile != ts::PROFILE {
            return Err(format!("wallet was made for profile {}, this signer is built for {}", w.profile, ts::PROFILE));
        }
        match (&w.sk_seed, &w.secret) {
            (Some(sk), None) => {
                w.unlocked = Some(unhex::<32>(sk)?);
                w.check_mac()?;
            }
            (None, Some(_)) => {}
            _ => return Err("wallet file must hold the secret either in the clear or sealed, not both or neither".into()),
        }
        Ok(w)
    }

    /// Read a wallet file and open it, asking `password` only if it is sealed.
    pub fn open(path: &Path, password: impl FnOnce() -> Result<String, String>) -> Result<Wallet, String> {
        let mut w = Wallet::load(path)?;
        if w.is_sealed() {
            w.unlock(&password()?)?;
        }
        Ok(w)
    }

    pub fn is_sealed(&self) -> bool {
        self.secret.is_some()
    }

    /// What ties a sealed secret to its wallet: the ciphertext of one wallet does not open in another.
    fn aad(&self) -> Vec<u8> {
        format!("{}|{}|{}", self.profile, self.kind, self.pub_seed).into_bytes()
    }

    fn kdf(password: &str, salt: &[u8], log_n: u8, r: u32, p: u32) -> Result<[u8; 32], String> {
        let params = scrypt::Params::new(log_n, r, p, 32).map_err(|e| format!("bad scrypt parameters: {e}"))?;
        let mut key = [0u8; 32];
        scrypt::scrypt(password.as_bytes(), salt, &params, &mut key).map_err(|e| e.to_string())?;
        Ok(key)
    }

    /// Seal the secret under `password`. The clear copy leaves the struct; the next `save` drops it
    /// from the file.
    pub fn seal(&mut self, password: &str, log_n: u8) -> Result<(), String> {
        let sk = self.sk()?;
        if password.is_empty() {
            return Err("empty password".into());
        }
        let salt = random32()?;
        let nonce: [u8; 12] = random32()?[..12].try_into().unwrap();
        let key = Wallet::kdf(password, &salt, log_n, 8, 1)?;
        let ct = ChaCha20Poly1305::new((&key).into())
            .encrypt((&nonce).into(), Payload { msg: &sk, aad: &self.aad() })
            .map_err(|_| "encryption failed")?;
        self.secret =
            Some(Sealed { kdf: "scrypt".into(), log_n, r: 8, p: 1, salt: hx(&salt), nonce: hx(&nonce), ciphertext: hx(&ct) });
        self.sk_seed = None;
        Ok(())
    }

    /// Open a sealed wallet and check that its state is the one this secret last wrote.
    pub fn unlock(&mut self, password: &str) -> Result<(), String> {
        let s = self.secret.as_ref().ok_or("wallet is not sealed")?;
        if s.kdf != "scrypt" {
            return Err(format!("unknown key derivation {}", s.kdf));
        }
        let unh = |x: &str| hex::decode(x.trim_start_matches("0x")).map_err(|e| format!("bad hex: {e}"));
        let key = Wallet::kdf(password, &unh(&s.salt)?, s.log_n, s.r, s.p)?;
        let nonce: [u8; 12] = unh(&s.nonce)?.try_into().map_err(|_| "bad nonce")?;
        let sk = ChaCha20Poly1305::new((&key).into())
            .decrypt((&nonce).into(), Payload { msg: &unh(&s.ciphertext)?, aad: &self.aad() })
            .map_err(|_| "wrong password, or the wallet file was altered")?;
        self.unlocked = Some(sk.try_into().map_err(|_| "bad secret length")?);
        self.check_mac()
    }

    /// keccak256(key | state), key = keccak256(secret | "wallet-mac"). It covers everything that decides
    /// which one-time key signs next.
    fn compute_mac(&self) -> Result<String, String> {
        let key = keccak(&[&self.sk()?, b"wallet-mac"]);
        let state = serde_json::to_vec(&(
            self.version,
            &self.profile,
            &self.kind,
            &self.pub_seed,
            self.height,
            self.nonce,
            &self.signed,
            &self.rhos,
            self.leaf_first,
            self.leaf_count,
        ))
        .unwrap();
        Ok(hx(&keccak(&[&key, &state])))
    }

    fn check_mac(&self) -> Result<(), String> {
        if self.mac.is_empty() && self.version < 2 {
            return Ok(()); // written before the MAC existed; the next save adds it
        }
        if self.mac != self.compute_mac()? {
            return Err("the wallet file does not match its integrity code: it was edited or damaged. \
                        Do not sign with it; rebuild the wallet with wallet-restore"
                .into());
        }
        Ok(())
    }

    /// Write to a temporary file, flush it to disk, then replace the wallet file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut out = self.clone();
        out.version = 2;
        out.mac = out.compute_mac()?;
        let tmp = path.with_extension("tmp");
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(&serde_json::to_vec_pretty(&out).unwrap()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    fn sk(&self) -> Result<H, String> {
        self.unlocked.ok_or_else(|| "the wallet is sealed; it needs its password".to_string())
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

    /// The leaf offsets of a tree this file may use: (first, count).
    pub fn range(&self) -> (u32, u32) {
        let all = 1u32 << self.height;
        if self.leaf_count == 0 {
            (0, all)
        } else {
            (self.leaf_first, self.leaf_count)
        }
    }

    /// Whether another file owns the rest of the leaves, so that the chain moving without this file
    /// having signed is expected.
    pub fn shared(&self) -> bool {
        self.range().1 < 1u32 << self.height
    }

    /// Give half of this file's leaves to a second file, for a second device. Afterwards the two files
    /// can never pick the same one-time key, whatever they sign and whenever. The caller must save this
    /// wallet BEFORE the returned one exists anywhere.
    pub fn split(&mut self) -> Result<Wallet, String> {
        if self.kind != "hot" {
            return Err("a recovery wallet needs no split: it has no state, copy the file".into());
        }
        let (first, count) = self.range();
        if count < 2 {
            return Err("this wallet has one leaf per transaction left; it cannot be split again".into());
        }
        let keep = count / 2;
        if self.signed.len() > keep as usize {
            return Err(format!(
                "{} different messages are signed for transaction {}; split after that transaction lands",
                self.signed.len(),
                self.nonce
            ));
        }
        self.leaf_first = first;
        self.leaf_count = keep;
        let mut other = self.clone();
        other.leaf_first = first + keep;
        other.leaf_count = count - keep;
        other.signed.clear();
        other.rhos.clear();
        Ok(other)
    }

    /// Accept that the account moved without this wallet, after `sync` refused to follow by itself.
    pub fn adopt(&mut self, chain_nonce: u64) -> Result<(), String> {
        if self.kind != "hot" {
            return Err("only a hot wallet follows the chain".into());
        }
        if chain_nonce < self.nonce {
            return Err(format!("the wallet is at transaction {}, ahead of {chain_nonce}", self.nonce));
        }
        if chain_nonce > self.nonce {
            self.nonce = chain_nonce;
            self.signed.clear();
            self.rhos.clear();
        }
        Ok(())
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
            // The chain moves by one when a message this wallet signed lands. If it moved although this
            // wallet signed nothing for the current number, or by more than one, somebody else signed:
            // the recovery key, a second device, or a copy of this file. A split wallet expects that.
            if !self.shared() && (self.signed.is_empty() || chain_nonce > self.nonce + 1) {
                return Err(format!(
                    "the account is at transaction {chain_nonce}, but this wallet last signed for {} and did not sign \
                     everything in between. Something else signed for this account: a recovery, another device, or a \
                     copy of this file. If that was you, run wallet-adopt {chain_nonce}; if not, the key is no longer \
                     only yours",
                    self.nonce
                ));
            }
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
        self.sign_checked(path, chain_nonce, msg, None)
    }

    /// `sign`, and if `chain_key` is given, first check that the key in force on chain is the one this
    /// wallet derives for that transaction number. If it is not, somebody installed a key of their own.
    pub fn sign_checked(&mut self, path: &Path, chain_nonce: u64, msg: &H, chain_key: Option<&[u8]>) -> Result<Vec<u8>, String> {
        if self.kind == "recovery" {
            return self.sign_recovery(path, msg);
        }
        let mut changed = self.sync(chain_nonce)?;
        if let Some(key) = chain_key {
            let mine = self.root(self.nonce)?;
            if key.len() < ts::N || key[..ts::N] != mine[..] {
                return Err("the key in force on chain is not one this wallet derives: the account was recovered to \
                            another key. Refusing to sign"
                    .into());
            }
        }
        let (sk, seed, base) = self.tree_of(self.nonce)?;
        let (first, count) = self.range();
        let (leaf, rho) = match self.position(msg) {
            Some(k) => {
                let rho = self.rhos.get(k).filter(|r| !r.is_empty()).ok_or(
                    "this message was signed by an older signer that did not record its randomizer;                      signing it again could reuse a one-time key with a different signature. Refusing",
                )?;
                (base + first + k as u32, unhex::<{ ts::RHO_LEN }>(rho)?)
            }
            None => {
                let capacity = count as usize;
                if self.signed.len() >= capacity {
                    return Err(format!(
                        "all {capacity} one-time keys for transaction {} have signed different messages; send one of those, or use the recovery wallet",
                        self.nonce
                    ));
                }
                let leaf = base + first + self.signed.len() as u32;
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
        original.adopt(6).unwrap();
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
    fn a_sealed_wallet_opens_only_with_its_password() {
        let p = tmp("seal");
        let mut w = hot(2);
        let root = w.root(0).unwrap();
        w.seal("correct horse", 4).unwrap();
        w.save(&p).unwrap();
        let text = fs::read_to_string(&p).unwrap();
        assert!(!text.contains(&hex::encode([7u8; 32])), "the secret must not be in the file");
        assert!(!text.contains("sk_seed"));

        let mut closed = Wallet::load(&p).unwrap();
        assert!(closed.is_sealed());
        assert!(closed.root(0).is_err(), "nothing secret works before unlock");
        assert!(closed.unlock("wrong").is_err());
        closed.unlock("correct horse").unwrap();
        assert_eq!(closed.root(0).unwrap(), root);

        // signing keeps it sealed and keeps the state
        let sig = closed.sign(&p, 0, &msg(1)).unwrap();
        let mut again = Wallet::open(&p, || Ok("correct horse".into())).unwrap();
        assert!(again.is_sealed());
        assert_eq!(again.sign(&p, 0, &msg(1)).unwrap(), sig);
        assert!(Wallet::open(&p, || Ok("nope".into())).is_err());
    }

    #[test]
    fn a_sealed_secret_does_not_open_in_another_wallet() {
        let mut a = hot(2);
        a.seal("pw", 4).unwrap();
        let mut b = Wallet::new("hot", 2, [1; 32], [2; ts::SEED_LEN]).unwrap();
        b.secret = a.secret.clone();
        b.sk_seed = None;
        b.unlocked = None;
        assert!(b.unlock("pw").is_err());
    }

    #[test]
    fn an_edited_state_is_refused() {
        for sealed in [false, true] {
            let p = tmp("mac");
            let mut w = hot(2);
            if sealed {
                w.seal("pw", 4).unwrap();
            }
            w.sign(&p, 0, &msg(1)).unwrap();
            w.sign(&p, 0, &msg(2)).unwrap();
            // somebody rewinds the record of used keys so that leaf 1 would sign again
            let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
            v["signed"].as_array_mut().unwrap().pop();
            v["rhos"].as_array_mut().unwrap().pop();
            fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
            assert!(Wallet::open(&p, || Ok("pw".into())).is_err());
            // and the same for the transaction number
            w.save(&p).unwrap();
            let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
            v["nonce"] = 7.into();
            fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
            assert!(Wallet::open(&p, || Ok("pw".into())).is_err());
        }
    }

    #[test]
    fn a_file_without_an_integrity_code_from_before_it_existed_still_loads() {
        let p = tmp("v1");
        let w = hot(2);
        let mut v = serde_json::to_value(&w).unwrap();
        v["version"] = 1.into();
        v.as_object_mut().unwrap().remove("mac");
        fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        let mut old = Wallet::load(&p).unwrap();
        old.sign(&p, 0, &msg(1)).unwrap();
        assert!(!Wallet::load(&p).unwrap().mac.is_empty());
        // but version 2 without one is refused
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        v["mac"] = "".into();
        fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(Wallet::load(&p).is_err());
    }

    #[test]
    fn only_one_signer_holds_the_lock() {
        let p = tmp("lock");
        let first = Lock::acquire(&p).unwrap();
        assert!(Lock::acquire(&p).is_err());
        drop(first);
        Lock::acquire(&p).unwrap();
    }

    #[test]
    fn the_chain_moving_without_this_wallet_is_reported() {
        let p = tmp("foreign");
        let mut w = hot(2);
        w.sign(&p, 0, &msg(1)).unwrap();
        // our own transaction landed: follow
        w.sign(&p, 1, &msg(2)).unwrap();
        // the chain is two ahead: one of those was not ours
        assert!(w.sign(&p, 3, &msg(3)).unwrap_err().contains("Something else signed"));
        assert_eq!(w.nonce, 1, "a refused sync changes nothing");
        // after the owner confirms, the wallet goes on
        w.adopt(3).unwrap();
        assert_eq!(leaf_of(&w.sign(&p, 3, &msg(3)).unwrap()), 3 << 2);

        // a wallet that signed nothing for transaction 0 and finds the chain at 1
        let mut idle = hot(2);
        assert!(idle.sign(&p, 1, &msg(1)).is_err());
        assert!(idle.adopt(0).is_ok());
        assert!(w.adopt(2).is_err(), "never backwards");
    }

    #[test]
    fn a_foreign_key_on_chain_stops_the_wallet() {
        let p = tmp("key");
        let mut w = hot(2);
        let mine = w.root(0).unwrap();
        let mut padded = [0u8; 32];
        padded[..ts::N].copy_from_slice(&mine);
        w.sign_checked(&p, 0, &msg(1), Some(&padded)).unwrap();
        padded[0] ^= 1;
        assert!(w.sign_checked(&p, 0, &msg(2), Some(&padded)).is_err());
        assert_eq!(w.signed.len(), 1, "no leaf was spent on the refused request");
    }

    #[test]
    fn split_wallets_never_share_a_leaf() {
        let (pa, pb) = (tmp("split-a"), tmp("split-b"));
        let mut a = hot(2);
        a.sign(&pa, 0, &msg(1)).unwrap();
        let mut b = a.split().unwrap();
        assert_eq!((a.range(), b.range()), ((0, 2), (2, 2)));
        assert!(a.shared() && b.shared());

        // both devices sign different messages for the same transaction number at the same moment
        let mut leaves = vec![leaf_of(&a.sign(&pa, 0, &msg(1)).unwrap())];
        leaves.push(leaf_of(&a.sign(&pa, 0, &msg(2)).unwrap()));
        leaves.push(leaf_of(&b.sign(&pb, 0, &msg(3)).unwrap()));
        leaves.push(leaf_of(&b.sign(&pb, 0, &msg(4)).unwrap()));
        assert_eq!(leaves, vec![0, 1, 2, 3]);
        assert!(a.sign(&pa, 0, &msg(5)).is_err());
        assert!(b.sign(&pb, 0, &msg(5)).is_err());

        // every signature verifies under the same root, and the other device's transaction landing is normal
        let root = a.root(0).unwrap();
        assert!(ts::verify(&b.seed().unwrap(), 2, &root, &msg(3), &b.sign(&pb, 0, &msg(3)).unwrap()));
        let mut c = hot(2).split().unwrap(); // the second device, having signed nothing
        assert_eq!(leaf_of(&c.sign(&pb, 5, &msg(1)).unwrap()), (5 << 2) + 2);

        // one leaf each is the end of splitting; a full budget cannot be split mid-transaction
        assert!(a.split().is_err(), "both of its leaves are spent for this transaction");
        let mut one = hot(1).split().unwrap();
        assert!(one.split().is_err());
        let mut full = hot(2);
        for i in 1..=3 {
            full.sign(&pa, 0, &msg(i)).unwrap();
        }
        assert!(full.split().is_err());
        // a split file reloads as itself
        b.save(&pb).unwrap();
        assert_eq!(Wallet::load(&pb).unwrap().range(), (2, 2));
    }

    #[test]
    fn hot_signatures_verify() {
        let p = tmp("ver");
        let mut w = hot(2);
        w.adopt(3).unwrap();
        let sig = w.sign(&p, 3, &msg(1)).unwrap();
        assert!(ts::verify(&w.seed().unwrap(), 2, &w.root(3).unwrap(), &msg(1), &sig));
    }
}
