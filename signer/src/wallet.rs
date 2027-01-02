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
//! A wallet belongs to one chain, and a hot wallet to one account on it. The chain id goes into the
//! derivation of everything the file signs with, and the account's address into every hot tree after the
//! first, so the same secret seed used for another chain or another account has other keys there. The
//! first tree, the public seed and the recovery key cannot take the address in: the address is computed
//! from them. A file written before this was so names neither a chain nor an account. Its keys come from
//! its two seeds alone, and it has to stay with the one account on the one chain it was made for.
//!
//! What the file protects against, and what it does not:
//!   * the secret seed can be sealed with a password (scrypt, then ChaCha20-Poly1305). An unsealed file
//!     holds it in the clear, which is for tests only;
//!   * the state carries a MAC keyed by the secret, so a file edited by someone without the secret, or
//!     damaged, is refused instead of trusted. A file without one is refused too: `upgrade` is the one
//!     explicit way to take in a file written before the MAC existed;
//!   * an operating system lock keeps two processes on one machine from signing from the same state. It
//!     dies with the process that holds it, so there is never a stale lock to clear by hand;
//!   * a wallet that sees the chain move without having signed for it reports another signer instead of
//!     following silently;
//!   * a wallet can be split for a second device: each half owns its own leaves of every tree, so the two
//!     can sign at the same moment and never share a one-time key.
//!
//! What nothing here can prevent: a raw copy of the file, or an old backup put back, used to sign a
//! different message for the same transaction number. The copy looks exactly like the original.
//! On Windows the rename that puts the new state in place is not forced to disk, so a power cut right
//! after a signature can bring the previous state back; on Unix the directory is flushed as well.
use crate::fors;
use crate::ts;
use crate::{keccak, H};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Where a test makes `save` fail: before the new state replaces the old one, or after it has.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    FileSync,
    DirSync,
}
#[cfg(test)]
thread_local! {
    static FAULT: std::cell::Cell<Fault> = const { std::cell::Cell::new(Fault::None) };
}

/// Entry of `signed` that stands for "this leaf may have signed something; nobody knows what".
pub const UNKNOWN: &str = "unknown";

/// scrypt cost used for new wallets: 2^17 blocks of 1 KiB, about 128 MiB and half a second.
pub const SCRYPT_LOG_N: u8 = 17;
/// The most a wallet file may ask for. The parameters are read before anything is authenticated, and a
/// damaged or hostile file must not be able to demand a terabyte.
const SCRYPT_MAX_LOG_N: u8 = 20;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;

/// Version of the file format this signer writes. Version 1 had no MAC; version 2 had no chain and no
/// account, and no file of either can name one.
const FORMAT_VERSION: u32 = 3;
/// The first version whose files say which chain and which account their keys are for.
const BOUND_VERSION: u32 = 3;

/// What a hot wallet answers when it is asked for a key of its account before it knows the account.
const NO_ACCOUNT: &str = "this wallet does not know its account yet. Run wallet-bind with the account's \
     address: every key after the first tree is made for that account, and the wallet signs for no other";
/// Tallest tree a wallet handles.
const MAX_HEIGHT: u32 = 16;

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

#[derive(Serialize, Deserialize, Clone)]
pub struct Wallet {
    pub version: u32,
    /// Parameter set the keys were made for. Signing with another one would produce garbage.
    pub profile: String,
    /// "hot" or "recovery"
    pub kind: String,
    /// Chain the keys of this file are made for. Absent in a wallet made before keys were bound to a
    /// chain: there the keys come from the two seeds alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
    /// hot, with a chain: the account this file signs for, as hex. Recorded once, before the first
    /// signature. Every tree after the first is derived for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The secret seed in the clear. Present only in an unsealed wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sk_seed: Option<String>,
    /// The secret seed under a password. Present only in a sealed wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Sealed>,
    /// The public seed of the account. A hot wallet with a chain derives it from its secret; the copy
    /// here is what a sealed file can show without its password.
    pub pub_seed: String,
    pub height: u32,
    /// hot: transaction number the entries of `signed` belong to. recovery: unused.
    pub nonce: u64,
    /// Messages already signed, as hex. hot: for transaction `nonce`, position = offset inside this file's
    /// range of leaves. recovery: every different message signed so far.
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
    /// keccak256 over the state, keyed by the secret.
    #[serde(default)]
    pub mac: String,
    /// The secret seed once the wallet is open. Never written.
    #[serde(skip)]
    unlocked: Option<H>,
}

/// Held while a command reads, changes and writes a wallet file. Two signers started at the same moment
/// would otherwise both read the same state and give the same leaf to two messages.
///
/// It is a lock of the operating system on `<wallet>.lock`, released when the process ends for any
/// reason. The file itself stays; it holds nothing and there is never a reason to delete it.
pub struct Lock(#[allow(dead_code)] fs::File);
impl Lock {
    pub fn acquire(wallet: &Path) -> Result<Lock, String> {
        let p = wallet.with_extension("lock");
        let f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        match f.try_lock() {
            Ok(()) => Ok(Lock(f)),
            Err(fs::TryLockError::WouldBlock) => {
                Err("another signer is using this wallet right now; wait for it to finish".into())
            }
            Err(fs::TryLockError::Error(e)) => Err(format!("{}: {e}", p.display())),
        }
    }
}

/// Nothing secret is ever printed through `{:?}`.
impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Wallet({} {}, height {}, transaction {})",
            self.kind, self.pub_seed, self.height, self.nonce
        )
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
    /// A wallet whose keys come from the two seeds alone, as every wallet's did before keys were bound
    /// to a chain. It is here for the accounts that exist with such keys; `for_chain` makes a new one.
    pub fn new(kind: &str, height: u32, sk_seed: H, pub_seed: ts::Seed) -> Result<Wallet, String> {
        if kind != "hot" && kind != "recovery" {
            return Err("kind must be hot or recovery".into());
        }
        if height > MAX_HEIGHT {
            return Err(format!("height above {MAX_HEIGHT}"));
        }
        Ok(Wallet {
            version: FORMAT_VERSION,
            profile: ts::PROFILE.into(),
            kind: kind.into(),
            chain_id: None,
            account: None,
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

    /// A wallet for chain `chain_id`. A hot wallet derives its public seed from its secret and the
    /// chain, and `pub_seed` must be None. A recovery wallet takes the public seed of the account it is
    /// the recovery key of.
    pub fn for_chain(
        kind: &str,
        height: u32,
        sk_seed: H,
        pub_seed: Option<ts::Seed>,
        chain_id: u64,
    ) -> Result<Wallet, String> {
        if chain_id == 0 {
            return Err("0 is not a chain id".into());
        }
        let pub_seed = match (kind, pub_seed) {
            ("hot", None) => ts::chain_pub_seed(&ts::chain_secret(&sk_seed, chain_id)),
            ("hot", Some(_)) => return Err("a hot wallet derives its public seed from its secret and its chain".into()),
            ("recovery", Some(seed)) => seed,
            ("recovery", None) => return Err("a recovery wallet takes the public seed of its account".into()),
            _ => return Err("kind must be hot or recovery".into()),
        };
        let mut w = Wallet::new(kind, height, sk_seed, pub_seed)?;
        w.chain_id = Some(chain_id);
        Ok(w)
    }

    /// Record the account this wallet signs for. It happens once and before the first signature: what
    /// the file remembers is what was signed for one account on one chain, and every tree after the
    /// first is derived for that account. Returns whether the file changed.
    pub fn bind(&mut self, account: &[u8; 20]) -> Result<bool, String> {
        if self.kind != "hot" {
            return Err(
                "only a hot wallet belongs to one account: the address is computed from the recovery key".into(),
            );
        }
        if self.chain_id.is_none() {
            return Err("the keys of this wallet come from its seeds alone, so there is no account to record".into());
        }
        let wanted = hx(account);
        match &self.account {
            None => {
                self.account = Some(wanted);
                Ok(true)
            }
            Some(mine) if *mine == wanted => Ok(false),
            Some(mine) => Err(format!(
                "this wallet signs for account {mine}. A one-time key signs for one account: make another \
                 wallet for {wanted}"
            )),
        }
    }

    /// Refuse unless the caller is talking to the chain and the account this wallet is for. A wallet
    /// whose keys come from its seeds alone knows neither and cannot object.
    pub fn check_home(&self, chain_id: Option<u64>, account: Option<&[u8; 20]>) -> Result<(), String> {
        if let (Some(mine), Some(theirs)) = (self.chain_id, chain_id) {
            if mine != theirs {
                return Err(format!(
                    "the keys of this wallet are made for chain {mine}, not for chain {theirs}. Refusing to sign"
                ));
            }
        }
        if let (Some(mine), Some(theirs)) = (&self.account, account) {
            if *mine != hx(theirs) {
                return Err(format!(
                    "this wallet signs for account {mine}, not for {}. Refusing to sign",
                    hx(theirs)
                ));
            }
        }
        Ok(())
    }

    /// Mark a wallet just rebuilt from its seeds as one whose state file was lost.
    ///
    /// The seeds say which keys exist, not which of them have signed. The only safe reading of a lost
    /// state is that every leaf that could have signed did:
    ///   hot       all leaves of the tree of the current transaction number are treated as spent. The
    ///             wallet cannot sign until the chain moves on, by a pending transaction landing or by
    ///             the recovery wallet installing the next root.
    ///   recovery  nothing to reconstruct: a FORS key signs from its seed alone. The count of earlier
    ///             signatures is lost, which only matters for the advice about FORS_SIGS.
    ///
    /// Two things a hot wallet cannot be trusted to remember are asked for and checked:
    ///   * `chain` is the account's transaction number together with the key in force there. The wallet
    ///     derives its own key for that number and refuses unless the two are equal, so a mistyped
    ///     number cannot leave the tree that is really in force looking unused;
    ///   * `range` is the wallet's share of the leaves of every tree, `Some((first, count))` if the lost
    ///     file was one half of a split and `None` if it owned whole trees. A half restored as a whole
    ///     would hand out the leaves of the other device.
    ///
    /// A hot wallet with a chain is given its account with `bind` first: the key in force is checked
    /// against the one derived for that chain and that account.
    pub fn restored(self, chain: Option<(u64, &[u8])>, range: Option<(u32, u32)>) -> Result<Wallet, String> {
        let mut w = self;
        let height = w.height;
        if w.kind == "hot" {
            let (chain_nonce, chain_key) =
                chain.ok_or("a hot wallet is restored at a transaction number and the key in force there")?;
            if let Some((first, count)) = range {
                if count == 0 || first.checked_add(count).is_none_or(|end| end > 1u32 << height) {
                    return Err(format!(
                        "leaves {first}..{} are not inside a tree of {} leaves",
                        first as u64 + count as u64,
                        1u32 << height
                    ));
                }
                (w.leaf_first, w.leaf_count) = (first, count);
            }
            w.nonce = chain_nonce;
            if !key_matches(chain_key, &w.root(chain_nonce)?) {
                return Err(format!(
                    "the key in force on chain is not the one these seeds give for transaction {chain_nonce}: \
                     wrong transaction number, wrong seeds, wrong chain or account, or the account was moved \
                     to a key of somebody else"
                ));
            }
            let mine = w.range().1 as usize;
            w.signed = vec![UNKNOWN.to_string(); mine];
            w.rhos = vec![String::new(); mine];
        }
        Ok(w)
    }

    /// Read a wallet file. A sealed wallet comes back closed: call `unlock` before anything that needs
    /// the secret. An unsealed one is open and its MAC has been checked.
    pub fn load(path: &Path) -> Result<Wallet, String> {
        let mut w: Wallet = serde_json::from_slice(&fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if w.profile != ts::PROFILE {
            return Err(format!(
                "wallet was made for profile {}, this signer is built for {}",
                w.profile,
                ts::PROFILE
            ));
        }
        w.check_shape()?;
        match (&w.sk_seed, &w.secret) {
            (Some(sk), None) => {
                w.unlocked = Some(unhex::<32>(sk)?);
                w.check_mac()?;
            }
            (None, Some(_)) => {}
            _ => {
                return Err(
                    "wallet file must hold the secret either in the clear or sealed, not both or neither".into(),
                )
            }
        }
        Ok(w)
    }

    /// What every wallet file must satisfy whoever wrote it. The MAC says the state is the one the owner
    /// last wrote; this says the state makes sense at all, and it is checked before any secret is used.
    fn check_shape(&self) -> Result<(), String> {
        let bad = |what: &str| Err(format!("the wallet file is damaged or was edited: {what}"));
        if self.version == 0 || self.version > FORMAT_VERSION {
            return Err(format!(
                "wallet file format {} is not one this signer knows",
                self.version
            ));
        }
        if self.kind != "hot" && self.kind != "recovery" {
            return bad("unknown kind");
        }
        if self.version < BOUND_VERSION && (self.chain_id.is_some() || self.account.is_some()) {
            return bad("it names a chain or an account, and its format has neither");
        }
        if self.chain_id == Some(0) {
            return bad("0 is not a chain id");
        }
        if let Some(account) = &self.account {
            let shaped = account.starts_with("0x") && *account == account.to_lowercase();
            if self.kind != "hot" || self.chain_id.is_none() || !shaped || unhex::<20>(account).is_err() {
                return bad("the account it names");
            }
        }
        if self.height > MAX_HEIGHT {
            return bad("height out of range");
        }
        let all = 1u32 << self.height;
        let in_tree = match self.leaf_count {
            0 => self.leaf_first == 0,
            n => self.leaf_first.checked_add(n).is_some_and(|end| end <= all),
        };
        if !in_tree {
            return bad("its leaves are not inside a tree");
        }
        if self.rhos.len() != self.signed.len() {
            return bad("signed messages and their randomizers do not pair up");
        }
        if self.kind == "hot" && self.signed.len() > self.range().1 as usize {
            return bad("more signed messages than it has leaves");
        }
        Ok(())
    }

    /// Take in a file written before the MAC existed: give it one. This is the only place where a state
    /// nobody vouches for is accepted, and it happens only when the owner asks for it by name.
    pub fn upgrade(path: &Path, password: impl FnOnce() -> Result<String, String>) -> Result<Wallet, String> {
        let mut w: Wallet = serde_json::from_slice(&fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if w.profile != ts::PROFILE {
            return Err(format!(
                "wallet was made for profile {}, this signer is built for {}",
                w.profile,
                ts::PROFILE
            ));
        }
        if w.version != 1 || !w.mac.is_empty() {
            return Err("this file already carries an integrity code; there is nothing to upgrade".into());
        }
        w.check_shape()?;
        w.version = FORMAT_VERSION;
        match (&w.sk_seed, &w.secret) {
            (Some(sk), None) => w.unlocked = Some(unhex::<32>(sk)?),
            (None, Some(_)) => w.unseal(&password()?)?,
            _ => {
                return Err(
                    "wallet file must hold the secret either in the clear or sealed, not both or neither".into(),
                )
            }
        }
        w.save(path)?;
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
        let key = Wallet::kdf(password, &salt, log_n, SCRYPT_R, SCRYPT_P)?;
        let ct = ChaCha20Poly1305::new((&key).into())
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &sk,
                    aad: &self.aad(),
                },
            )
            .map_err(|_| "encryption failed")?;
        self.secret = Some(Sealed {
            kdf: "scrypt".into(),
            log_n,
            r: SCRYPT_R,
            p: SCRYPT_P,
            salt: hx(&salt),
            nonce: hx(&nonce),
            ciphertext: hx(&ct),
        });
        self.sk_seed = None;
        Ok(())
    }

    /// Open a sealed wallet and check that its state is the one this secret last wrote.
    pub fn unlock(&mut self, password: &str) -> Result<(), String> {
        self.unseal(password)?;
        self.check_mac()
    }

    /// Decrypt the secret. The state is not checked here: `unlock` does both.
    fn unseal(&mut self, password: &str) -> Result<(), String> {
        let s = self.secret.as_ref().ok_or("wallet is not sealed")?;
        if s.kdf != "scrypt" {
            return Err(format!("unknown key derivation {}", s.kdf));
        }
        if s.log_n > SCRYPT_MAX_LOG_N || s.r != SCRYPT_R || s.p != SCRYPT_P {
            return Err("the wallet file asks for a key derivation cost this signer does not accept".into());
        }
        let unh = |x: &str| hex::decode(x.trim_start_matches("0x")).map_err(|e| format!("bad hex: {e}"));
        let key = Wallet::kdf(password, &unh(&s.salt)?, s.log_n, s.r, s.p)?;
        let nonce: [u8; 12] = unh(&s.nonce)?.try_into().map_err(|_| "bad nonce")?;
        let sk = ChaCha20Poly1305::new((&key).into())
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &unh(&s.ciphertext)?,
                    aad: &self.aad(),
                },
            )
            .map_err(|_| "wrong password, or the wallet file was altered")?;
        self.unlocked = Some(sk.try_into().map_err(|_| "bad secret length")?);
        Ok(())
    }

    /// The secret seed, for writing down. With it and the public seed `restore` rebuilds the wallet.
    pub fn secret_seed(&self) -> Result<H, String> {
        self.sk()
    }

    /// keccak256(key | state), key = keccak256(secret | "wallet-mac"). It covers everything that decides
    /// which one-time key signs next.
    fn compute_mac(&self) -> Result<String, String> {
        let key = keccak(&[&self.sk()?, b"wallet-mac"]);
        let state = (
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
        );
        // A file from before chains and accounts were recorded carries the code of the state it had.
        let state = if self.version < BOUND_VERSION {
            serde_json::to_vec(&state)
        } else {
            serde_json::to_vec(&(state, self.chain_id, &self.account))
        }
        .unwrap();
        Ok(hx(&keccak(&[&key, &state])))
    }

    fn check_mac(&self) -> Result<(), String> {
        if self.mac.is_empty() && self.version < 2 {
            return Err(
                "the wallet file has no integrity code. If it is a file of yours written by an older \
                        signer, run wallet-upgrade on it once; otherwise do not sign with it"
                    .into(),
            );
        }
        if self.mac != self.compute_mac()? {
            return Err(
                "the wallet file does not match its integrity code: it was edited or damaged. \
                        Do not sign with it; rebuild the wallet with wallet-restore"
                    .into(),
            );
        }
        if let (Some(chain_id), "hot") = (self.chain_id, self.kind.as_str()) {
            if self.seed()? != ts::chain_pub_seed(&ts::chain_secret(&self.sk()?, chain_id)) {
                return Err(
                    "the public seed in the wallet file is not the one its secret gives for its chain. \
                            Do not sign with it; rebuild the wallet with wallet-restore"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Write to a temporary file, flush it to disk, then replace the wallet file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut out = self.clone();
        out.version = FORMAT_VERSION;
        out.mac = out.compute_mac()?;
        let tmp = path.with_extension("tmp");
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut f = options.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&serde_json::to_vec_pretty(&out).unwrap())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        #[cfg(test)]
        if FAULT.with(|x| x.get()) == Fault::FileSync {
            return Err("test: the new state did not reach the disk".into());
        }
        drop(f);
        fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        #[cfg(test)]
        if FAULT.with(|x| x.get()) == Fault::DirSync {
            return Err("test: the directory did not reach the disk".into());
        }
        // The new name lives in the directory, which has to reach the disk too.
        #[cfg(unix)]
        {
            let dir = path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs::File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        Ok(())
    }

    fn sk(&self) -> Result<H, String> {
        self.unlocked
            .ok_or_else(|| "the wallet is sealed; it needs its password".to_string())
    }
    /// The public seed of the account.
    pub fn seed(&self) -> Result<ts::Seed, String> {
        unhex::<{ ts::SEED_LEN }>(&self.pub_seed)
    }
    /// The account this wallet signs for, if it has been recorded.
    pub fn account(&self) -> Result<Option<[u8; 20]>, String> {
        self.account.as_deref().map(unhex::<20>).transpose()
    }

    /// The secret this file's keys start from: its seed's secret for the wallet's chain, or the seed
    /// itself in a wallet made before keys were bound to a chain.
    fn chain_sk(&self) -> Result<H, String> {
        let sk = self.sk()?;
        Ok(self.chain_id.map_or(sk, |id| ts::chain_secret(&sk, id)))
    }
    /// The secret behind the hot tree of transaction `nonce`. The first tree is made before the
    /// account has an address; every later one is made for the account.
    fn hot_sk(&self, nonce: u64) -> Result<H, String> {
        let sk = self.chain_sk()?;
        if self.chain_id.is_none() || nonce == 0 {
            return Ok(sk);
        }
        Ok(ts::account_secret(&sk, &self.account()?.ok_or(NO_ACCOUNT)?))
    }

    /// Secret seed, public seed and first leaf index for the tree of transaction number `nonce`.
    fn tree_of(&self, nonce: u64) -> Result<(H, ts::Seed, u32), String> {
        if nonce >> (ts::LOG_LIFETIME - self.height) > u32::MAX as u64 {
            return Err(format!(
                "transaction number {nonce} is beyond what the key derivation covers"
            ));
        }
        let (epoch, tree) = ts::locate(nonce, self.height);
        let (sk, seed) = ts::epoch_keys(&self.hot_sk(nonce)?, &self.seed()?, epoch);
        Ok((sk, seed, tree << self.height))
    }

    /// Root of the hot tree of transaction number `nonce`, or the FORS recovery key (argument ignored).
    pub fn root(&self, nonce: u64) -> Result<ts::V, String> {
        if self.kind == "recovery" {
            return Ok(fors::public_key(&self.chain_sk()?, &self.seed()?));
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
            return Err(
                "a recovery wallet needs no split: it has no state, copy the file. Each copy counts \
                        its own signatures, so the copies together must stay within the key's budget"
                    .into(),
            );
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
            return Err(format!(
                "the wallet is at transaction {}, ahead of {chain_nonce}",
                self.nonce
            ));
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
    /// The state is written and flushed again on that path too: the record may come from a run that
    /// put it in place and then failed to flush the directory, and a record that can be read is not yet
    /// one that survives a power cut.
    #[cfg(test)]
    pub fn sign(&mut self, path: &Path, chain_nonce: u64, msg: &H) -> Result<Vec<u8>, String> {
        self.sign_checked(path, chain_nonce, msg, None)
    }

    /// `sign`, and if `chain_key` is given, first check that the key in force on chain is the one this
    /// wallet derives for that transaction number. If it is not, somebody installed a key of their own.
    pub fn sign_checked(
        &mut self,
        path: &Path,
        chain_nonce: u64,
        msg: &H,
        chain_key: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        if self.kind == "recovery" {
            return self.sign_recovery(path, msg);
        }
        if self.chain_id.is_some() && self.account.is_none() {
            return Err(NO_ACCOUNT.into());
        }
        self.sync(chain_nonce)?;
        if self.rhos.len() != self.signed.len() {
            return Err(
                "signed messages and their randomizers do not pair up; refusing to sign from this state".into(),
            );
        }
        if let Some(key) = chain_key {
            if !key_matches(key, &self.root(self.nonce)?) {
                return Err(
                    "the key in force on chain is not one this wallet derives: the account was recovered to \
                            another key. Refusing to sign"
                        .into(),
                );
            }
        }
        let (sk, seed, base) = self.tree_of(self.nonce)?;
        let (first, count) = self.range();
        let mut taken = false;
        let (leaf, rho) = match self.position(msg) {
            Some(k) => {
                let rho = self.rhos.get(k).filter(|r| !r.is_empty()).ok_or(
                    "the randomizer this message was signed with is not on record; signing it again could \
                     put a second signature on a one-time key. Refusing",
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
                taken = true;
                (leaf, rho)
            }
        };
        if let Err(e) = self.save(path) {
            // Nothing was released, so the leaf is not spent: forget it again. Otherwise a second
            // call would find the message "already signed" and hand out a signature with no record.
            if taken {
                self.signed.pop();
                self.rhos.pop();
            }
            return Err(e);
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
            if let Err(e) = self.save(path) {
                self.signed.pop();
                self.rhos.pop();
                return Err(e);
            }
        }
        Ok(fors::sign(&self.chain_sk()?, &self.seed()?, msg))
    }
}

/// Whether `key`, as read from the chain, is the hash value `mine`: exactly N bytes, or a 32-byte word
/// with the value on the left and zeros after it, which is how the account reports it.
fn key_matches(key: &[u8], mine: &ts::V) -> bool {
    (key.len() == ts::N || key.len() == 32) && key[..ts::N] == mine[..] && key[ts::N..].iter().all(|b| *b == 0)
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
    /// The key in force for transaction `nonce` of the test wallet, as the account reports it.
    fn key_on_chain(h: u32, nonce: u64) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[..ts::N].copy_from_slice(&hot(h).root(nonce).unwrap());
        word
    }
    fn restored(h: u32, nonce: u64, range: Option<(u32, u32)>) -> Result<Wallet, String> {
        hot(h).restored(Some((nonce, &key_on_chain(h, nonce))), range)
    }
    fn edit(p: &Path, change: impl FnOnce(&mut serde_json::Value)) {
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
        change(&mut v);
        fs::write(p, serde_json::to_vec(&v).unwrap()).unwrap();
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
        let mut w = restored(2, 5, None).unwrap();
        // transaction 5 may have been signed with any of its four leaves before the state was lost
        assert!(w.sign(&p, 5, &msg(1)).is_err());
        // once the chain is at 6 the wallet knows that tree is untouched
        assert_eq!(leaf_of(&w.sign(&p, 6, &msg(1)).unwrap()), 6 << 2);
        // and it produces what the original wallet would have produced there
        let mut original = hot(2);
        original.adopt(6).unwrap();
        assert_eq!(
            original.sign(&tmp("restore-o"), 6, &msg(1)).unwrap(),
            w.sign(&p, 6, &msg(1)).unwrap()
        );
    }

    #[test]
    fn a_restore_at_the_wrong_transaction_number_is_refused() {
        // The lost wallet was at transaction 6 with a message pending. Restored one behind, the wallet would
        // follow the chain to 6 as if nothing had been signed there. The key in force says which number it is.
        let key_at_6 = key_on_chain(2, 6);
        for wrong in [5, 7] {
            let r = hot(2).restored(Some((wrong, &key_at_6)), None);
            assert!(r.unwrap_err().contains("not the one these seeds give"));
        }
        assert!(hot(2).restored(Some((6, &key_at_6)), None).is_ok());
        assert!(hot(2).restored(None, None).is_err());
        // other seeds, same number
        let other = Wallet::new("hot", 2, [8; 32], [9; ts::SEED_LEN]).unwrap();
        assert!(other.restored(Some((6, &key_at_6)), None).is_err());
    }

    #[test]
    fn a_restored_half_of_a_split_keeps_to_its_half() {
        let (pa, pr) = (tmp("half-a"), tmp("half-r"));
        let mut a = hot(2);
        let lost = a.split().unwrap();
        let mut r = restored(2, 0, Some(lost.range())).unwrap();
        assert_eq!(r.range(), (2, 2));
        assert!(r.shared());
        // its two leaves of the current tree are treated as spent, and no more than those
        assert_eq!(r.signed.len(), 2);
        assert!(r.sign(&pr, 0, &msg(9)).is_err());
        // from the next transaction on the two devices sign at the same moment and never meet
        let mut leaves = vec![
            leaf_of(&a.sign(&pa, 1, &msg(1)).unwrap()),
            leaf_of(&a.sign(&pa, 1, &msg(2)).unwrap()),
        ];
        leaves.push(leaf_of(&r.sign(&pr, 1, &msg(3)).unwrap()));
        leaves.push(leaf_of(&r.sign(&pr, 1, &msg(4)).unwrap()));
        assert_eq!(leaves, vec![4, 5, 6, 7]);
        // a range that is not inside a tree is refused
        for bad in [(0, 5), (3, 2), (4, 1), (0, 0), (u32::MAX, 2)] {
            assert!(restored(2, 0, Some(bad)).is_err(), "{bad:?}");
        }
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
        let mut again = Wallet::new("recovery", 0, [8; 32], [9; ts::SEED_LEN])
            .unwrap()
            .restored(None, None)
            .unwrap();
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
        assert!(
            !text.contains(&hex::encode([7u8; 32])),
            "the secret must not be in the file"
        );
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
    fn a_file_without_an_integrity_code_is_refused_until_the_owner_upgrades_it() {
        for sealed in [false, true] {
            let p = tmp("v1");
            let mut w = hot(2);
            if sealed {
                w.seal("pw", 4).unwrap();
            }
            w.sign(&p, 0, &msg(1)).unwrap();
            w.sign(&p, 0, &msg(2)).unwrap();
            // Rewind the record of used keys and present the file as one from before the integrity code.
            // Accepting that would let anyone who can write the file strip the protection.
            edit(&p, |v| {
                v["signed"].as_array_mut().unwrap().pop();
                v["rhos"].as_array_mut().unwrap().pop();
                v["version"] = 1.into();
                v["mac"] = "".into();
            });
            assert!(Wallet::open(&p, || Ok("pw".into()))
                .unwrap_err()
                .contains("no integrity code"));
            // the same with the field removed, and with a current version
            edit(&p, |v| {
                v.as_object_mut().unwrap().remove("mac");
            });
            assert!(Wallet::open(&p, || Ok("pw".into())).is_err());
            for current in [2, 3] {
                edit(&p, |v| v["version"] = current.into());
                assert!(Wallet::open(&p, || Ok("pw".into())).is_err());
            }

            // The owner's explicit step for a real old file
            edit(&p, |v| v["version"] = 1.into());
            if sealed {
                assert!(Wallet::upgrade(&p, || Ok("wrong".into())).is_err());
            }
            Wallet::upgrade(&p, || Ok("pw".into())).unwrap();
            assert!(Wallet::open(&p, || Ok("pw".into())).is_ok());
            assert!(
                Wallet::upgrade(&p, || Ok("pw".into())).is_err(),
                "nothing to upgrade twice"
            );
        }
    }

    #[test]
    fn a_file_that_makes_no_sense_is_refused_before_its_secret_is_used() {
        let p = tmp("shape");
        let w = hot(2);
        let cases: Vec<(&str, Box<dyn Fn(&mut serde_json::Value)>)> = vec![
            (
                "leaves of another tree",
                Box::new(|v| (v["leaf_first"], v["leaf_count"]) = (4.into(), 2.into())),
            ),
            (
                "range past the tree",
                Box::new(|v| (v["leaf_first"], v["leaf_count"]) = (3.into(), 2.into())),
            ),
            ("start without a count", Box::new(|v| v["leaf_first"] = 1.into())),
            ("height", Box::new(|v| v["height"] = 40.into())),
            ("kind", Box::new(|v| v["kind"] = "warm".into())),
            ("future format", Box::new(|v| v["version"] = 4.into())),
            (
                "a chain in a format without one",
                Box::new(|v| v["chain_id"] = 1.into()),
            ),
            (
                "an account in a format without one",
                Box::new(|v| v["account"] = format!("0x{}", "aa".repeat(20)).into()),
            ),
            (
                "a message without its randomizer",
                Box::new(|v| v["signed"] = serde_json::json!(["0x01"])),
            ),
            (
                "more messages than leaves",
                Box::new(|v| {
                    v["signed"] = serde_json::json!(["a", "b", "c", "d", "e"]);
                    v["rhos"] = serde_json::json!(["", "", "", "", ""]);
                }),
            ),
        ];
        for (name, change) in cases {
            w.save(&p).unwrap();
            // as a file from before the integrity code, so that only the shape check stands in the way
            edit(&p, |v| {
                change(v);
                if v["version"] == 3 {
                    v["version"] = 1.into();
                }
                v["mac"] = "".into();
            });
            assert!(Wallet::upgrade(&p, || Ok(String::new())).is_err(), "{name}");
            assert!(Wallet::load(&p).is_err(), "{name}");
        }
    }

    #[test]
    fn a_state_that_could_not_be_written_releases_nothing() {
        let good = tmp("unwritten");
        let nowhere = std::env::temp_dir()
            .join("rolling-xmss-no-such-directory")
            .join("w.json");
        let mut w = hot(2);
        w.save(&good).unwrap();
        assert!(w.sign(&nowhere, 0, &msg(1)).is_err());
        // asking again must not find the message "already signed" and hand out a signature with no record
        assert!(w.sign(&nowhere, 0, &msg(1)).is_err());
        assert_eq!(w.signed.len(), 0);
        // once the state can be written the leaf is the first one, not the second
        assert_eq!(leaf_of(&w.sign(&good, 0, &msg(1)).unwrap()), 0);
        assert_eq!(Wallet::load(&good).unwrap().signed.len(), 1);

        let mut r = Wallet::new("recovery", 0, [8; 32], [9; ts::SEED_LEN]).unwrap();
        assert!(r.sign(&nowhere, 0, &msg(1)).is_err());
        assert_eq!(r.signed.len(), 0);
    }

    fn fault(f: Fault) {
        FAULT.with(|x| x.set(f));
    }

    #[test]
    fn a_state_that_did_not_reach_the_disk_releases_nothing() {
        let p = tmp("filesync");
        let mut w = hot(2);
        w.save(&p).unwrap();
        fault(Fault::FileSync);
        assert!(w.sign(&p, 0, &msg(1)).is_err());
        fault(Fault::None);
        // the wallet file was never replaced: a new process finds no one-time key used
        assert_eq!(Wallet::load(&p).unwrap().signed.len(), 0);
        assert_eq!(leaf_of(&w.sign(&p, 0, &msg(1)).unwrap()), 0);
    }

    #[test]
    fn a_record_that_can_be_read_but_is_not_confirmed_releases_nothing() {
        let p = tmp("dirsync");
        let mut w = hot(2);
        w.save(&p).unwrap();
        fault(Fault::DirSync);
        assert!(w.sign(&p, 0, &msg(1)).is_err());
        // The new state is in place, so a new process reads the record. Nothing says it survives a power
        // cut: a signature released now could outlive the record of its one-time key.
        let mut again = Wallet::load(&p).unwrap();
        assert_eq!(again.signed, vec![hx(&msg(1))]);
        assert!(again.sign(&p, 0, &msg(1)).is_err());
        assert!(Wallet::load(&p).unwrap().sign(&p, 0, &msg(1)).is_err());
        fault(Fault::None);
        // Once the state can be confirmed the message gets the one-time key the record names, and another
        // message does not get that one.
        let mut later = Wallet::load(&p).unwrap();
        assert_eq!(leaf_of(&later.sign(&p, 0, &msg(2)).unwrap()), 1);
        assert_eq!(leaf_of(&later.sign(&p, 0, &msg(1)).unwrap()), 0);
    }

    #[test]
    fn a_signature_whose_reply_was_lost_is_the_same_after_a_restart() {
        let p = tmp("lost-reply");
        let mut w = hot(2);
        w.save(&p).unwrap();
        let sent = w.sign(&p, 0, &msg(1)).unwrap();
        drop(w);
        let mut again = Wallet::load(&p).unwrap();
        assert_eq!(again.sign(&p, 0, &msg(1)).unwrap(), sent);
        assert_eq!(again.signed.len(), 1);
    }

    #[test]
    fn a_transaction_number_beyond_the_key_derivation_is_refused() {
        let p = tmp("far");
        // a split wallet follows any forward move, which is where a truncated epoch number would bite
        let mut s = hot(2).split().unwrap();
        s.sign(&p, 0, &msg(1)).unwrap();
        assert!(s.sign(&p, 1u64 << 50, &msg(2)).is_err());
        assert!(hot(2).root(u64::MAX).is_err());
    }

    #[test]
    fn nothing_secret_is_printed_by_debug() {
        let w = hot(2);
        let text = format!("{w:?}");
        assert!(
            !text.contains(&hex::encode([7u8; 32])) && !text.contains("7, 7"),
            "{text}"
        );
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
        // the key is N bytes, or a word with zeros after it: anything else is not this key
        padded[0] ^= 1;
        padded[31] = 1;
        assert!(w.sign_checked(&p, 0, &msg(2), Some(&padded)).is_err());
        assert!(w.sign_checked(&p, 0, &msg(2), Some(&mine[..ts::N - 1])).is_err());
        assert!(w.sign_checked(&p, 0, &msg(2), Some(&mine)).is_ok());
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
        assert!(ts::verify(
            &b.seed().unwrap(),
            2,
            &root,
            &msg(3),
            &b.sign(&pb, 0, &msg(3)).unwrap()
        ));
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

    const CHAIN: u64 = 11155111;
    const ACCOUNT: [u8; 20] = [0xaa; 20];
    /// A wallet as `wallet-new` makes them now: for one chain, and here already told its account.
    fn bound(h: u32) -> Wallet {
        let mut w = Wallet::for_chain("hot", h, [7; 32], None, CHAIN).unwrap();
        w.bind(&ACCOUNT).unwrap();
        w
    }

    #[test]
    fn one_seed_has_other_keys_on_every_chain() {
        let (here, there) = (bound(2), {
            let mut w = Wallet::for_chain("hot", 2, [7; 32], None, 1).unwrap();
            w.bind(&ACCOUNT).unwrap();
            w
        });
        assert_ne!(here.seed().unwrap(), there.seed().unwrap());
        for nonce in [0, 1, 9] {
            assert_ne!(here.root(nonce).unwrap(), there.root(nonce).unwrap(), "{nonce}");
        }
        // and none of them is a key of a wallet made from the seeds alone
        let plain = Wallet::new("hot", 2, [7; 32], here.seed().unwrap()).unwrap();
        for nonce in [0, 1] {
            assert_ne!(here.root(nonce).unwrap(), plain.root(nonce).unwrap(), "{nonce}");
        }

        // the recovery key of one secret and one public seed is another key on every chain
        let rec = |chain| Wallet::for_chain("recovery", 0, [8; 32], Some([9; ts::SEED_LEN]), chain).unwrap();
        assert_ne!(rec(CHAIN).root(0).unwrap(), rec(1).root(0).unwrap());
        assert_ne!(
            rec(CHAIN).root(0).unwrap(),
            Wallet::new("recovery", 0, [8; 32], [9; ts::SEED_LEN])
                .unwrap()
                .root(0)
                .unwrap()
        );
        let p = tmp("rec-chain");
        let mut r = rec(CHAIN);
        let sig = r.sign(&p, 0, &msg(1)).unwrap();
        assert!(fors::verify(&r.seed().unwrap(), &r.root(0).unwrap(), &msg(1), &sig));
        assert_eq!(Wallet::load(&p).unwrap().chain_id, Some(CHAIN));

        assert!(Wallet::for_chain("hot", 2, [7; 32], None, 0).is_err(), "0 is no chain");
        assert!(Wallet::for_chain("hot", 2, [7; 32], Some([9; ts::SEED_LEN]), CHAIN).is_err());
        assert!(Wallet::for_chain("recovery", 0, [7; 32], None, CHAIN).is_err());
        assert!(Wallet::for_chain("warm", 0, [7; 32], None, CHAIN).is_err());
    }

    #[test]
    fn two_accounts_on_one_chain_share_only_the_first_key() {
        let a = bound(2);
        let mut b = Wallet::for_chain("hot", 2, [7; 32], None, CHAIN).unwrap();
        // the first key and the public seed exist before any address does
        assert_eq!(a.root(0).unwrap(), b.root(0).unwrap());
        assert_eq!(a.seed().unwrap(), b.seed().unwrap());
        // nothing after the first key exists without the account
        assert!(b.root(1).unwrap_err().contains("wallet-bind"));
        assert!(b.sign(&tmp("unbound"), 0, &msg(1)).unwrap_err().contains("wallet-bind"));
        assert_eq!(b.signed.len(), 0, "no leaf was spent on the refused request");

        assert!(b.bind(&[0xbb; 20]).unwrap());
        for nonce in [1, 2, 1 << (ts::LOG_LIFETIME - 2)] {
            assert_ne!(a.root(nonce).unwrap(), b.root(nonce).unwrap(), "{nonce}");
        }
        // the account is recorded once
        assert!(!b.bind(&[0xbb; 20]).unwrap());
        assert!(b.bind(&ACCOUNT).unwrap_err().contains("one account"));
        assert_eq!(b.account().unwrap(), Some([0xbb; 20]));

        // a wallet whose keys come from its seeds alone has nothing to record, and neither has a recovery key
        assert!(hot(2).bind(&ACCOUNT).is_err());
        let mut r = Wallet::for_chain("recovery", 0, [8; 32], Some([9; ts::SEED_LEN]), CHAIN).unwrap();
        assert!(r.bind(&ACCOUNT).is_err());
    }

    #[test]
    fn a_wallet_for_a_chain_signs_and_remembers_where_it_belongs() {
        for sealed in [false, true] {
            let p = tmp("bound");
            let mut w = bound(2);
            if sealed {
                w.seal("pw", 4).unwrap();
            }
            let first = w.sign(&p, 0, &msg(1)).unwrap();
            assert!(ts::verify(&w.seed().unwrap(), 2, &w.root(0).unwrap(), &msg(1), &first));
            let second = w.sign(&p, 1, &msg(2)).unwrap();
            assert_eq!(leaf_of(&second), 4);
            assert!(ts::verify(&w.seed().unwrap(), 2, &w.root(1).unwrap(), &msg(2), &second));

            let mut again = Wallet::open(&p, || Ok("pw".into())).unwrap();
            assert_eq!((again.chain_id, again.account().unwrap()), (Some(CHAIN), Some(ACCOUNT)));
            assert_eq!(again.sign(&p, 1, &msg(2)).unwrap(), second);
            // the public seed can be read from a sealed file without its password
            assert_eq!(Wallet::load(&p).unwrap().seed().unwrap(), w.seed().unwrap());

            // the caller may say where it is sending the signature
            assert!(again.check_home(Some(CHAIN), Some(&ACCOUNT)).is_ok());
            assert!(again.check_home(None, None).is_ok());
            assert!(again.check_home(Some(1), None).unwrap_err().contains("chain 11155111"));
            assert!(again.check_home(Some(CHAIN), Some(&[0xbb; 20])).is_err());

            // Whoever edits the chain, the account or the public seed does not have the secret the
            // integrity code is keyed by.
            let edits: Vec<Box<dyn Fn(&mut serde_json::Value)>> = vec![
                Box::new(|v| v["chain_id"] = 1.into()),
                Box::new(|v| v["account"] = format!("0x{}", "bb".repeat(20)).into()),
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("account");
                }),
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("chain_id");
                    v.as_object_mut().unwrap().remove("account");
                }),
                Box::new(|v| v["pub_seed"] = hx(&[9u8; ts::SEED_LEN]).into()),
            ];
            for change in edits {
                w.save(&p).unwrap();
                edit(&p, change);
                assert!(Wallet::open(&p, || Ok("pw".into())).is_err());
            }
        }
        // an account that is not an address, or is on a recovery wallet, is no state a signer wrote
        let p = tmp("bound-shape");
        for account in ["0xAA", "aa", &format!("0x{}", "AA".repeat(20))] {
            bound(2).save(&p).unwrap();
            edit(&p, |v| v["account"] = account.into());
            assert!(Wallet::load(&p).unwrap_err().contains("damaged"), "{account}");
        }
    }

    #[test]
    fn a_wallet_for_a_chain_is_restored_for_that_chain_and_that_account() {
        let key = |w: &Wallet, nonce| {
            let mut word = [0u8; 32];
            word[..ts::N].copy_from_slice(&w.root(nonce).unwrap());
            word
        };
        let lost = bound(2);
        let p = tmp("restore-chain");
        let mut w = bound(2).restored(Some((5, &key(&lost, 5))), None).unwrap();
        assert!(
            w.sign(&p, 5, &msg(1)).is_err(),
            "every key of the tree in force counts as spent"
        );
        let mut original = bound(2);
        original.adopt(6).unwrap();
        assert_eq!(
            w.sign(&p, 6, &msg(1)).unwrap(),
            original.sign(&tmp("restore-chain-o"), 6, &msg(1)).unwrap()
        );

        // The same seed for another chain or another account does not give the key in force.
        let mut elsewhere = Wallet::for_chain("hot", 2, [7; 32], None, 1).unwrap();
        elsewhere.bind(&ACCOUNT).unwrap();
        assert!(elsewhere.restored(Some((5, &key(&lost, 5))), None).is_err());
        let mut neighbour = Wallet::for_chain("hot", 2, [7; 32], None, CHAIN).unwrap();
        neighbour.bind(&[0xbb; 20]).unwrap();
        assert!(neighbour.restored(Some((5, &key(&lost, 5))), None).is_err());
        // Without its account a wallet cannot be compared with a key made for one.
        let nameless = Wallet::for_chain("hot", 2, [7; 32], None, CHAIN).unwrap();
        assert!(nameless.restored(Some((5, &key(&lost, 5))), None).is_err());
    }

    /// A file as the signer wrote it before chains and accounts were recorded, from seeds that are
    /// plainly not secret. It must open, sign as it did, and still open once this signer has rewritten it.
    #[test]
    fn a_file_from_before_chains_were_recorded_still_works() {
        if ts::PROFILE != "l1/N16/S16/R24/C32/T314/L20" {
            return;
        }
        let file = r#"{
          "version": 2,
          "profile": "l1/N16/S16/R24/C32/T314/L20",
          "kind": "hot",
          "sk_seed": "0x0707070707070707070707070707070707070707070707070707070707070707",
          "pub_seed": "0x09090909090909090909090909090909",
          "height": 2,
          "nonce": 1,
          "signed": ["0x0505050505050505050505050505050505050505050505050505050505050505"],
          "rhos": ["0x229836060ac7f0559195fb546d31c01941a4c0355d176cb7"],
          "leaf_first": 0,
          "leaf_count": 0,
          "mac": "0x3f62244267ee4ff2e806887e0af82ded4c802d29a368325b27ebc6d086c940c6"
        }"#;
        let p = tmp("v2");
        fs::write(&p, file).unwrap();
        let mut w = Wallet::load(&p).unwrap();
        assert_eq!((w.chain_id, w.account.clone()), (None, None));
        let (sk, ps) = ([7u8; 32], [9u8; ts::SEED_LEN]);
        assert_eq!(w.root(0).unwrap(), ts::root(&sk, &ps, 2, 0));
        assert_eq!(w.root(1).unwrap(), ts::root(&sk, &ps, 2, 1));
        // the message it had signed comes back with the randomizer on record
        let rho = unhex::<{ ts::RHO_LEN }>(&w.rhos[0]).unwrap();
        assert_eq!(
            w.sign(&p, 1, &msg(5)).unwrap(),
            ts::sign_with_rho(&sk, &ps, 2, 4, &msg(5), &rho)
        );
        // The state is confirmed on disk before every release, so the file is already in the current
        // format, still without a chain.
        let rewritten = Wallet::load(&p).unwrap();
        assert_eq!(
            (rewritten.version, rewritten.chain_id, rewritten.signed.len()),
            (FORMAT_VERSION, None, 1)
        );
        assert_eq!(leaf_of(&w.sign(&p, 1, &msg(6)).unwrap()), 5);
        let again = Wallet::load(&p).unwrap();
        assert_eq!(
            (again.version, again.chain_id, again.signed.len()),
            (FORMAT_VERSION, None, 2)
        );
        // and an edit of the old file is still caught by the code it carried
        fs::write(&p, file.replace("\"nonce\": 1", "\"nonce\": 2")).unwrap();
        assert!(Wallet::load(&p).is_err());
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
