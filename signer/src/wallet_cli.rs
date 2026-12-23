//! The `wallet-*` commands: the command line on top of wallet.rs.

use crate::args::{hx, number, parse32, parse_seed};
use crate::{ts, wallet, H};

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
    let a = rpassword::prompt_password("new wallet password (empty: keep the secret in the clear): ")
        .map_err(|e| e.to_string())?;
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

pub(crate) fn wallet_cmd(cmd: &str, a: &[String]) -> Result<(), String> {
    use std::path::Path;
    const COMMANDS: [&str; 11] = [
        "wallet-new",
        "wallet-restore",
        "wallet-info",
        "wallet-seed",
        "wallet-root",
        "wallet-sign",
        "wallet-seal",
        "wallet-adopt",
        "wallet-split",
        "wallet-export",
        "wallet-upgrade",
    ];
    if !COMMANDS.contains(&cmd) {
        return Err(format!("unknown command {cmd}; `signer help` lists them"));
    }
    let arg = |i: usize, what: &str| {
        a.get(i)
            .map(|s| s.as_str())
            .ok_or_else(|| format!("missing argument: {what}"))
    };
    let path = Path::new(arg(2, "the wallet file")?);
    let fresh = |p: &Path| {
        if p.exists() {
            Err(format!(
                "{} already exists; refusing to overwrite a wallet",
                p.display()
            ))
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
                (
                    number(arg(4, "the tree height")?, "the tree height")?,
                    wallet::random32()?[..ts::SEED_LEN].try_into().unwrap(),
                )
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
                    "-" => parse32(
                        &rpassword::prompt_password("secret seed: ")
                            .map_err(|e| format!("cannot read the seed: {e}"))?,
                    ),
                    typed => parse32(typed),
                }
            };
            let mut w = if kind == "recovery" {
                wallet::Wallet::restore(kind, 0, secret(4)?, parse_seed(arg(5, "the public seed")?)?, None, None)?
            } else {
                let height: u32 = number(arg(4, "the tree height")?, "the tree height")?;
                let (sk, seed) = (secret(5)?, parse_seed(arg(6, "the public seed")?)?);
                let nonce: u64 = number(arg(7, "the account's transaction number")?, "the transaction number")?;
                let key = hex::decode(arg(8, "the key in force on chain")?.trim_start_matches("0x"))
                    .map_err(|_| "the key in force must be hex")?;
                let range = match arg(
                    9,
                    "`whole`, or the first leaf and the number of leaves the lost file owned",
                )? {
                    "whole" => None,
                    first => Some((
                        number(first, "the first leaf")?,
                        number(arg(10, "the number of leaves")?, "the number of leaves")?,
                    )),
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
            let nonce: u64 = a
                .get(3)
                .map(|s| number(s, "the transaction number"))
                .transpose()?
                .unwrap_or(0);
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
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(other_path)
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::AlreadyExists => format!(
                        "{} already exists; refusing to overwrite a wallet",
                        other_path.display()
                    ),
                    _ => format!("{}: {e}", other_path.display()),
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
            println!(
                "{} keeps leaves {}..{} of each tree, {} has {}..{}",
                path.display(),
                a0,
                a0 + an,
                other_path.display(),
                b0,
                b0 + bn
            );
            println!(
                "if {} is ever lost, wallet-restore needs `{b0} {bn}` as its last arguments; for {} it is `{a0} {an}`",
                other_path.display(),
                path.display()
            );
        }
        "wallet-export" => {
            let w = wallet::Wallet::open(path, ask_password)?;
            let (first, count) = w.range();
            eprintln!("whoever reads the next lines owns this key. Keep them offline");
            println!(
                "kind {}\nheight {}\nskSeed {}\npubSeed {}",
                w.kind,
                w.height,
                hx(&w.secret_seed()?),
                w.pub_seed
            );
            if w.kind == "hot" {
                println!(
                    "leaves {}",
                    if w.shared() {
                        format!("{first} {count}")
                    } else {
                        "whole".into()
                    }
                );
            }
        }
        "wallet-upgrade" => {
            let _lock = wallet::Lock::acquire(path)?;
            let w = wallet::Wallet::upgrade(path, ask_password)?;
            println!(
                "the file now carries an integrity code; it is at transaction {} with {} messages signed",
                w.nonce,
                w.signed.len()
            );
        }
        _ => unreachable!(),
    }
    Ok(())
}
