//! Signer for rolling-xmss: the stateful wallet (wallet.rs) on top of TS-XMSS (ts.rs) and the FORS recovery
//! key (fors.rs), the generators of the test vectors, and the reference WOTS+ / XMSS scheme the project
//! started from (earlier.rs, verifiers in earlier/). `signer help` prints the commands.

const USAGE: &str = "\
Stateful wallet. These are the commands to use for anything that touches a chain:
  signer wallet-new <file> hot <height> <chainId>       new hot wallet for one chain, with a fresh random secret seed;
                                                        prints the public seed of its account
  signer wallet-new <file> recovery <chainId> <pubSeed> new recovery wallet for that chain: own secret, the account's public seed
  signer wallet-bind <file> <account>                   record the account a hot wallet signs for, once its address is known.
                                                        The wallet does not sign before, and every key after the first tree
                                                        is made for that account
  signer wallet-info <file>                             kind, chain, account, public seed, height, transaction number, leaves
  signer wallet-seed <file>                             the public seed of the account
  signer wallet-root <file> [nonce]                     root of the hot tree of transaction `nonce`, or the recovery key
  signer wallet-sign <file> <chainNonce> <msg32> [chainKey [chainId [account]]]
                                                        sign; the file is updated before the signature is printed.
                                                        With chainKey, refuse unless it is the key this wallet derives.
                                                        With chainId and account, refuse unless the wallet is for them
  signer wallet-seal <file>                             encrypt the secret seed under a password
  signer wallet-split <file> <newFile>                  give half of the leaves of every tree to a second file, for a second device
  signer wallet-adopt <file> <chainNonce>               accept that the account moved without this wallet
  signer wallet-export <file>                           print what wallet-restore needs, the secret seed included. Write it down
  signer wallet-restore <file> hot <height> <skSeed> <chainId> <account> <chainNonce> <chainKey> whole
  signer wallet-restore <file> hot <height> <skSeed> <chainId> <account> <chainNonce> <chainKey> <leafFirst> <leafCount>
  signer wallet-restore <file> recovery <skSeed> <chainId> <pubSeed>
                                                        rebuild a lost wallet from its secret seed. chainNonce and chainKey are the
                                                        account's keyState(); the last argument says whether the lost file owned
                                                        whole trees or the leaves wallet-split gave it. `-` as skSeed asks for it.
                                                        For a wallet made before keys were bound to a chain, write `unbound <pubSeed>`
                                                        in place of `<chainId> <account>`, or `unbound` in place of `<chainId>`
  signer wallet-upgrade <file>                          give an integrity code to a file written before it existed
A sealed wallet takes its password from SIGNER_PASSWORD, from the first line of SIGNER_PASSWORD_FILE, or from the terminal.

Raw keys, for tests and vectors. The secret seed is an argument and nothing is remembered:
  signer ts-root <skSeed> <pubSeed> <height> <tree>     TS-XMSS root of tree k
  signer ts-sign <skSeed> <pubSeed> <height> <leaf> <msg32>
  signer ts-epoch <skSeed> <pubSeed> <epoch>            secret and public seed of an epoch, abi-encoded
  signer ts-chain <skSeed> <chainId> [account]          what a wallet derives for a chain: its secret there, the public seed,
                                                        and with an account the secret of every tree after the first; one per line
  signer fors-pk <skSeed> <pubSeed>                     the FORS recovery key
  signer fors-sign <skSeed> <pubSeed> <msg32>
  signer ts-vectors | fors-vectors | vectors [dir]      write ts.json, fors.json, or wots.json and xmss.json
  signer ts-fuzz <count> <seed>                         random valid and damaged signatures with the reference verdict, JSON lines
  signer ts-fuzz-case <seed> <i>                        case i of that sequence, abi-encoded for a Solidity test
  signer cost [height] [samples]                        hashes the signer needs per transaction
  signer root <skSeed> <pubSeed> <height>               reference XMSS root
  signer sign <skSeed> <pubSeed> <height> <leaf> <msg32>
  signer selftest";

mod args;
mod earlier;
mod fors;
mod ts;
mod ts_params;
mod vectors;
mod wallet;
mod wallet_cli;

use args::{hx, number, parse32, parse_seed};
use earlier::{wots_pk_from_sig, xmss_leaves, xmss_root_from_leaf, xmss_sign_bytes, xmss_tree, LEN};
use sha3::{Digest, Keccak256};
use vectors::{det, det_seed, fors_vectors, fuzz_case, ts_vectors, vectors};
use wallet_cli::wallet_cmd;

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
    let arg = |i: usize| {
        a.get(i)
            .map(|s| s.as_str())
            .ok_or_else(|| format!("missing argument {}; `signer help` lists the commands", i - 1))
    };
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
            println!(
                "profile {}, tree height {} ({} one-time keys per tree), averaged over {} signatures",
                ts::PROFILE,
                h,
                1u32 << h,
                n
            );
            println!("build one tree (the next root, or the current tree if it is not cached): {tree} hashes");
            println!("grind the randomizer until the digits hit the target sum:                {grind} hashes");
            println!("sign, including rebuilding the current tree for the authentication path:  {rest} hashes");
            println!(
                "per transaction, nothing cached (next root + grind + sign):               {} hashes",
                tree + grind + rest
            );
            println!(
                "per transaction, current tree cached from the previous transaction:       {} hashes",
                grind + rest
            );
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
                if left {
                    w[..b.len()].copy_from_slice(b)
                } else {
                    w[32 - b.len()..].copy_from_slice(b)
                }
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
        Some("fors-sign") => print!(
            "{}",
            hx(&fors::sign(
                &parse32(arg(2)?)?,
                &parse_seed(arg(3)?)?,
                &parse32(arg(4)?)?
            ))
        ),
        Some("fors-vectors") => fors_vectors(a.get(2).map(|s| s.as_str()).unwrap_or("test/vectors")),
        Some("ts-chain") => {
            let chain_sk = ts::chain_secret(&parse32(arg(2)?)?, args::parse_chain(arg(3)?)?);
            println!("{}\n{}", hx(&chain_sk), hx(&ts::chain_pub_seed(&chain_sk)));
            if let Some(account) = a.get(4) {
                println!("{}", hx(&ts::account_secret(&chain_sk, &args::parse_address(account)?)));
            }
        }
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
            let (sk, ps, h, leaf, msg) = (
                parse32(arg(2)?)?,
                parse_seed(arg(3)?)?,
                int(4)?,
                int(5)?,
                parse32(arg(6)?)?,
            );
            print!("{}", hx(&ts::sign(&sk, &ps, h, leaf, &msg)));
        }
        Some("root") => {
            let (sk, ps, h) = (parse32(arg(2)?)?, parse32(arg(3)?)?, int(4)?);
            let levels = xmss_tree(&ps, &xmss_leaves(&sk, &ps, h));
            print!("{}", hx(&levels.last().unwrap()[0]));
        }
        Some("sign") => {
            let (sk, ps, h, leaf, msg) = (
                parse32(arg(2)?)?,
                parse32(arg(3)?)?,
                int(4)?,
                int(5)?,
                parse32(arg(6)?)?,
            );
            print!("{}", hx(&xmss_sign_bytes(&sk, &ps, h, leaf, &msg)));
        }
        Some("selftest") => {
            let sk = det("t", 1);
            let ps = det("p", 1);
            for leaf in 0..4 {
                let msg = det("m", leaf);
                let sb = xmss_sign_bytes(&sk, &ps, 2, leaf, &msg);
                let sig: Vec<H> = (0..LEN)
                    .map(|i| sb[4 + 32 * i..4 + 32 * (i + 1)].try_into().unwrap())
                    .collect();
                let auth: Vec<H> = (0..2)
                    .map(|k| {
                        sb[4 + LEN * 32 + 32 * k..4 + LEN * 32 + 32 * (k + 1)]
                            .try_into()
                            .unwrap()
                    })
                    .collect();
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
        Some(other) => {
            return Err(Failure::Usage(format!(
                "unknown command {other}; `signer help` lists them"
            )))
        }
        None => return Err(Failure::Usage(format!("no command given\n\n{USAGE}"))),
    }
    Ok(())
}
