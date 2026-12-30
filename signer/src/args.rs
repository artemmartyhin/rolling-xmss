//! Reading arguments and printing hex.

use crate::{ts, H};
use std::fmt::Write as _;

pub(crate) fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
pub(crate) fn hxs(v: &[H]) -> Vec<String> {
    v.iter().map(|x| hx(x)).collect()
}
pub(crate) fn flat(v: &[H]) -> String {
    let mut s = String::from("0x");
    for x in v {
        write!(s, "{}", hex::encode(x)).unwrap();
    }
    s
}
/// Hex arguments. The errors say what was expected and never repeat the value: it may be a secret.
pub(crate) fn parse_hex<const L: usize>(s: &str, what: &str) -> Result<[u8; L], String> {
    hex::decode(s.trim_start_matches("0x"))
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| format!("{what} must be {L} bytes of hex"))
}
pub(crate) fn parse32(s: &str) -> Result<H, String> {
    parse_hex(s, "a 32-byte argument")
}
pub(crate) fn parse_seed(s: &str) -> Result<ts::Seed, String> {
    parse_hex(s, "the public seed")
}
/// A chain id as the chain reports it: a decimal number above zero.
pub(crate) fn parse_chain(s: &str) -> Result<u64, String> {
    match s.parse() {
        Ok(id) if id > 0 => Ok(id),
        _ => Err("the chain id must be a number above zero, as eth_chainId gives it in decimal".into()),
    }
}
/// An address: 20 bytes of hex. One written in mixed case must carry the checksum of EIP-55, which is
/// what catches a mistyped character before a wallet is tied to the wrong account for good.
pub(crate) fn parse_address(s: &str) -> Result<[u8; 20], String> {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    let address: [u8; 20] = parse_hex(digits, "the account's address")?;
    if digits != digits.to_lowercase() && digits != digits.to_uppercase() {
        let hash = hex::encode(crate::keccak(&[digits.to_lowercase().as_bytes()]));
        let checked = digits
            .chars()
            .zip(hash.chars())
            .all(|(c, h)| !c.is_ascii_alphabetic() || c.is_ascii_uppercase() == (h >= '8'));
        if !checked {
            return Err("the account's address does not match its checksum: one of its characters is wrong".into());
        }
    }
    Ok(address)
}
pub(crate) fn number<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, String> {
    s.parse().map_err(|_| format!("{what} must be a number"))
}
