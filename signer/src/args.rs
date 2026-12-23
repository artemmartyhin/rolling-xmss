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
pub(crate) fn number<T: std::str::FromStr>(s: &str, what: &str) -> Result<T, String> {
    s.parse().map_err(|_| format!("{what} must be a number"))
}
