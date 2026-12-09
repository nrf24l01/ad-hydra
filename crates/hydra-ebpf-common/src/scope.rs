//! Service-scope value encoding shared by Guard userspace and the kernel.
//!
//! One scope is `(ifindex, family, transport, local port, local address)`.
//! The local endpoint is the configured service endpoint; the kernel selects it
//! from the packet direction before encoding. [`scope_words`] is the only
//! encoder, and the kernel matcher compares its output with the stored words,
//! so userspace cannot silently diverge from the kernel.

use crate::{
    FAMILY_IPV4, FAMILY_IPV6, MAX_SCOPES, SCOPE_TABLE_WORDS, SCOPE_WORDS, TRANSPORT_TCP,
    TRANSPORT_UDP,
};

/// A service scope as stored in the `SCOPES` map.
///
/// IPv4 addresses occupy `addr[0..4]`; `addr[4..16]` must be zero for
/// [`FAMILY_IPV4`]. IPv6 addresses use all 16 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ScopeKey {
    /// Observed interface index.
    pub ifindex: u32,
    /// Local (service) port.
    pub port: u16,
    /// Address family; [`FAMILY_IPV4`] or [`FAMILY_IPV6`].
    pub family: u8,
    /// IP protocol; [`TRANSPORT_TCP`] or [`TRANSPORT_UDP`].
    pub transport: u8,
    /// Local address; IPv4 uses the first four bytes.
    pub addr: [u8; 16],
}

/// Reason a scope cannot be encoded or was decoded incorrectly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeError {
    /// More than [`MAX_SCOPES`] scopes were supplied.
    TooManyScopes(usize),
    /// The interface index was zero.
    ZeroIfindex,
    /// The local port was zero.
    ZeroPort,
    /// The address family was neither IPv4 nor IPv6.
    UnknownFamily(u8),
    /// The transport was neither TCP nor UDP.
    UnknownTransport(u8),
    /// An IPv4 scope had non-zero bytes after the first four address bytes.
    NonZeroIpv4AddressTail,
    /// The reserved fourth scope word was not zero.
    NonZeroReservedWord,
}

impl core::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooManyScopes(n) => write!(f, "{n} scopes exceed the maximum of {MAX_SCOPES}"),
            Self::ZeroIfindex => f.write_str("scope ifindex is zero"),
            Self::ZeroPort => f.write_str("scope port is zero"),
            Self::UnknownFamily(v) => write!(f, "unknown scope address family {v}"),
            Self::UnknownTransport(v) => write!(f, "unknown scope transport {v}"),
            Self::NonZeroIpv4AddressTail => {
                f.write_str("IPv4 scope has non-zero address tail bytes")
            }
            Self::NonZeroReservedWord => f.write_str("reserved scope word is not zero"),
        }
    }
}

impl core::error::Error for ScopeError {}

/// Validate one scope key before it is written to the map.
///
/// # Errors
///
/// Returns the first violated rule as a [`ScopeError`].
pub fn validate_scope(key: &ScopeKey) -> Result<(), ScopeError> {
    if key.ifindex == 0 {
        return Err(ScopeError::ZeroIfindex);
    }
    if key.port == 0 {
        return Err(ScopeError::ZeroPort);
    }
    if key.family != FAMILY_IPV4 && key.family != FAMILY_IPV6 {
        return Err(ScopeError::UnknownFamily(key.family));
    }
    if key.transport != TRANSPORT_TCP && key.transport != TRANSPORT_UDP {
        return Err(ScopeError::UnknownTransport(key.transport));
    }
    if key.family == FAMILY_IPV4 && key.addr[4..].iter().any(|&b| b != 0) {
        return Err(ScopeError::NonZeroIpv4AddressTail);
    }
    Ok(())
}

/// Encode one scope as four `u64` words.
///
/// Word 0 packs `ifindex` (bits 0..32), `family` (bits 32..40), `transport`
/// (bits 40..48) and `port` (bits 48..64). Words 1 and 2 are the address bytes
/// in little-endian order. Word 3 is reserved and always zero.
///
/// The encoding is numeric, so it does not depend on the host's endianness.
/// Callers writing the map should validate the key first with
/// [`validate_scope`] or use [`encode_scope_table`], which validates.
#[must_use]
pub fn scope_words(key: &ScopeKey) -> [u64; SCOPE_WORDS] {
    let word0 = (key.ifindex as u64)
        | ((key.family as u64) << 32)
        | ((key.transport as u64) << 40)
        | ((key.port as u64) << 48);
    let word1 = u64::from_le_bytes([
        key.addr[0],
        key.addr[1],
        key.addr[2],
        key.addr[3],
        key.addr[4],
        key.addr[5],
        key.addr[6],
        key.addr[7],
    ]);
    let word2 = u64::from_le_bytes([
        key.addr[8],
        key.addr[9],
        key.addr[10],
        key.addr[11],
        key.addr[12],
        key.addr[13],
        key.addr[14],
        key.addr[15],
    ]);
    [word0, word1, word2, 0]
}

/// Decode four scope words back into a validated [`ScopeKey`].
///
/// # Errors
///
/// Returns [`ScopeError::NonZeroReservedWord`] when word 3 is not zero, or the
/// validation error for the decoded tuple.
pub fn decode_scope_words(words: &[u64; SCOPE_WORDS]) -> Result<ScopeKey, ScopeError> {
    if words[3] != 0 {
        return Err(ScopeError::NonZeroReservedWord);
    }
    let word0 = words[0];
    let word1 = words[1].to_le_bytes();
    let word2 = words[2].to_le_bytes();
    let mut addr = [0u8; 16];
    addr[..8].copy_from_slice(&word1);
    addr[8..].copy_from_slice(&word2);
    let key = ScopeKey {
        ifindex: word0 as u32,
        family: (word0 >> 32) as u8,
        transport: (word0 >> 40) as u8,
        port: (word0 >> 48) as u16,
        addr,
    };
    validate_scope(&key)?;
    Ok(key)
}

/// Whether stored scope words equal the encoding of `key`.
///
/// This is the userspace-side matcher. The kernel matcher in
/// `ebpf/hydra-ebpf` compares the same [`scope_words`] output with the flat
/// `SCOPES` table.
#[must_use]
pub fn scope_matches(words: &[u64; SCOPE_WORDS], key: &ScopeKey) -> bool {
    *words == scope_words(key)
}

/// Validate and encode up to [`MAX_SCOPES`] scopes into the flat `SCOPES` map
/// value.
///
/// Returns the 128-word table (unused words zeroed) and the number of valid
/// scopes to write into `SCOPE_COUNT`.
///
/// # Errors
///
/// Returns a [`ScopeError`] when there are too many scopes or any scope is
/// invalid. No partial table is returned.
pub fn encode_scope_table(
    scopes: &[ScopeKey],
) -> Result<([u64; SCOPE_TABLE_WORDS], u32), ScopeError> {
    if scopes.len() > MAX_SCOPES {
        return Err(ScopeError::TooManyScopes(scopes.len()));
    }
    let mut table = [0u64; SCOPE_TABLE_WORDS];
    for (index, key) in scopes.iter().enumerate() {
        validate_scope(key)?;
        let words = scope_words(key);
        let base = index * SCOPE_WORDS;
        table[base..base + SCOPE_WORDS].copy_from_slice(&words);
    }
    Ok((table, scopes.len() as u32))
}
