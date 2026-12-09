//! Injected secret resolution for authenticated collectors.
//!
//! A policy/destination only carries an opaque [`MirrorCredentialRef`]. The Guard process injects
//! a resolver; no raw key is ever serialized, logged or exposed through a public getter.

use hydra_domain::mirroring::MirrorCredentialRef;
use std::fmt;

/// A resolved secret held only in process memory.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Use the secret without handing out a long-lived reference.
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.0)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretError {
    pub message: String,
}

impl SecretError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: super::super::stats::sanitize_error(&message.into()),
        }
    }
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SecretError {}

/// Trusted Guard-side resolver. The production implementation is supplied by the Guard peer; this
/// module defines the boundary and a fail-closed default.
pub trait SecretResolver: Send + Sync {
    fn resolve(&self, reference: &MirrorCredentialRef) -> Result<SecretBytes, SecretError>;
}

/// Default resolver: no secret backend is configured, so resolution fails closed.
#[derive(Debug, Default)]
pub struct UnavailableSecrets;

impl SecretResolver for UnavailableSecrets {
    fn resolve(&self, _reference: &MirrorCredentialRef) -> Result<SecretBytes, SecretError> {
        Err(SecretError::new(
            "no Guard secret resolver is configured for collector credentials",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted() {
        let secret = SecretBytes::new(b"super-secret-value".to_vec());
        assert_eq!(format!("{secret:?}"), "SecretBytes(<redacted>)");
        assert_eq!(secret.with_bytes(|bytes| bytes.len()), 18);
    }

    #[test]
    fn missing_resolver_fails_closed() {
        let reference = MirrorCredentialRef::parse("env:COLLECTOR_KEY").unwrap();
        assert!(UnavailableSecrets.resolve(&reference).is_err());
    }

    #[test]
    fn secret_error_is_sanitized() {
        let error = SecretError::new("bad\nkey\tvalue");
        assert!(!error.message.chars().any(char::is_control));
    }
}
