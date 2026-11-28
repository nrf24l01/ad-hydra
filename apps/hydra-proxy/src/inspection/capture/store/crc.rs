//! CRC32C (Castagnoli) used by the capture-store chunk records.
//!
//! The store format is intentionally small and self-contained: a chunk is
//! `magic | version | chunk_len | crc32c | bytes`. Implementing the checksum
//! here avoids a dependency whose only purpose would be a 13-byte header.

const POLYNOMIAL: u32 = 0x82f6_3b78;

/// Compute the reflected CRC32C of `bytes` (Castagnoli polynomial).
pub(crate) fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLYNOMIAL & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn crc32c_matches_known_vectors() {
        // RFC 3720 / common CRC32C check value.
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(b"\0"), 0x527d_5351);
    }

    #[test]
    fn crc32c_detects_a_single_bit_flip() {
        let original = b"GET / HTTP/1.1\r\nHost: example\r\n\r\n";
        let mut changed = *original;
        changed[7] ^= 0x01;
        assert_ne!(crc32c(original), crc32c(&changed));
    }
}
