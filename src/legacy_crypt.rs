//! Verification for traditional DES crypt credentials (`CRYPT-PW`).

use subtle::ConstantTimeEq;

const HASH_CHARS: usize = 13;

pub fn valid_hash(hash: &str) -> bool {
    hash.len() == HASH_CHARS
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/'))
}

/// The scheme itself ignores everything after the first eight bytes.
pub fn verify(password: &str, hash: &str) -> bool {
    valid_hash(hash)
        && !password.as_bytes().contains(&0)
        && crypt3_rs::unix::crypt(password, hash)
            .is_ok_and(|actual| bool::from(actual.as_bytes().ct_eq(hash.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_vectors_generated_by_libxcrypt() {
        // Generated with perl's crypt(), which calls the system libcrypt.
        for (password, hash) in [
            ("password", "abJnggxhB/yWI"),
            ("hunter2 long password", "./9jck5ydHo3Y"),
            ("", "zZO7u0HfQST3A"),
            ("p\u{e4}ssw\u{f6}rd", "T96dvHclxaEa6"),
            ("12345678", "XyI8/B3TjQqJg"),
            ("123456789", "XyI8/B3TjQqJg"),
        ] {
            assert!(valid_hash(hash));
            assert!(verify(password, hash), "{hash}");
            assert!(!verify("a different synthetic password", hash));
        }
        assert!(!verify("1234567", "XyI8/B3TjQqJg"));
        assert!(!verify("password\0suffix", "abJnggxhB/yWI"));
    }

    #[test]
    fn rejects_malformed_hashes() {
        for hash in [
            "",
            "ab",
            "DummyValue",
            "abJnggxhB/yW",
            "abJnggxhB/yWIx",
            "a:JnggxhB/yWI",
            "abJnggxhB/yW\n",
            "_J9..rasmBYk8r9AiWNc",
            "$1$salt$qJH7.N4xYta3aEG/dfqo/0",
            "ab\u{e4}nggxhB/yW",
        ] {
            assert!(!valid_hash(hash) && !verify("password", hash), "{hash}");
        }
        // The spare low bits of the last character must be zero.
        assert!(!verify("password", "abJnggxhB/yWJ"));
    }
}
