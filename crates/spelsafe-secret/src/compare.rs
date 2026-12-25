// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! Constant-time comparison helpers.

use subtle::ConstantTimeEq;

/// Compare two byte slices for equality in constant time (w.r.t. their
/// contents), using the vetted [`subtle`] crate.
///
/// Use this for any comparison of secret material — MAC tags, signatures,
/// auth tokens, TOTP codes — where a data-dependent early-return would leak a
/// timing side channel. Slices of differing length compare unequal.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::ct_eq;

    #[test]
    fn equal_slices_compare_equal() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(ct_eq(&[0u8; 32], &[0u8; 32]));
        assert!(ct_eq(&[0xFFu8; 16], &[0xFFu8; 16]));
    }

    #[test]
    fn unequal_or_differing_length_compare_unequal() {
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd")); // differing length
        assert!(!ct_eq(b"abc", b""));
        assert!(!ct_eq(b"", b"x"));
        assert!(!ct_eq(&[0u8; 32], &[0u8; 31]));
    }
}
