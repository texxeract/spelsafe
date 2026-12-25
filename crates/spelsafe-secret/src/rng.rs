// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! Secure randomness for secret material — backed by [`spelsafe_random`], the
//! family's single blessed CSPRNG entry point.
//!
//! These are thin conveniences that land OS-CSPRNG bytes directly in a
//! zeroizing [`SecretBytes`] / [`Secret`], so key material never sits in an
//! un-zeroizing intermediate buffer.

use spelsafe_error::Result;

use crate::secret::{Secret, SecretBytes};

/// Fill `buf` with cryptographically-secure random bytes from the OS CSPRNG.
///
/// # Errors
/// Propagates a [`spelsafe_error::Error`] if the OS entropy source is unavailable.
pub fn fill_secret(buf: &mut [u8]) -> Result<()> {
    spelsafe_random::fill(buf)
}

/// Generate `len` cryptographically-secure random bytes as a zeroizing
/// [`SecretBytes`].
///
/// # Errors
/// See [`fill_secret`].
pub fn random_secret_bytes(len: usize) -> Result<SecretBytes> {
    let mut secret = SecretBytes::new(vec![0u8; len]);
    spelsafe_random::fill(secret.expose_secret_mut())?;
    Ok(secret)
}

/// Generate a cryptographically-secure random `Secret<[u8; N]>` — the ergonomic
/// path for fixed-size key material.
///
/// # Errors
/// See [`fill_secret`].
pub fn random_secret_array<const N: usize>() -> Result<Secret<[u8; N]>> {
    let mut secret = Secret::new([0u8; N]);
    spelsafe_random::fill(secret.expose_secret_mut())?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_secret_produces_entropy() {
        let mut secret = SecretBytes::new(vec![0u8; 32]);
        fill_secret(secret.expose_secret_mut()).expect("csprng");
        assert!(secret.expose_secret().iter().any(|&b| b != 0));
    }

    #[test]
    fn random_secret_bytes_has_length_and_entropy() {
        let secret = random_secret_bytes(48).expect("csprng");
        assert_eq!(secret.len(), 48);
        assert!(secret.expose_secret().iter().any(|&b| b != 0));
    }

    #[test]
    fn random_secret_array_fills_fixed_size() {
        let secret = random_secret_array::<32>().expect("csprng");
        assert_eq!(secret.expose_secret().len(), 32);
        assert!(secret.expose_secret().iter().any(|&b| b != 0));
    }

    #[test]
    fn two_random_arrays_differ() {
        let a = random_secret_array::<32>().expect("csprng");
        let b = random_secret_array::<32>().expect("csprng");
        assert_ne!(a.expose_secret(), b.expose_secret());
    }
}
