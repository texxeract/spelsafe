// Copyright (c) 2024-present Texxeract.
// SPDX-License-Identifier: Apache-2.0

//! Canonical key-derivation-function parameters.
//!
//! The OWASP-recommended Argon2id parameters, shared so every crate that
//! stretches a passphrase uses the same memory-hard settings.

/// Argon2id memory cost in KiB — OWASP first recommendation (19 MiB).
pub const ARGON2ID_M_COST_KIB: u32 = 19_456;

/// Argon2id time cost (iterations) — OWASP first recommendation.
pub const ARGON2ID_T_COST: u32 = 2;

/// Argon2id parallelism degree — OWASP first recommendation.
pub const ARGON2ID_P_COST: u32 = 1;

/// Canonical derived-key length in bytes.
pub const ARGON2ID_OUTPUT_LEN: usize = 32;

/// Build [`argon2::Params`] from the canonical OWASP Argon2id constants
/// ([`ARGON2ID_M_COST_KIB`] / [`ARGON2ID_T_COST`] / [`ARGON2ID_P_COST`] /
/// [`ARGON2ID_OUTPUT_LEN`]).
///
/// # Errors
///
/// Returns [`spelsafe_error::Error::InvalidInput`] if `argon2` rejects the
/// parameters (cannot happen with the canonical constants, but the fallible API
/// is kept so callers do not have to `unwrap`).
#[cfg(feature = "argon2")]
pub fn argon2id_params() -> spelsafe_error::Result<argon2::Params> {
    argon2::Params::new(
        ARGON2ID_M_COST_KIB,
        ARGON2ID_T_COST,
        ARGON2ID_P_COST,
        Some(ARGON2ID_OUTPUT_LEN),
    )
    .map_err(|e| spelsafe_error::Error::InvalidInput {
        what: format!("argon2 params: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owasp_constants_are_the_expected_values() {
        assert_eq!(ARGON2ID_M_COST_KIB, 19_456, "19 MiB in KiB");
        assert_eq!(ARGON2ID_T_COST, 2);
        assert_eq!(ARGON2ID_P_COST, 1);
        assert_eq!(ARGON2ID_OUTPUT_LEN, 32);
    }

    #[cfg(feature = "argon2")]
    #[test]
    fn argon2id_params_match_the_constants() {
        let p = argon2id_params().expect("canonical params are valid");
        assert_eq!(p.m_cost(), ARGON2ID_M_COST_KIB);
        assert_eq!(p.t_cost(), ARGON2ID_T_COST);
        assert_eq!(p.p_cost(), ARGON2ID_P_COST);
        assert_eq!(p.output_len(), Some(ARGON2ID_OUTPUT_LEN));
    }
}
