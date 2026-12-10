//! Cross-crate end-to-end tests for meshly-core.
//!
//! This crate is deliberately empty: it exists so integration suites that
//! need the server *and* the client can depend on both, instead of one crate's
//! tests reaching into the other's sources. Every test lives in `tests/`.
