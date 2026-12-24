# FROST (Flexible Round-Optimised Schnorr Threshold signatures) Core

> **Notice: this crate is in minimal maintenance.** FROST relies on elliptic curve cryptography,
> which is not post quantum secure. The Zcash Foundation recommends against any new deployment of
> FROST for Zcash, and strongly advises other users to plan a move to a post quantum scheme. Read
> [the notice](https://zfnd.org/frost-on-zcash-stop-new-deployments-and-move-funds-out-of-frost-multisigs/).

Base traits and types in Rust that implement ['Two-Round Threshold Schnorr Signatures with
FROST'](https://datatracker.ietf.org/doc/rfc9591/) generically for
[`Ciphersuite`] implementations.

For more details, refer to [The ZF FROST Book](https://frost.zfnd.org/).

## Example

See ciphersuite-specific crates, e.g. [`frost_ristretto255`](https://crates.io/crates/frost-ristretto255).
