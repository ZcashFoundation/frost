# FROST (Flexible Round-Optimised Schnorr Threshold signatures) Rerandomized

> **Notice: this crate is in minimal maintenance.** FROST relies on elliptic curve cryptography,
> which is not post quantum secure. The Zcash Foundation recommends against any new deployment of
> FROST for Zcash, and strongly advises other users to plan a move to a post quantum scheme. Read
> [the notice](https://zfnd.org/frost-on-zcash-stop-new-deployments-and-move-funds-out-of-frost-multisigs/).

A ciphersuite-generic implementation of [Re-Randomized
FROST](https://eprint.iacr.org/2024/436), which allows creating signatures using
FROST under re-randomized keys.

## Usage

`frost-rerandomized` is similar to `frost-core`, but provides different
`sign()` and `aggregate()` functions adding support for re-randomized signatures.

Currently, the main ciphersuite crates do not re-expose the rerandomization
functions; if you want to use this functionality, you will need to use this
crate parametrized with the chosen ciphersuite. The exceptions are the Zcash
ciphersuites in [`reddsa`](https://github.com/ZcashFoundation/reddsa/) which
do expose the randomized functionality.

## Example

See ciphersuite-specific modules, e.g. the ones in [`reddsa`](https://github.com/ZcashFoundation/reddsa/).
