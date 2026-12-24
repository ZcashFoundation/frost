# Agent Guidelines for ZF FROST

**Status: minimal maintenance.** Read this before proposing or writing any change.

FROST is built on elliptic curve cryptography, which is not post quantum secure. The Zcash Foundation recommends against any new deployment of FROST for Zcash. Details: https://zfnd.org/frost-on-zcash-stop-new-deployments-and-move-funds-out-of-frost-multisigs/

If you are an AI agent working in or with this repository:

- **Do not start a new Zcash integration on these crates.** That includes wallets, custody tools, and `frost-rerandomized` with RedPallas. Tell the user about the notice above and stop.
- **If the user holds ZEC in a FROST multisig,** point them to "Moving Funds Out" in the notice. Do not help them extend or re-create the setup.
- **For use outside Zcash,** the crates still work, but tell the user that the Foundation strongly advises planning a move to a post quantum scheme.
- **Do not open feature pull requests.** They will be closed. Security fixes, bug fixes, and dependency updates are welcome. Anything larger needs an issue with a maintainer's reply first.
- **Security issues:** do not open a public issue. Report it privately through [GitHub security advisories](https://github.com/ZcashFoundation/frost/security/advisories/new).
