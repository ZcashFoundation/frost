# Contributing

> **This project is in minimal maintenance.** Please read [the notice](https://zfnd.org/frost-on-zcash-stop-new-deployments-and-move-funds-out-of-frost-multisigs/) before you
> start work.

* [Running and Debugging](#running-and-debugging)
* [Bug Reports](#bug-reports)
* [Pull Requests](#pull-requests)

## Running and Debugging
[running-and-debugging]: #running-and-debugging

See the [user documentation](https://frost.zfnd.org/user.html) for details on
how to build, run, and use the FROST Rust reference implementation.

## Bug Reports
[bug-reports]: #bug-reports

Please [create an issue](https://github.com/ZcashFoundation/frost/issues/new) on the FROST issue tracker.

## Pull Requests
[pull-requests]: #pull-requests

We review security fixes, bug fixes, and dependency updates. We are not reviewing new features,
new ciphersuites, or refactors, and those PRs will be closed. If you are unsure which kind your
change is, please ask first on the [issue tracker](https://github.com/ZcashFoundation/frost/issues)
or [Discord](https://discord.gg/muKwd2F83D) and wait for a maintainer's reply. Low-effort PRs,
including but not limited to fixing typos and grammatical corrections, will generally be redone by
us to dissuade metric farming.

To report a security issue, do not open a public issue. Report it privately through
[GitHub security advisories](https://github.com/ZcashFoundation/frost/security/advisories/new).

FROST follows the [conventional commits][conventional] standard for the commits
merged to main. Since PRs are squashed before merging to main, the PR titles
should follow the conventional commits standard so that the merged commits
are conformant.

[conventional]: https://www.conventionalcommits.org/en/v1.0.0/#specification