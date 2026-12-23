# Security policy

Rabet is an experimental alpha. No human has audited it. Do not rely on it
for secrets whose loss would harm someone.

## Reporting a weakness

Please report it privately, not in a public issue. Email
**dean37706@gmail.com** with "Rabet security" in the subject. If the
project's GitHub page shows **Security → Report a vulnerability**, you can use
that instead.

Useful things to include:

- the version or commit
- what an attacker can do, and what they need first
- steps, a file or a script that shows it

Do not send real secret keys or passphrases. Make new ones for the report.

You can expect a reply within 24 hours and a fix or a clear plan within 48
hours. Please wait for the fix before publishing. You will be credited unless
you prefer not to be. There is no bounty.

## Supported versions

Only the newest alpha gets fixes.

## What counts

Anything that breaks a promise in [SPEC.md](SPEC.md), above all reading a file
without its key, forging a sender, revealing who a file is from or for, or
accepting a file twice under `--replay-cache`. Known limits are listed in
SPEC.md §1 and §6.7, and in [REVIEW.md](REVIEW.md). Report those only if the
effect is worse than described.

Weaknesses inside liboqs, OpenSSL or the RustCrypto libraries should go to
those projects. Please also report them here if they affect Rabet.
