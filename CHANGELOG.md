# Changelog

Details of each security finding are in [REVIEW.md](REVIEW.md).

## 3.0.0-alpha.4 (2026-12-23)

Files and keys from alpha.3 work unchanged.

- **Security (Low):** the rest of a passphrase that was too long, or of a
  paste with several lines, was passed on to the next program reading the
  terminal, usually the shell. It is now discarded.
- Echo is switched off before the passphrase prompt appears, not just after.
- `interop/run.sh` accepts a relative path. The CI passes one, so that step
  would have failed.
- Added licence texts, a security policy and this changelog.
- CI actions are pinned to full commits.
- CI installs its Python packages in a virtual environment.
- Python cache folders are no longer shipped.

## 3.0.0-alpha.3 (2026-12-23)

- **Files sealed by alpha.2 or earlier must be opened with that version.**
  Keys are unchanged.
- The key commitment now holds if either of its hash functions resists
  collisions (file suite 2).
- Typed passphrases no longer leave copies in memory.

## 3.0.0-alpha.2 (2026-12-22)

- **Security (Medium):** the time taken to reject a file showed whether a
  chosen person was on the list of accepted senders.
- **Security (Medium):** it also depended on who was first on that list.
- Fixed seven Low findings from the second audit.
- New passphrases cannot use characters newer than Unicode 13.0.
- The Python helper needs `no_passphrase=True` to create an unprotected key.

## 3.0.0-alpha.1 (2026-12-22)

- First Rabet 3 version with fuzz targets, seeds and pinned fuzz
  dependencies.
