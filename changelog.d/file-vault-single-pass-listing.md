### Changed (encrypted-file vault listing)

- `phantom list` and other inventory reads on an encrypted-file vault now take one lock and decrypt the vault once, instead of once per secret, and always show one consistent snapshot.
