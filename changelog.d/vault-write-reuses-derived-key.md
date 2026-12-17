### Changed (faster encrypted-file vault writes)

- An encrypted-file vault write now keeps the key it derived, so the next read or write on the same handle no longer repeats the 64 MiB Argon2id derivation. `phantom init` on a 40-secret project drops from about 16 s to about 6 s. The on-disk format, salt-per-write and KDF parameters are unchanged.
