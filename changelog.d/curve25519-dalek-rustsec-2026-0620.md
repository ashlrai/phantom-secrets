### Security (curve25519-dalek AVX-512 advisory)

- Update `curve25519-dalek` 5.0.0 to 5.1.0 to pick up the RUSTSEC-2026-0620
  fix. The 4.1.3 copy pulled in by `crypto_box` and `ed25519-dalek` has no 4.x
  fix; it is only affected by the unstable AVX-512 backend, which Phantom does
  not enable, so `deny.toml` records a scoped ignore until those crates move to 5.x.
