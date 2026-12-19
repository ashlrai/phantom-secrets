### CI (release qualification)

- The `phantom-secrets-runtime` test backend retries a spawn that fails with ETXTBSY ("Text file busy"), which happens when another test forks while a fixture script is still being written. That race failed the v0.8.27 crate-packaging step (`runtime::tests::flood`), so v0.8.27 was never released. Shipped code is unchanged.
