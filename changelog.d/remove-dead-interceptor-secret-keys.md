### Removed (unused proxy interceptor state)

- Removed `Interceptor::contains_phantom_token_for_secret` (always `false`) and the token-ownership map that only it read. Constructors keep their signatures.
