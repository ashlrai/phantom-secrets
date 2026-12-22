### Removed (unregistered generic validator and rotation provider)

- `phantom_core::validator::GenericHttpValidator` and `phantom_core::rotation_provider::GenericRotationProvider` are gone. Neither was ever registered: `phantom validate` and provider rotation only use the built-in provider lists, so no command or MCP tool could reach them.
- The `phantom_validate_all` MCP tool description now names the checks that run (OpenAI, Stripe, GitHub, Anthropic, AWS, Google) instead of a generic HTTP check that never did.
