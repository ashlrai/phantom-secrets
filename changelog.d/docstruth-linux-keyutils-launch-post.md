### Fixed (docs name the real Linux credential store)

- `THREAT_MODEL.md` and `CLAUDE.md` said Linux secrets live in Secret Service. The default is kernel keyutils, which is lost on reboot; Secret Service is used only after `phantom vault migrate-linux`. Both now say so.
- The launch post draft named `STRIPE_API_BASE` (the exported variable is `STRIPE_BASE_URL`), described the proxy as doing "token replacement", and left Gemini CLI out of the MCP clients.

### Removed (duplicate launch post body)

- `docs/blog-devto.md` keeps only its dev.to front matter; the body lives once in `docs/blog-launch.md`. Its `canonical_url` pointed at a `phm.dev/blog/launch` page that does not exist and is gone.
