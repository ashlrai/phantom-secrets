### Fixed (release tag binding tolerates main advancing)

- `verify-github-tag-binding.mjs` required protected `main` to be exactly the tagged commit, so any pull request merged while a release was building made Create Release fail. Releases v0.8.15, v0.8.17, v0.8.18, v0.8.20, v0.8.21 and v0.8.23 were lost this way. It now accepts the tag when the tagged commit is still contained in `main`, and still rejects a tag that `main` no longer contains.
