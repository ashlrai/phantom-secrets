### CI (npm republish for an existing release tag)

- `release.yml` gained a `workflow_dispatch` recovery job, `npm-republish`, that runs from protected `main` for a tag whose GitHub Release is already published but whose npm publish was refused. It binds the tag's full CI evidence and publishes the missing packages in the `release` environment, using `main`'s qualifier while reading package bytes and policy from the tag. `qualify-full-ci.mjs` now judges npm qualification by the tag policy.
