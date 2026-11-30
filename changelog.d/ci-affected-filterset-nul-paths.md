### CI (affected filter reads its inputs from files)

- `scripts/ci/affected-filterset.sh` reads the changed paths (NUL-separated)
  and the Cargo metadata from temporary files instead of interpreter
  arguments, so a large diff no longer hits the argument-length limit and a
  path containing unusual characters stays one record.
