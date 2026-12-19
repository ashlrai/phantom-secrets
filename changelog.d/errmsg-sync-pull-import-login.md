### Fixed (more user-facing errors name the exact next step)

- `phantom sync` names the full `phantom sync --platform vercel --project <project-id>` command when no project ID is known.
- `phantom pull` and `phantom import` failures after approval (changed dotenv or import source, rolled-back transaction, non-UTF-8 file, unsafe provider variable name) say what changed and the command to rerun.
- `phantom login` keychain and missing-bearer failures, `phantom reveal --yes`, and `phantom add`'s concurrent-add refusal each name the recovery step.
