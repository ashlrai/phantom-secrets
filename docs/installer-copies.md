# The two Unix installer copies

[`scripts/install.sh`](../scripts/install.sh) is the repository installer.
[`apps/web/public/install.sh`](../apps/web/public/install.sh) is the checked-in
copy the web application serves. This page covers how they differ, where each
step lives, and what to review after editing either one.

It describes checked-in source, not the deployed website or a GitHub release
asset. The web copy is bound to separately reviewed public release evidence, so
do not overwrite it with the repository copy just to make the files match.

## The reviewed difference

The copies differ in one line, `CANDIDATE_TAG`. The repository copy pins the
workspace version in `Cargo.toml`, the candidate. The web copy pins the public
release recorded in
[`public-release.ts`](../apps/web/src/lib/public-release.ts). Every other byte
is identical, so each line number below holds for both files.

[`scripts/lib/installer-copy-differences.mjs`](../scripts/lib/installer-copy-differences.mjs)
records that difference. The copy checks fail on any other added, removed, or
changed byte.

## Compare the copies

From the repository root, check whether the files match byte for byte:

```sh
cmp -s scripts/install.sh apps/web/public/install.sh
status=$?
case "$status" in
  0) echo "Installer copies match" ;;
  1) echo "Installer copies differ" ;;
  *) echo "Comparison failed (exit $status)" >&2; exit "$status" ;;
esac
```

To read the differences, print a unified diff:

```sh
diff -u scripts/install.sh apps/web/public/install.sh
```

`diff` exits 0 when the files match, 1 when they differ, and greater than 1
when the comparison failed. The repository copy is on the minus side and the
web copy on the plus side.

## Source map

Line links are a snapshot of the current files. Other installer pages link
here instead of citing line numbers, so this is the only map to update.

| Purpose | Repository copy | Web copy |
| --- | --- | --- |
| Initial staging and lock state | [lines 28–35](../scripts/install.sh#L28-L35) | [lines 28–35](../apps/web/public/install.sh#L28-L35) |
| Lock release, rollback, stage cleanup, and traps | [lines 90–139](../scripts/install.sh#L90-L139) | [lines 90–139](../apps/web/public/install.sh#L90-L139) |
| Lock acquisition and stale-lock handling | [lines 206–303](../scripts/install.sh#L206-L303) | [lines 206–303](../apps/web/public/install.sh#L206-L303) |
| PATH startup-file update function | [lines 305–428](../scripts/install.sh#L305-L428) | [lines 305–428](../apps/web/public/install.sh#L305-L428) |
| Destination validation and lock acquisition | [lines 450–460](../scripts/install.sh#L450-L460) | [lines 450–460](../apps/web/public/install.sh#L450-L460) |
| Create private stage, download and candidate directories | [lines 462–468](../scripts/install.sh#L462-L468) | [lines 462–468](../apps/web/public/install.sh#L462-L468) |
| Download, verify, extract, and prepare candidate | [lines 470–524](../scripts/install.sh#L470-L524) | [lines 470–524](../apps/web/public/install.sh#L470-L524) |
| Backup, promote, and validate live installation | [lines 526–552](../scripts/install.sh#L526-L552) | [lines 526–552](../apps/web/public/install.sh#L526-L552) |
| PATH check and update call | [lines 554–556](../scripts/install.sh#L554-L556) | [lines 554–556](../apps/web/public/install.sh#L554-L556) |

[Installer staging](installer-staging.md) and the
[PATH update steps](installer-path-update-steps.md) describe what these
sections do and where their cleanup stops.

## After editing either copy

1. Read the whole unified diff. Decide which changes belong in each copy,
   including their security and release implications. A new difference is not
   automatically a mistake, and it is not approved until it is reviewed.
2. Compare staging in both files: destination selection and physical parent
   resolution, the `mktemp` template, permissions, the download and candidate
   directories, lock, backup, promotion, rollback and cleanup. The stage is a
   sibling of the install destination, not a `TMPDIR` path. Its template in
   both copies is:

   ```text
   $install_parent/.${install_name}.install.XXXXXX
   ```

3. Compare `add_to_user_path` and its call site in both files: shell
   selection, the physically resolved startup-file parent, the marker and
   PATH lines, replacement, failure handling and cleanup. Its two temporary
   files are siblings of the shell startup file, separate from the stage:

   ```text
   $rc_parent/.phantom-path.before.XXXXXX
   $rc_parent/.phantom-path.candidate.XXXXXX
   ```

   Matching templates do not show that the copies behave the same; review the
   surrounding code as well.
4. Update the source map above, and the staging and PATH pages if behavior
   changed. If a difference is intentional, record it in
   `installer-copy-differences.mjs` only after review. A change to the web
   copy's release tag follows the release process; a local comparison is not
   publication evidence.
5. Run the copy checks and the installer behavior tests:

   ```sh
   node --test scripts/installer-copy-*.test.mjs scripts/installers.test.js
   ```
