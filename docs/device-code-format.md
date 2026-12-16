# Device authorization code format

During [cloud login](login.md), the CLI prints a user code for entry on the
hosted device authorization page. This page is the single reference for how
that code is displayed, entered, counted, and stored. The page's states and
failure messages are covered in [device authorization page UI](device-code-ui.md).
Every code shown on this page is fictional; do not record real codes here.

The page is available only on a commissioned hosted deployment; the presence
of the client and routes does not establish that the public service is active.

## Displayed and canonical forms

A complete user code is eight uppercase letters or digits
in two groups of four, displayed as `XXXX-XXXX`: two groups of four code
characters separated by a hyphen for readability. The hyphen is a
readability separator, not a ninth code character, so a complete code has
eight code characters and nine displayed characters. For example, the
fictional display `ABCD-2345` corresponds to the canonical value `ABCD2345`
that approval submits and `device_tokens.user_code` stores.

| Form | Example | Where |
| --- | --- | --- |
| Displayed | `ABCD-2345` | CLI login output, browser authorization form |
| Canonical | `ABCD2345` | `device_tokens.user_code`, approval lookup |

This user code is distinct from the `device_code` the CLI uses to poll for
authorization, which is never displayed for typing. The initiation API returns
the formatted user code and the CLI prints it.

Newly issued codes use a narrower alphabet that excludes `I`, `L`, `O`, `0`,
and `1` to avoid ambiguity. The form's format check still accepts those ASCII
letters and digits.

## Entering a code

The field is labeled **Device code** and shows the placeholder `XXXX-XXXX`.
The hint below it reads:

> Enter 8 letters or numbers in the format XXXX-XXXX.

The form formats input as you type or paste. It removes all characters except
ASCII letters (`A`–`Z`, `a`–`z`) and digits (`0`–`9`), converts lowercase
letters to uppercase, and inserts a hyphen after the fourth remaining
character when there are more than four. A typed hyphen, spaces, punctuation,
and non-ASCII characters are removed before formatting, so the hyphen is
optional in the input and need not be in a particular position.

These examples use fictional codes. “Valid” means only that the format passes
the local length check; it does not mean a code was issued or can be approved.

| Input | Displayed | Format valid? |
|-------|-----------|---------------|
| `abcd2345` | `ABCD-2345` | Yes |
| `ab cd-23 45!` | `ABCD-2345` | Yes |
| `ab01-il23` | `AB01-IL23` | Yes |
| `ab-cd` | `ABCD` | No |
| `abcd-23456` | `ABCD-23456` | No |

Extra characters are not silently truncated: overlong input stays visible and
invalid rather than becoming a different valid code. The field has no
`maxlength`.

## Length check

Submitting runs `isValidDeviceUserCode`, which requires exactly
eight normalized ASCII letters or digits; the display hyphen is not counted. The
check runs before any sign-in or network work, so an empty, short, or
overlong value (`ABCD-234` or `ABCD-23456`) starts neither GitHub sign-in nor
an approval request and shows:

> Enter 8 letters or numbers. The code is displayed as XXXX-XXXX.

Editing alone does not clear the message; the next submission that passes the
check clears it and continues. The same rule applies after a GitHub return: a
stored code that is missing or not eight characters is rejected before
approval, and the form asks for the current terminal code.

A format-valid code must still match a pending, unexpired code on the server.
If the code expires, start a new login. Only approve a code from a login you
initiated.

## Stored values

Approval submits and looks up the canonical form without the separator. The
[canonical user-code migration](../apps/web/supabase/migrations/20260523000016_canonical_device_user_codes.sql)
uppercased existing values and removed hyphens. That historical migration is
not the browser's general input normalization: it does not remove every
non-alphanumeric character. It expired stale pending rows and all but the
newest pending row for each canonical code, then created a unique index on
`user_code` for pending rows only, so uniqueness is not guaranteed across
every status.

## Sources

- [Device authorization form](../apps/web/src/app/device/device-authorization-client.tsx):
  placeholder, hint and error copy, submit guard, and sign-in return handling
- [Formatting helpers](../apps/web/src/lib/device-code.ts):
  `DEVICE_USER_CODE_LENGTH`, `normalizeDeviceUserCode`, `formatDeviceUserCode`,
  `isValidDeviceUserCode`
- CLI output: `crates/phantom-cli/src/commands/login.rs`
- [Device Auth Wave notes](internal/notes.md#device-auth-wave): the origin of
  the display and canonical-storage format
