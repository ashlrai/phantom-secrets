### Removed (unused web styles and a stale video dependency)

- Removed the `sealed-hero` style rules and three `ecosystem-stars` rules from the web stylesheet. No page renders those classes.
- Dropped `@remotion/player` from `video/` (nothing imports it), the unused `utcDate` export in `apps/web/src/lib/stars.js`, and two unused helpers in an installer test.
