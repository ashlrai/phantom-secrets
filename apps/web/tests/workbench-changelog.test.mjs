import test from "node:test";
import assert from "node:assert/strict";
import { parseWorkbenchChangelog, changelogMarkdown } from "../src/lib/workbench-changelog.ts";

const release = (tag, extra = {}) => ({
  tag_name: tag, name: "Phantom " + tag.slice(1), draft: false, prerelease: false,
  html_url: "https://github.com/ashlrai/phantom/releases/tag/" + tag,
  published_at: "2026-12-15T06:03:32Z", body: "## Fixes\r\n- one", ...extra,
});

test("keeps stable releases newest first and drops drafts, prereleases and foreign URLs", () => {
  const entries = parseWorkbenchChangelog([
    release("v4.0.0", { published_at: "2026-12-14T06:15:04Z" }),
    release("v4.0.1"),
    release("v4.0.2-beta.1"),
    release("v4.0.3", { draft: true }),
    release("v4.0.4", { html_url: "https://example.com/x" }),
    null, "junk",
  ]);
  assert.deepEqual(entries.map(e => e.version), ["4.0.1", "4.0.0"]);
  assert.equal(entries[0].notes, "## Fixes\n- one");
});

test("non-array payloads yield no release claims", () => {
  assert.deepEqual(parseWorkbenchChangelog({ message: "rate limited" }), []);
});

test("markdown demotes release headings under each version", () => {
  const md = changelogMarkdown(parseWorkbenchChangelog([release("v4.0.1")]));
  assert.match(md, /^## 4\.0\.1 \(2026-12-15\)$/m);
  assert.match(md, /^### Fixes$/m);
});
