import test from "node:test";
import assert from "node:assert/strict";
import { parseWorkbenchChangelog, structureRelease } from "../src/lib/workbench-changelog.ts";

const body = [
  "## What's Changed",
  "* feat(desktop): add Windows installer by @masonwyatt23 in https://github.com/ashlrai/phantom/pull/10",
  "* fix: stop double prompts by @masonwyatt23 in https://github.com/ashlrai/phantom/pull/11",
  "* bridge: RQ-LF-PERF-PHANTOM-1216211531 by @masonwyatt23 in https://github.com/ashlrai/phantom/pull/12",
  "* bridge: RQ-PHX-ATTENTIONSTORED1216S57 by @masonwyatt23 in https://github.com/ashlrai/phantom/pull/13",
  "* chore(master): release 4.0.10 by @github-actions[bot] in https://github.com/ashlrai/phantom/pull/14",
  "* revert: bridge: RQ-X (auto) by @github-actions[bot] in https://github.com/ashlrai/phantom/pull/15",
  "",
  "**Full Changelog**: https://github.com/ashlrai/phantom/compare/v4.0.9...v4.0.10",
].join("\r\n");

test("groups generated release notes into typed sections with highlights", () => {
  const [entry] = parseWorkbenchChangelog([{ tag_name: "v4.0.10", name: "Phantom 4.0.10", draft: false, prerelease: false, html_url: "https://github.com/ashlrai/phantom/releases/tag/v4.0.10", published_at: "2026-12-17T05:50:36Z", body }]);
  const release = structureRelease(entry);
  assert.deepEqual(release.sections.map((s) => s.category), ["features", "fixes", "performance", "reverts", "fleet"]);
  assert.equal(release.sections[0].items[0].title, "Add Windows installer");
  assert.equal(release.sections[0].items[0].scope, "desktop");
  assert.equal(release.sections[0].items[0].pr, 10);
  assert.equal(release.sections[2].items[0].task, "RQ-LF-PERF-PHANTOM-1216211531");
  assert.equal(release.total, 5, "the release-please bookkeeping PR is dropped");
  assert.deepEqual(release.highlights.map((h) => h.pr), [10, 11]);
  assert.equal(release.compareUrl, "https://github.com/ashlrai/phantom/compare/v4.0.9...v4.0.10");
});

test("curated headings map to sections", () => {
  const release = structureRelease({ version: "1.0.0", name: "x", publishedAt: "2026-01-01T00:00:00.000Z", url: "u", notes: "## Fixes\n- one\n## Features\n- two" });
  assert.deepEqual(release.sections.map((s) => [s.category, s.items[0].title]), [["features", "Two"], ["fixes", "One"]]);
});
