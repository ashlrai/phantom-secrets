const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const { docsDir, text, assertIndexed } = require("./quickstart-doc.cjs");

// The install panel used to be described by 24 overlapping quickstart-* pages
// that drifted from each other. docs/quickstart.md replaced them; keep it the
// only one so a fact has one place to be right.
test("docs/quickstart.md is the only landing-page quickstart page", () => {
  assert.deepEqual(fs.readdirSync(docsDir).filter((name) => /^quickstart\b/.test(name)), ["quickstart.md"]);
  assertIndexed();
});

// The panel is mounted on the Secrets product page; the home page's #install
// is only a link to it.
test("quickstart guide links the page that renders the panel", () => {
  assert.ok(text.includes("](https://phm.dev/secrets#install)"));
  assert.doesNotMatch(text, /phm\.dev\/#install/);
  const page = fs.readFileSync(`${__dirname}/../src/app/secrets/page.tsx`, "utf8");
  assert.match(page, /<QuickStart \/>/);
});

// The guide describes the panel without copying its pinned values: the panel
// reads them from public-release.ts, and public-claims checks those digests
// against the release fixtures. A pinned value here would go stale on the next
// release, so the guide uses placeholders instead.
test("quickstart guide carries placeholders, not pinned release values", () => {
  assert.doesNotMatch(text, /\b[a-f0-9]{64}\b/, "installer digest");
  assert.doesNotMatch(text, /\b[a-f0-9]{40}\b/, "source commit");
  assert.doesNotMatch(text, /\bv?\d+\.\d+\.\d+\b/, "release version");
  for (const placeholder of ["`<release tag>`", "`<pinned source commit>`", "`<pinned installer digest>`"]) {
    assert.ok(text.includes(placeholder), placeholder);
  }
});
