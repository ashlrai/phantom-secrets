// Shared reader for docs/quickstart.md, the single guide to the landing-page
// install panel. The quickstart suites check their part of that guide against
// the rendered QuickStart component, so each suite reads one `## part` (and,
// within it, `### subsection`s) instead of a page of its own.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const docsDir = path.join(__dirname, "../../../docs");
const text = fs.readFileSync(path.join(docsDir, "quickstart.md"), "utf8");

// Body of `## title`, up to the next level-2 heading.
function part(title) {
  const body = text.split(`\n## ${title}\n`)[1]?.split(/\n## /)[0];
  assert.ok(body, `docs/quickstart.md: missing "## ${title}"`);
  return body;
}

// Body of `### title` inside a part, up to the next level-3 heading.
function subsection(body, title) {
  const value = body.split(`\n### ${title}\n`)[1]?.split(/\n### /)[0];
  assert.ok(value, `docs/quickstart.md: missing "### ${title}"`);
  return value;
}

// The docs index links the guide.
function assertIndexed() {
  assert.match(fs.readFileSync(path.join(docsDir, "README.md"), "utf8"), /\]\(quickstart\.md\)/);
}

module.exports = { docsDir, text, part, subsection, assertIndexed };
