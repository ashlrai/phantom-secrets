const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const source = fs.readFileSync(path.resolve(__dirname, "../src/app/world/page.tsx"), "utf8");

test("the World route names the official source and distinguishes recorded evidence", () => {
  for (const suffix of [
    "ashlrai/phantom-world",
    "ashlrai/phantom/pull/14518",
    "ashlrai/phantom/actions/runs/50177037388/job/154739757937",
    "ashlrai/phantom/commit/90d71f5cd4aba3c1d2cd7fef645094e900983418",
  ]) assert.ok(source.includes("https://github.com/" + suffix), suffix);
  assert.match(source, /https:\/\/phm.dev\/world/);
  assert.match(source, /not permission to merge/);
});

test("the World route states the hosted access and replay boundaries", () => {
  assert.match(source, /no public hosted access/);
  assert.match(source, /not a connection to a live fleet/);
  assert.match(source, /cannot authorize engineering work/);
  assert.ok(fs.existsSync(path.resolve(__dirname, "../public/phantom-world/phantom-mark.svg")));
});
