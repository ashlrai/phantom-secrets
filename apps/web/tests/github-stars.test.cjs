const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const ts = require("typescript");

const webRoot = path.resolve(__dirname, "..");

function load(relativePath, localRequire = require) {
  const source = fs.readFileSync(path.join(webRoot, relativePath), "utf8");
  const output = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, esModuleInterop: true, target: ts.ScriptTarget.ES2022 },
    fileName: relativePath,
  }).outputText;
  const exports = {};
  new Function("exports", "require", output)(exports, localRequire);
  return exports;
}

function publicRepo(name, count) {
  return { name, stargazers_count: count, private: false, visibility: "public" };
}

function getRoute() {
  const helper = load("src/lib/github-stars.ts", (name) => {
    if (name === "./stars") return require("../src/lib/stars.js");
    if (name === "../../ecosystem-repos.json") return require("../ecosystem-repos.json");
    return require(name);
  });
  return load("src/app/api/github-stars/route.ts", (name) =>
    name === "@/lib/github-stars" ? helper : require(name));
}

test("the nav count includes newly listed public repositories across GitHub pages", async (t) => {
  const secondPage = "https://api.github.com/orgs/ashlrai/repos?page=2";
  const urls = [];
  t.mock.method(global, "fetch", async (url) => {
    urls.push(url);
    if (url === secondPage) {
      return Response.json([publicRepo("new-tool", 8), { ...publicRepo("internal", 20), private: true }]);
    }
    assert.equal(url, "https://api.github.com/orgs/ashlrai/repos?per_page=100&type=public");
    return Response.json([publicRepo("phantom", 5), publicRepo("phantom-secrets", 7)], {
      headers: { link: `<${secondPage}>; rel="next"` },
    });
  });
  const ok = await getRoute().GET();
  assert.equal(ok.status, 200);
  assert.equal(urls.length, 2);
  assert.deepEqual(await ok.json(), {
    ok: true, stars: 20, repositories: ["ashlrai/new-tool", "ashlrai/phantom-secrets", "ashlrai/phantom"],
  });
});

test("the nav can report a real zero but refuses partial, invalid and unavailable totals", async (t) => {
  const route = getRoute();
  const mocked = t.mock.method(global, "fetch", async () => Response.json([publicRepo("new-tool", 0)]));
  assert.deepEqual(await (await route.GET()).json(), { ok: true, stars: 0, repositories: ["ashlrai/new-tool"] });
  for (const count of [null, 1.5, -1]) {
    mocked.mock.mockImplementation(async () => Response.json([publicRepo("one", 4), publicRepo("two", count)]));
    const bad = await route.GET();
    assert.equal(bad.status, 502);
    assert.deepEqual(await bad.json(), { ok: false });
  }
  mocked.mock.mockImplementation(async (url) => String(url).endsWith("page=2")
    ? new Response(null, { status: 503 })
    : Response.json([publicRepo("one", 4)], { headers: { link: '<https://api.github.com/orgs/ashlrai/repos?page=2>; rel="next"' } }));
  const failed = await route.GET();
  assert.equal(failed.status, 502);
  assert.equal(failed.headers.get("cache-control"), "no-store");
  assert.deepEqual(await failed.json(), { ok: false });
});
