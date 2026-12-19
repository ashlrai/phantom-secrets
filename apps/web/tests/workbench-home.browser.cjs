// Run against the built site, e.g. BASE_URL=http://127.0.0.1:3000 node --test tests/workbench-home.browser.cjs
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const { test, before, after } = require("node:test");

let origin = process.env.BASE_URL;
let browser, app, server;
before(async () => {
  if (!origin) {
    app = require("next")({ dev: false, dir: require("node:path").resolve(__dirname, "..") });
    await app.prepare();
    server = require("node:http").createServer(app.getRequestHandler());
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    origin = "http://127.0.0.1:" + server.address().port;
  }
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
});
after(async () => {
  await browser?.close();
  server?.close();
  await app?.close();
});

async function checkPrompt(page, prompt) {
  // Keep the real canonical origin in the paste. Resolve the exact paths on this build.
  const urls = prompt.match(/https:\/\/[^\s,]+/g).map(s => s.replace(/\.$/, ""));
  assert.deepEqual(urls, ["/workbench/setup-v1.json", "/install.json", "/docs/workbench-agents/markdown"]
    .map(path => "https://phm.dev" + path));
  const [plan, legacy, guide] = await Promise.all(urls.map(url => page.request.get(origin + new URL(url).pathname)));
  for (const res of [plan, legacy, guide]) assert.equal(res.status(), 200, res.url());
  assert.match(await guide.text(), /phm/);
  const doc = await plan.json();
  const discovery = await legacy.json();
  assert.equal(doc.schemaVersion, 1);
  assert.equal(doc.mode, "plan-only");
  assert.equal(doc.targets.unknown, "stop");
  assert.match(doc.steps.join(" "), /explicit human approval/);
  assert.match(doc.steps.join(" "), /Stop on invalid/);
  assert.match(discovery.install.npmLatest, /@latest$/);
  assert.equal(typeof discovery.install.npm, "string");
  if (doc.paired) {
    assert.equal(doc.status, "review-required");
    assert.equal(doc.paired.version, discovery.latest.version);
    assert.equal(doc.paired.desktop.url, discovery.latest.macDownloadUrl);
    assert.match(doc.paired.source, /^[a-f0-9]{40}$/);
    for (const item of [doc.paired.desktop, doc.paired.cli]) {
      assert.match(item.sha256, /^[a-f0-9]{64}$/);
      assert.equal(item.signature, item.url + ".sig");
    }
  } else assert.equal(doc.status, "stop");
  for (const url of Object.values(doc.guides)) {
    const guideUrl = new URL(url);
    if (guideUrl.origin === "https://phm.dev") {
      assert.equal((await page.request.get(origin + guideUrl.pathname)).status(), 200, url);
    } else assert.ok(url.startsWith("https://github.com/ashlrai/phantom/"));
  }
}

async function fit(page) {
  const outside = await page.evaluate(() => [...document.querySelectorAll("body *")].filter(node => {
    const box = node.getBoundingClientRect();
    return node.clientWidth && (box.right > innerWidth + 1 || box.left < -1) &&
      !node.closest('[aria-hidden=true], [hidden], .phm-backdrop, .sr-only');
  }).map(node => node.tagName + "." + node.className).slice(0, 6));
  assert.deepEqual(outside, []);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), page.viewportSize().width);
}

for (const [width, platform, expected] of [
  [320, "Unknown", "macos"], [390, "iPhone", "macos"], [768, "Win32", "windows"], [1440, "Linux x86_64", "linux"],
]) {
  test("workbench entry / at " + width, async t => {
    const page = await browser.newPage({ viewport: { width, height: 844 }, reducedMotion: "reduce",
      userAgent: "Mozilla/5.0 (" + platform + ")", permissions: ["clipboard-read", "clipboard-write"] });
    t.after(() => page.close());
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.addInitScript(value => {
      Object.defineProperty(navigator, "platform", { value });
      Object.defineProperty(navigator, "userAgentData", { value: undefined });
    }, platform);
    await page.goto(origin + "/");
    const copy = page.getByRole("button", { name: /Set up with an agent/ });
    await copy.waitFor();
    const gh = page.locator(".ph-repo");
    assert.equal(await gh.getAttribute("href"), "https://github.com/ashlrai/phantom");
    assert.ok((await gh.boundingBox()).height >= 44);
    assert.equal(await page.locator(".ph-nav img, .ph-hero img[src='/favicon.svg']").count(), 1);
    assert.equal(await page.locator(".ph-options[open]").count(), 0);
    assert.ok((await copy.boundingBox()).y < 640);
    await fit(page);
    if (width < 940) {
      const menu = page.locator(".ph-menu summary");
      await menu.press("Enter");
      await page.keyboard.press("Tab");
      assert.equal(await page.evaluate(() => document.activeElement.hash), "#software-factory");
      await page.keyboard.press("Escape");
      assert.equal(await menu.evaluate(el => document.activeElement === el && !el.parentElement.open), true);
      await menu.press("Space");
      await page.locator("#mobile-navigation a[href='#world']").click();
      assert.equal(new URL(page.url()).hash, "#world");
      assert.equal(await page.locator(".ph-menu[open]").count(), 0);
    }
    await copy.press("Enter");
    await page.getByText(/Prompt copied/).waitFor();
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    assert.equal(copied, await page.locator(".ph-agent textarea").inputValue());
    await checkPrompt(page, copied);
    await page.evaluate(() => Object.defineProperty(navigator, "clipboard", { value: undefined }));
    await copy.click();
    await page.getByText(/Clipboard unavailable/).waitFor();
    await fit(page);
    await page.locator(".ph-agent summary").click();
    await page.locator(".ph-options > summary").press("Space");
    assert.equal(await page.locator('[role=tab][aria-selected=true]').getAttribute("id"), "download-tab-" + expected);
    if (width <= 390) assert.equal(await page.getByText("Your OS").count(), 0);
    for (const id of ["macos", "windows", "linux"]) {
      await page.locator("#download-tab-" + id).click();
      if (id !== "macos") assert.equal(await page.locator("#download-panel a[href$='.app.tar.gz']").count(), 0);
      await fit(page);
    }
    await page.locator("#download-tab-linux").press("ArrowRight");
    assert.equal(await page.locator("#download-tab-macos").getAttribute("aria-selected"), "true");
    const desktop = await page.locator(".ph-primary").getAttribute("href");
    assert.match(desktop, /^https:\/\/github\.com\/ashlrai\/phantom\/releases\/(latest|download\/v[0-9.]+\/Phantom_[0-9.]+_aarch64\.app\.tar\.gz)$/);
    if (desktop.endsWith(".gz")) {
      assert.equal(await page.locator("#download-panel a[href$='.sig']").count(), 3);
      assert.equal(await page.locator(".phm-download__hash").count(), 2);
    }
    await page.locator("#world summary").press("Enter");
    await page.locator("#phantom-world [data-step='2']").click();
    assert.equal(await page.locator("#phantom-world").getAttribute("data-stage"), "2");
    await fit(page);
    await page.locator(".ph-connect > summary").press("Enter");
    await fit(page);
    await page.locator("#projects").scrollIntoViewIfNeeded();
    await page.waitForFunction(() => [...document.querySelectorAll("#projects img")].every(i => i.complete && i.naturalWidth));
    assert.deepEqual(errors, []);
    const response = page.waitForResponse(r => r.url() === origin + "/workbench/setup-v1.json");
    await page.locator(".ph-options a[href='/workbench/setup-v1.json']").click();
    assert.equal((await (await response).json()).mode, "plan-only");
  });
}

test("server-rendered menu, agent text, release evidence and guides without JS", async t => {
  const page = await browser.newPage({ javaScriptEnabled: false, viewport: { width: 390, height: 844 } });
  t.after(() => page.close());
  await page.goto(origin + "/");
  for (const selector of [".ph-menu", ".ph-agent details", ".ph-options"]) {
    await page.locator(selector + " > summary").press("Enter");
    assert.equal(await page.locator(selector).evaluate(el => el.open), true);
  }
  for (const selector of [".ph-repo", ".ph-primary", ".ph-agent textarea", ".ph-agent a[href='/workbench/setup-v1.json']",
    ".ph-options a[href='/docs/workbench-setup']", "#mobile-navigation a[href='/docs/workbench']", "#download-panel a"]) {
    assert.ok(await page.locator(selector).first().isVisible(), selector);
  }
  await checkPrompt(page, await page.locator(".ph-agent textarea").inputValue());
  await page.locator(".ph-options details > summary").press("Enter");
  for (const path of ["/install", "/install.json", "/workbench/llms.txt", "/workbench/llms-full.txt", "/docs/manifest.json", "/changelog.md"]) {
    assert.ok(await page.locator(".ph-options a[href='" + path + "']").isVisible(), path);
    assert.equal((await page.request.get(origin + path)).status(), 200, path);
  }
  await fit(page);
  await page.locator(".ph-agent a[href='/workbench/setup-v1.json']").click();
  assert.equal(new URL(page.url()).pathname, "/workbench/setup-v1.json");
});
