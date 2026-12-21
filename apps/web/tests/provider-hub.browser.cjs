// Run after next build. The hub, its links and labels must work before hydration.
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const test = require("node:test");
const { chromium } = require("playwright");

// Serve the prerendered product pages and their public assets in the browser.
// This exercises the shipping CSS, fonts and logos without depending on live accounts.
const origin = "https://phantom.test";
const webDir = path.resolve(__dirname, "..");
async function loadBuiltAsset(route) {
  const url = new URL(route.request().url());
  if (url.origin !== origin) return route.abort();
  const file = {
    "/": ".next/server/app/index.html",
    "/secrets": ".next/server/app/secrets.html",
    "/secrets/use-cases/ai-api-development": ".next/server/app/secrets/use-cases/ai-api-development.html",
  }[url.pathname];
  const asset = url.pathname.startsWith("/_next/static/")
    ? url.pathname.replace("/_next/static/", ".next/static/")
    : "public" + url.pathname;
  const filename = path.join(webDir, file ?? asset);
  if (!fs.existsSync(filename)) return route.fulfill({ status: 404, body: "" });
  return route.fulfill({ path: filename });
}

test("static routing diagram and product navigation before hydration", { timeout: 180000 }, async (t) => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  t.after(() => browser.close());

  for (const width of [320, 390, 768, 901, 1024, 1440]) {
    await t.test(width + "px diagram and actions", async () => {
      const page = await browser.newPage({ viewport: { width, height: 900 }, javaScriptEnabled: false, reducedMotion: "reduce" });
      try {
        await page.route("**/*", loadBuiltAsset);
        await page.goto(origin);
        await page.evaluate(() => document.fonts.ready);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
        const art = page.locator(".ph-art img");
        assert.ok(await art.evaluate(img => img.complete && img.naturalWidth > 0));
        assert.equal(await art.evaluate(img => img.getAnimations().length), 0);
        const rect = await art.boundingBox();
        assert.ok(rect.x >= 0 && rect.x + rect.width <= width + 1);
        assert.equal(await page.locator(".provider-orbit").count(), 0);
        assert.equal(await page.locator(".ph-connect a[href='https://www.cloudflare.com']").count(), 1);
        assert.ok(await page.locator(".ph-repo").isVisible());
        assert.ok(await page.locator(".ph-primary").isVisible());
      } finally {
        await page.close();
      }
    });
  }

  await t.test("each product leads home with its own mark and shares the family links", async () => {
    const page = await browser.newPage({ viewport: { width: 320, height: 800 }, javaScriptEnabled: false });
    await page.route("**/*", loadBuiltAsset);
    const destinations = ["https://ashlr.ai", "/", "/secrets", "https://stack.ashlr.ai", "https://lexicon.ashlr.ai",
      "https://plugin.ashlr.ai", "https://locus.ashlr.ai", "https://md.ashlr.ai", "/#phantom-world"];
    for (const pathname of ["/", "/secrets", "/secrets/use-cases/ai-api-development"]) {
      const homePath = pathname === "/" ? "/" : "/secrets";
      const mark = pathname === "/" ? "/favicon.svg" : "/secrets-ghost.svg";
      await page.goto(origin + pathname);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320, pathname);
      assert.equal(await page.locator('link[rel="icon"][type="image/svg+xml"]').getAttribute("href"), mark);
      const name = pathname === "/" ? "Phantom home" : "Phantom Secrets home";
      for (const region of [page.getByRole("navigation", { name: "Primary navigation" }), page.getByRole("contentinfo")]) {
        const home = region.getByRole("link", { name, exact: true });
        assert.equal(await home.getAttribute("href"), homePath);
        if (pathname === "/" && await region.evaluate(el => el.tagName === "FOOTER")) {
          assert.equal(await home.locator("img").count(), 0);
        } else {
          assert.equal(await home.locator("img").getAttribute("src"), mark);
        }
      }
      const family = page.getByRole("navigation", { name: "Ashlr ecosystem", exact: true });
      assert.deepEqual(await family.locator("a").evaluateAll((links) => links.map((a) => a.getAttribute("href"))), destinations);
    }
    await page.close();
  });
});
