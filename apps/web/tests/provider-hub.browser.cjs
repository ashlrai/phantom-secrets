// Run after next build. The hub, its links and labels must work before hydration.
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const test = require("node:test");
const { chromium } = require("playwright");

const toolNames = [
  "GitHub", "Vercel", "Supabase", "Stripe", "Cloudflare", "AWS", "Slack", "Linear",
  "Notion", "Sentry", "PostHog", "Figma", "Docker", "Postgres", "Cursor", "Windsurf",
  "xAI", "Mistral", "Perplexity", "Hugging Face",
];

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

// Measure painted ink, since a correctly sized tile can still contain a tiny padded logo.
async function paintedMarkSizes(hub) {
  const screenshot = (await hub.screenshot()).toString("base64");
  return hub.evaluate(async (figure, png) => {
    const image = new Image();
    image.src = "data:image/png;base64," + png;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = image.width;
    canvas.height = image.height;
    const context = canvas.getContext("2d");
    context.drawImage(image, 0, 0);
    const bounds = figure.getBoundingClientRect();
    return Array.from(figure.querySelectorAll(".provider-orbit__tile, .provider-orbit__chip"), (tile) => {
      const rect = tile.getBoundingClientRect();
      const side = Math.round(rect.width);
      const pixels = context.getImageData(Math.round(rect.x - bounds.x), Math.round(rect.y - bounds.y), side, side).data;
      let left = side, top = side, right = -1, bottom = -1;
      for (let y = 2; y < side - 2; y++) {
        for (let x = 2; x < side - 2; x++) {
          const offset = (y * side + x) * 4;
          // The tile and its hairline are darker than any of the marks.
          if (Math.max(pixels[offset], pixels[offset + 1], pixels[offset + 2]) < 100) continue;
          left = Math.min(left, x);
          right = Math.max(right, x);
          top = Math.min(top, y);
          bottom = Math.max(bottom, y);
        }
      }
      return { name: tile.parentElement.textContent.trim(), fraction: Math.max(right - left + 1, bottom - top + 1) / side };
    });
  }, screenshot);
}

test("provider hub and product marks on the production pages", { timeout: 180000 }, async (t) => {
  const browser = await chromium.launch();
  t.after(() => browser.close());

  for (const width of [320, 390, 768, 901, 1024, 1440]) {
    await t.test(`${width}px hub geometry and labels`, async () => {
      const touch = width <= 390;
      const context = await browser.newContext({
        viewport: { width, height: 900 }, javaScriptEnabled: false,
        hasTouch: touch, reducedMotion: "reduce",
      });
      try {
        await context.route("**/*", loadBuiltAsset);
        const page = await context.newPage();
        await page.goto(origin);
        await page.evaluate(() => document.fonts.ready);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
        const hub = page.locator(".provider-orbit");
        assert.equal(await hub.getByAltText("Phantom workbench").getAttribute("src"), "/favicon.svg");
        assert.deepEqual(await hub.locator(".provider-orbit__agent-name").allTextContents(),
          ["Codex", "Claude", "Gemini", "Devin", "Grok", "GLM", "Qwen", "Ollama"]);
        assert.deepEqual(await hub.locator(".provider-orbit__tooltip").allTextContents(), toolNames);
        const geometry = await hub.evaluate((figure) => {
          const selectors = [".provider-orbit__tile", ".provider-orbit__core", ".provider-orbit__chip", ".provider-orbit__agent-name"];
          return selectors.flatMap((selector) => Array.from(figure.querySelectorAll(selector), (node) => ({
            selector, ...node.getBoundingClientRect().toJSON(),
          })));
        });
        for (const [i, rect] of geometry.entries()) {
          assert.ok(rect.left >= 0 && rect.right <= width + 1, rect.selector);
          if (rect.selector === ".provider-orbit__tile") assert.ok(rect.width >= (width >= 901 ? 44 : 40) && rect.width <= 52);
          if (rect.selector === ".provider-orbit__chip") assert.ok(rect.width >= 36 && rect.width <= 40);
          for (const other of geometry.slice(i + 1)) {
            assert.ok(rect.right <= other.left || rect.left >= other.right || rect.bottom <= other.top || rect.top >= other.bottom,
              `${rect.selector} overlaps ${other.selector} at ${width}px`);
          }
        }
        if (width === 1440) {
          for (const { name, fraction } of await paintedMarkSizes(hub)) {
            // Allow one raster pixel of rounding and antialiasing on either edge.
            assert.ok(fraction >= .60 && fraction <= .76, `${name}: painted mark fills ${Math.round(fraction * 100)}% of its tile`);
          }
        }
        const link = hub.getByRole("link", { name: "Cloudflare", exact: true });
        const label = link.locator(".provider-orbit__tooltip");
        if (!touch) {
          assert.equal(await label.evaluate((node) => getComputedStyle(node).opacity), "0");
          await link.hover();
          assert.equal(await label.evaluate((node) => getComputedStyle(node).opacity), "1");
          await page.mouse.move(0, 0);
          await link.focus();
        }
        assert.equal(await label.evaluate((node) => getComputedStyle(node).opacity), "1");
        assert.equal(await hub.evaluate((node) => node.getAnimations({ subtree: true }).length), 0);
      } finally {
        await context.close();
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
        assert.equal(await home.locator("img").getAttribute("src"), mark);
      }
      const family = page.getByRole("navigation", { name: "Ashlr ecosystem", exact: true });
      assert.deepEqual(await family.locator("a").evaluateAll((links) => links.map((a) => a.getAttribute("href"))), destinations);
    }
    await page.close();
  });
});
