const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { JSDOM } = require("jsdom");
const ts = require("typescript");
const React = require("react");

const dom = new JSDOM("<!doctype html><html><body></body></html>", { url: "http://localhost/" });
global.window = dom.window;
global.document = dom.window.document;
global.Node = dom.window.Node;
global.HTMLElement = dom.window.HTMLElement;
Object.defineProperty(global, "navigator", { value: dom.window.navigator, configurable: true });
const { cleanup, fireEvent, render, screen, within } = require("@testing-library/react");

function load(file, dependencies = {}) {
  const source = fs.readFileSync(path.join(__dirname, "../src", file), "utf8");
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true },
  }).outputText;
  const exports = {};
  new Function("exports", "require", compiled)(exports, (name) => dependencies[name] ?? require(name));
  return exports;
}

const copy = load("components/landing/CopyButton.tsx", {
  "./Icons": load("components/landing/Icons.tsx"),
  "@/lib/posthog": { capturePostHog: async () => {} },
});
const release = load("lib/public-release.ts");
const { QuickStart } = load("components/landing/QuickStart.tsx", {
  "./CopyButton": copy,
  "@/lib/public-release": release,
  "next/link": { __esModule: true, default: ({ children, ...props }) => React.createElement("a", props, children) },
});

const { part, subsection, assertIndexed } = require("./quickstart-doc.cjs");

const commands = part("Platform commands");
const snippets = part("Staging snippets compared");

// The guide writes pinned values as placeholders so it holds no copyable
// command; normalize the displayed text the same way before comparing.
function normalize(text) {
  return text
    .split(release.PUBLIC_RELEASE_SOURCE_COMMIT).join("<pinned source commit>")
    .split(release.PUBLIC_RELEASE_UNIX_INSTALLER_SHA256).join("<pinned installer digest>")
    .split(release.PUBLIC_RELEASE_WINDOWS_INSTALLER_SHA256).join("<pinned installer digest>")
    .split(release.PUBLIC_RELEASE_TAG).join("<release tag>");
}

// The documented command for one platform: snippet one without the other Unix
// platform's checksum line, or snippet two for Windows.
function documented(platform) {
  const [heading, fence] = platform === "Windows"
    ? ["Snippet two: the Windows PowerShell block", "powershell"]
    : ["Snippet one: the Unix subshell (macOS and Linux)", "sh"];
  const block = subsection(snippets, heading).split(`\`\`\`${fence}\n`)[1]?.split("\n```")[0];
  assert.ok(block, `missing ${fence} block`);
  const other = platform === "macOS" ? "Linux" : "macOS";
  return block.split("\n")
    .filter((line) => !line.endsWith(`# ${other} only`))
    .map((line) => line.replace(/\s+# (?:macOS|Linux) only$/, ""))
    .join("\n");
}

function commandText(button) {
  return [...button.firstElementChild.childNodes]
    .filter((node) => node.nodeType === Node.TEXT_NODE)
    .map((node) => node.textContent)
    .join("");
}

test("platform sections match the selectable cards and their displayed commands", () => {
  const { container } = render(React.createElement(QuickStart));
  try {
    const selector = screen.getByRole("group", { name: "Choose an operating system" });
    const platforms = within(selector).getAllByRole("button");
    assert.deepEqual(platforms.map((button) => button.textContent), ["macOS", "Windows", "Linux"]);
    assert.deepEqual([...commands.matchAll(/^### (.+)$/gm)].map((match) => match[1]),
      platforms.map((button) => button.textContent));
    assert.equal(platforms[0].getAttribute("aria-pressed"), "true");

    for (const button of platforms) {
      fireEvent.click(button);
      const platform = button.textContent;
      const card = container.querySelector(".platform-install-card");
      assert.equal(container.querySelectorAll(".platform-install-card").length, 1);
      assert.equal(within(card).getByRole("heading", { level: 3 }).textContent, platform);
      assert.equal(within(card).getByText("Download, verify, install, and check both binaries").tagName, "STRONG");
      const command = within(card.querySelector(".platform-install-card__command")).getByRole("button");
      assert.equal(documented(platform), normalize(commandText(command)), `${platform} command differs from the page`);
      assert.equal(command.querySelector('[aria-hidden="true"]').textContent.trim(), platform === "Windows" ? "PS>" : "$");
      for (const architecture of within(card.querySelector(".platform-install-card__targets")).getAllByRole("link", { name: /^Download Phantom / })) {
        assert.ok(subsection(commands, platform).includes(architecture.textContent.split("archive")[0]),
          `${platform} architecture missing from guide`);
      }
    }
  } finally {
    cleanup();
  }
});

test("rendering review tracks the visible platform cards and manual checks", () => {
  const cards = part("Platform cards");
  const review = subsection(part("Review checklists"), "Rendering");
  const { container } = render(React.createElement(QuickStart));
  try {
    const selector = screen.getByRole("group", { name: "Choose an operating system" });
    const platforms = within(selector).getAllByRole("button");
    const rows = [...cards.matchAll(/^\| (macOS|Windows|Linux) \|.*$/gm)].map((match) => match[0]);
    assert.deepEqual(rows.map((row) => row.split("|")[1].trim()), platforms.map((button) => button.textContent));
    const checks = {
      macOS: ["install.sh", "shasum -a 256 -c -", "not notarized"],
      Windows: ["install.ps1", "Get-FileHash -Algorithm SHA256", "not Authenticode-signed"],
      Linux: ["install.sh", "sha256sum -c -", "session-persistent"],
    };
    for (const [index, button] of platforms.entries()) {
      fireEvent.click(button);
      const card = container.querySelector(".platform-install-card");
      const row = rows[index];
      const command = within(card.querySelector(".platform-install-card__command")).getByRole("button");
      const source = within(card).getByRole("link", { name: "View exact installer source" });
      const displayed = commandText(command);
      assert.ok(row.includes(card.querySelector(".platform-install-card__heading > span").textContent));
      for (const link of within(card.querySelector(".platform-install-card__targets")).getAllByRole("link", { name: /^Download Phantom / })) {
        assert.ok(row.includes(link.querySelector("span").textContent));
      }
      assert.ok(row.includes(command.querySelector('[aria-hidden="true"]').textContent.trim()));
      for (const fragment of checks[button.textContent]) {
        assert.ok(row.includes(fragment), `${button.textContent}: review missing ${fragment}`);
        assert.ok([source.getAttribute("href"), displayed, card.textContent].some((value) => value.includes(fragment)),
          `${button.textContent}: card missing ${fragment}`);
      }
    }
    for (const fragment of ["320px", "375px", "original line breaks and indentation", "visual", "without running it", "illustrative"]) {
      assert.ok(review.includes(fragment), `manual review missing ${fragment}`);
    }
    assertIndexed();
  } finally {
    cleanup();
  }
});

test("shared command blocks and documentation index stay in sync", () => {
  const { container } = render(React.createElement(QuickStart));
  try {
    const steps = container.querySelector(".passage-steps");
    const buttons = within(steps).getAllByRole("button");
    const shared = part("Shared numbered steps");
    assert.deepEqual(buttons.map(commandText), ["phantom --version\nphantom-mcp --version", "phantom init"]);
    for (const line of buttons.map(commandText).join("\n").split("\n")) {
      assert.ok(shared.includes(`\`${line}\``), `missing shared command: ${line}`);
    }
    for (const heading of within(steps).getAllByRole("heading", { level: 3 })) {
      const name = normalize(heading.textContent).replace("<release tag>", "`<release tag>`");
      assert.ok(shared.includes(name), `missing shared step: ${name}`);
    }
    assertIndexed();
  } finally {
    cleanup();
    dom.window.close();
  }
});
