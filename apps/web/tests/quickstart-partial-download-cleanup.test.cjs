const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { JSDOM } = require("jsdom");
const React = require("react");
const ts = require("typescript");

const dom = new JSDOM("<!doctype html><html><body></body></html>");
global.window = dom.window;
global.document = dom.window.document;
const { cleanup, fireEvent, render, within } = require("@testing-library/react");

function load(file, dependencies = {}) {
  const source = fs.readFileSync(path.join(__dirname, "../src", file), "utf8");
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true },
  });
  const exports = {};
  new Function("exports", "require", outputText)(exports, (name) => dependencies[name] ?? require(name));
  return exports;
}

const { QuickStart } = load("components/landing/QuickStart.tsx", {
  "./CopyButton": load("components/landing/CopyButton.tsx", {
    "./Icons": load("components/landing/Icons.tsx"),
    "@/lib/posthog": { capturePostHog: async () => {} },
  }),
  "@/lib/public-release": load("lib/public-release.ts"),
  "next/link": { __esModule: true, default: ({ children, ...props }) => React.createElement("a", props, children) },
});

test.afterEach(cleanup);
test.after(() => dom.window.close());

for (const platform of ["macOS", "Linux"]) {
  test(`${platform} displayed install command cleans up a partial download in a path with spaces`, (t) => {
    const { container } = render(React.createElement(QuickStart));
    const page = within(container);
    fireEvent.click(page.getByRole("button", { name: platform }));
    const card = within(page.getByRole("article"));
    assert.equal(card.getByRole("heading", { level: 3 }).textContent, platform);
    const copyButton = card.getByRole("button", { name: /^Copy command: / });
    const command = copyButton.firstElementChild.lastChild.textContent;

    const root = fs.mkdtempSync(path.join(os.tmpdir(), "quickstart-download-"));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const temp = path.join(root, "temporary files");
    const bin = path.join(root, "bin");
    const home = path.join(root, "home");
    const receipt = path.join(root, "partial-download-path");
    for (const dir of [temp, bin, home]) fs.mkdirSync(dir);
    // The shell can use the real staging and cleanup tools, but only the local curl stub.
    for (const tool of ["mktemp", "rm", "rmdir"]) {
      const executable = ["/usr/bin", "/bin"].map((dir) => path.join(dir, tool)).find(fs.existsSync);
      assert.ok(executable, `${tool} is required to run the Unix snippet`);
      fs.symlinkSync(executable, path.join(bin, tool));
    }
    fs.writeFileSync(path.join(bin, "curl"), String.raw`#!/bin/bash
set -eu
while [ "$#" -gt 0 ] && [ "$1" != --output ]; do shift; done
[ "$#" -eq 3 ]
printf 'incomplete download\n' > "$2"
printf '%s\n' "$2" > "$RECEIPT"
exit 23
`, { mode: 0o755 });

    const result = spawnSync("/bin/bash", ["-c", command], {
      cwd: root,
      env: { HOME: home, PATH: bin, TMPDIR: temp, RECEIPT: receipt },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 23, result.stderr);
    const downloaded = fs.readFileSync(receipt, "utf8").trimEnd();
    const stage = path.dirname(downloaded);
    assert.equal(path.basename(downloaded), "install.sh");
    assert.equal(path.dirname(stage), temp);
    assert.match(path.basename(stage), /^phantom-install\.[A-Za-z0-9]{6}$/);
    assert.deepEqual(fs.readdirSync(temp), [], "cleanup removes the partial installer and its staging directory");
  });
}
