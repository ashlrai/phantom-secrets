import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

function exactChallenge(command) {
  return new RegExp(`attached .*typed \`${command.toUpperCase()} <plan-digest> <nonce>\` challenge`);
}

const references = [
  {
    file: "README.md",
    commandEntry: (command) => new RegExp("^\\| `phantom " + command + "` [^\\n]+", "m"),
    consent: () => /attached trusted terminal.*exact typed challenge/,
  },
  {
    file: "docs/llms-full.txt",
    commandEntry: (command) => new RegExp("^- `phantom " + command + " [^\\n]+", "m"),
    consent: exactChallenge,
  },
  {
    file: "apps/web/public/llms-full.txt",
    commandEntry: (command) => new RegExp(`^### phantom ${command}\\n[^\\n]+`, "m"),
    consent: exactChallenge,
  },
];

for (const { file, commandEntry, consent } of references) {
  test(`${file} documents terminal consent at each deployment command`, () => {
    const docs = readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
    for (const command of ["sync", "pull"]) {
      const entry = docs.match(commandEntry(command))?.[0];
      assert.ok(entry, `missing phantom ${command} entry`);
      assert.match(entry, consent(command), `missing consent for phantom ${command}`);
    }
  });
}
