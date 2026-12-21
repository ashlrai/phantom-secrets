import { getWorkbenchRelease } from "@/lib/workbench-release";
import { getDesktopDownloads } from "@/lib/paired-release";

export const revalidate = 300;

// A plan for a human-supervised session. No request parameters, local state or effects.
export async function GET() {
  const release = await getWorkbenchRelease();
  const downloads = await getDesktopDownloads(release);
  const app = downloads?.platforms.macos[0];
  const paired = downloads && release && downloads.version === release.version &&
    app?.url === release.macDownloadUrl && downloads.cliPackage ? {
      version: release.version,
      source: downloads.source,
      releaseUrl: release.releaseUrl,
      registryUrl: release.registryUrl,
      updater: downloads.updaterUrl,
      manifest: downloads.manifestUrl,
      manifestSignature: downloads.manifestSignatureUrl,
      manifestSha256: downloads.manifestSha256,
      desktop: { url: app.url, bytes: app.size, sha256: app.sha256, signature: downloads.appSignatureUrl },
      cli: { url: downloads.cliPackage.url, bytes: downloads.cliPackage.size, sha256: downloads.cliPackage.sha256, signature: downloads.cliSignatureUrl },
    } : null;
  return Response.json({
    schemaVersion: 1,
    product: "phantom-workbench",
    mode: "plan-only",
    status: paired ? "review-required" : "stop",
    paired,
    targets: {
      desktop: ["darwin-arm64"],
      cliAndBrowser: ["darwin", "linux", "win32"],
      unknown: "stop",
    },
    prerequisites: ["Node.js >=22.15.0", "npm", "Git"],
    guides: {
      discovery: "https://phm.dev/install.json",
      agent: "https://phm.dev/docs/workbench-agents/markdown",
      owner: "https://phm.dev/docs/workbench-autonomy",
      desktop: "https://github.com/ashlrai/phantom/blob/master/desktop/README.md",
      cli: "https://github.com/ashlrai/phantom/blob/master/docs/AGENT-MCP-CLI.md",
    },
    steps: [
      "Stop unless schemaVersion is 1, status is review-required and paired is complete. No authority is granted. Never request secrets, read credentials, run downloaded scripts, grant access or spend.",
      "Inspect native OS and architecture on the target with permission. Account for Rosetta. Check Node, npm, Git, existing phm version and managed app state. Browser hints do not establish support.",
      "Offer managed Desktop only on Apple silicon macOS. Intel macOS, Windows and Linux use the CLI and local browser workbench. Confirm native runtime compatibility for that CPU. Stop for mobile, unknown or unsupported systems and architectures.",
      "Recheck /install.json latest, npm @ashlr/phantom and the exact stable ashlrai/phantom GitHub tag, signed updater metadata and source. Stop on any drift or missing evidence. Never substitute floating versions, drafts or source builds.",
      "Explain files, verification, destination, effects and recovery. Wait for explicit human approval before downloading artifacts. Do not proceed if denied or uncertain.",
      "Use an independent trusted Phantom updater key to verify the manifest and detached signatures over the actual artifact bytes. Match repository, version, source, platform, filenames, lengths and SHA-256. Check npm integrity and exact tarball equality with the signed CLI. Stop on invalid or unavailable checks.",
      "Present the verified version-pinned CLI command for separate human approval. Use the official managed Desktop guide with the matching CLI. On a clean Apple silicon Mac the owner engages Stop, approves and inspects phm desktop install (stages files) and decides separately about applying. Existing installations use upgrade or recovery. Never bypass OS security or release checks.",
      "After the human installs, compare phm --version with paired.version and inspect phm docs --agent --json. Check managed app identity and ask the owner to confirm launch. Report limitations separately. Leave sign-in, device approval, grants, server startup and fleet activation to the owner.",
    ],
  }, { headers: { "cache-control": "public, max-age=60, s-maxage=300, must-revalidate" } });
}
