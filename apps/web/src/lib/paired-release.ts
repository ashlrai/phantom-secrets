import { createHash, createPublicKey, verify } from "node:crypto";
import { fetchReleaseEvidence, pairedDownloads } from "./desktop-downloads";
import type { WorkbenchRelease } from "./workbench-release";

// Updater trust root from ashlrai/phantom@979d55c5ab17f00413e32960341a60896769a77e
// desktop/src-tauri/tauri.conf.json. Rotation requires an independent review.
const pin = Buffer.from("RWSLW8j0/1RCqmLC/8psW5KOa3C3K5+kCsP6ULB/RpXt3C9z3rjCr7Jl", "base64");
const key = createPublicKey({
  key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pin.subarray(10)]),
  type: "spki", format: "der",
});

function decode(text: string) {
  const bytes = Buffer.from(text, "base64");
  if (!bytes.length || bytes.toString("base64") !== text) throw new Error("Invalid release encoding");
  return bytes;
}

// Tauri wraps a prehashed Minisign packet. Check its signed filename and
// signature bytes. Only the manifest is fetched in full by this site.
function validPacket(name: string, encoded: string, data?: Uint8Array) {
  const lines = decode(encoded).toString("utf8").trimEnd().split("\n");
  if (lines.length !== 4 || !lines[0].startsWith("untrusted comment: ") ||
      !lines[2].startsWith("trusted comment: ")) return false;
  const packet = decode(lines[1]);
  const comment = lines[2].slice("trusted comment: ".length);
  if (packet.length !== 74 || packet[0] !== 0x45 || packet[1] !== 0x44 ||
      !packet.subarray(2, 10).equals(pin.subarray(2, 10)) ||
      !comment.endsWith("\tfile:" + name)) return false;
  const signature = packet.subarray(10);
  return verify(null, Buffer.concat([signature, Buffer.from(comment)]), key, decode(lines[3])) &&
    (!data || verify(null, createHash("blake2b512").update(data).digest(), key, signature));
}

export async function getDesktopDownloads(release: WorkbenchRelease, fetchImpl: typeof fetch = fetch) {
  if (!release?.macDownloadUrl) return null;
  try {
    // Use the exact npm-authoritative tag also used by /install.json. Never
    // select a newer, unpaired GitHub upload or substitute a bundled record.
    const tag = "v" + release.version;
    const response = await fetchImpl("https://api.github.com/repos/ashlrai/phantom/releases/tags/" + tag, {
      headers: { accept: "application/json" }, redirect: "error",
      signal: AbortSignal.timeout(4000), next: { revalidate: 300 },
    });
    if (!response.ok) return null;
    const listing = await response.json();
    if (listing?.tag_name !== tag || listing.draft !== false || listing.prerelease !== false ||
        listing.html_url !== release.releaseUrl || !Array.isArray(listing.assets)) return null;
    const prefix = "https://github.com/ashlrai/phantom/releases/download/" + tag + "/";
    const evidence = async (name: string) => {
      const matches = listing.assets.filter((asset: { name: string }) => asset?.name === name);
      const item = matches[0];
      if (matches.length !== 1 || item.state !== "uploaded" ||
          item.browser_download_url !== prefix + name || !(item.size > 0 && item.size <= 65536)) return null;
      const bytes = await fetchReleaseEvidence(prefix + name, fetchImpl);
      if (!bytes || bytes.length !== item.size ||
          item.digest !== "sha256:" + createHash("sha256").update(bytes).digest("hex")) return null;
      return Buffer.from(bytes);
    };
    const appName = "Phantom_" + release.version + "_aarch64.app.tar.gz";
    const cliName = "ashlr-phantom-" + release.version + ".tgz";
    const [bytes, manifestSignature, appSignature, cliSignature, feedBytes] = await Promise.all([
      evidence("manifest.json"), evidence("manifest.json.sig"), evidence(appName + ".sig"), evidence(cliName + ".sig"), evidence("latest.json"),
    ]);
    if (!bytes || !feedBytes || !manifestSignature || !appSignature || !cliSignature ||
        !validPacket("manifest.json", manifestSignature.toString().trim(), bytes)) return null;
    const manifest = JSON.parse(bytes.toString("utf8"));
    const feed = JSON.parse(feedBytes.toString("utf8"));
    const mac = feed?.platforms?.["darwin-aarch64"];
    if (feed?.version !== release.version || feed.phantom?.manifestText !== bytes.toString("utf8") ||
        feed.phantom.signature !== manifestSignature.toString().trim() ||
        mac?.url !== release.macDownloadUrl || mac.signature !== manifest.app.signature) return null;
    const paired = pairedDownloads(listing, manifest);
    if (!paired || !paired.cliPackage || paired.platforms.macos[0]?.url !== release.macDownloadUrl ||
        manifest.app.bytes !== paired.platforms.macos[0].size || manifest.cli.bytes !== paired.cliPackage.size ||
        manifest.cli.packageName !== "@ashlr/phantom" ||
        manifest.app.signature !== appSignature.toString().trim() ||
        manifest.cli.signature !== cliSignature.toString().trim() ||
        !validPacket(appName, manifest.app.signature) || !validPacket(cliName, manifest.cli.signature)) return null;
    const source = manifest.source?.revision;
    if (typeof source !== "string" || !/^[a-f0-9]{40}$/.test(source) || source !== listing.target_commitish ||
        source !== manifest.qualification?.attestor?.revision || source !== manifest.qualification?.audit?.revision ||
        source !== manifest.qualification?.producer?.eventSha ||
        manifest.qualification?.packageSha256 !== paired.cliPackage.sha256) return null;
    return { ...paired, source, updaterUrl: prefix + "latest.json", manifestSha256: createHash("sha256").update(bytes).digest("hex") };
  } catch {
    // No artifact recommendation on timeout, malformed evidence or key drift.
    return null;
  }
}
