// Rasterize the canonical Phantom P mark (public/favicon.svg) into app icons.
import fs from "node:fs";
import path from "node:path";
import sharp from "sharp";

const publicDirectory = path.resolve(import.meta.dirname, "../public");
const mark = fs.readFileSync(path.join(publicDirectory, "favicon.svg"));
for (const [file, size] of [["apple-touch-icon.png", 180], ["icon-192.png", 192], ["icon-512.png", 512]]) {
  await sharp(mark, { density: 384 }).resize(size, size).png({ compressionLevel: 9 }).toFile(path.join(publicDirectory, file));
}
console.log("Generated app icons from the Phantom P mark.");
