// Builds the Chrome extension into browser/chrome/dist.
// The content scripts and icons are shared with the Safari extension.
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "dist");
const safari = join(here, "../../ios/Last1Wallet/Last1SafariExtension/Resources");

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
cpSync(join(here, "static"), out, { recursive: true });
for (const file of ["formlogic.js", "content.js"]) cpSync(join(safari, file), join(out, file));
mkdirSync(join(out, "images"), { recursive: true });
for (const file of ["toolbar-16.png", "toolbar-32.png", "icon-48.png", "icon-96.png", "icon-128.png"]) cpSync(join(safari, "images", file), join(out, "images", file));

await build({
  entryPoints: { background: join(here, "src/background.js"), pair: join(here, "src/pair.js"), popup: join(here, "src/popup.js") },
  outdir: out,
  bundle: true,
  format: "esm",
  target: "chrome120",
  legalComments: "eof",
  logLevel: "warning",
});
console.log(`Built ${out}`);
