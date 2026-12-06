import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const coreRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../ts/packages/core");
const repoRoot = path.resolve(coreRoot, "../../..");
const port = Number(process.env.PORT ?? 47321);
const types = new Map([
  [".html", "text/html; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".mjs", "text/javascript; charset=utf-8"],
  [".map", "application/json"],
]);

// Playwright loads the core ESM graph in Chromium/WebKit. WebCrypto has no
// ML-DSA, so the harness import map points at @noble/post-quantum here.
function resolveFile(rel) {
  const relative = rel.replace(/^\/+/, "");
  if (relative.startsWith("node_modules/")) {
    return path.join(repoRoot, relative);
  }
  return path.join(coreRoot, relative);
}

createServer(async (request, response) => {
  try {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    const rel = decodeURIComponent(url.pathname);
    if (rel.includes("..")) {
      response.writeHead(400);
      response.end("bad path");
      return;
    }
    const file = resolveFile(rel);
    const body = await readFile(file);
    response.writeHead(200, {
      "content-type": types.get(path.extname(file)) ?? "application/octet-stream",
      "cache-control": "no-store",
    });
    response.end(body);
  } catch {
    response.writeHead(404);
    response.end("not found");
  }
}).listen(port, "127.0.0.1").on("error", (error) => {
  console.error(error);
  process.exit(1);
});
