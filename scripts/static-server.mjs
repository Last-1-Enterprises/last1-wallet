import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../ts/packages/core");
const port = Number(process.env.PORT ?? 47321);
const types = new Map([
  [".html", "text/html; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".map", "application/json"],
]);

createServer(async (request, response) => {
  try {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    const rel = decodeURIComponent(url.pathname);
    if (rel.includes("..")) {
      response.writeHead(400);
      response.end("bad path");
      return;
    }
    const file = path.join(root, rel);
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
