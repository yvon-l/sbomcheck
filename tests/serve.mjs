// A tiny local server: the static site with the same headers as site/_headers,
// and /api/vulns answered by the real function. In the tests, the function's
// requests go to tests/fake-osv.mjs instead of the internet.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { join, extname, normalize, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { handle } from "../functions/api/vulns.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "site");
const TYPES = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8", ".json": "application/json" };

function siteHeaders() {
  const out = {};
  let inAll = false;
  for (const line of readFileSync(join(ROOT, "_headers"), "utf8").split("\n")) {
    if (!line.startsWith(" ") && line.trim()) { inAll = line.trim() === "/*"; continue; }
    if (!inAll) continue;
    const m = /^\s+([A-Za-z-]+):\s*(.*)$/.exec(line);
    if (m && m[1] !== "Strict-Transport-Security") out[m[1]] = m[2].replace("upgrade-insecure-requests", "").trim().replace(/;$/, "");
  }
  return out;
}

export async function startServer(port = 0, { fakeOsv = false, osvAsked = [] } = {}) {
  const headers = siteHeaders();
  const deps = fakeOsv ? { fetch: (await import("./fake-osv.mjs")).fakeOsv(osvAsked) } : {};
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    if (url.pathname === "/api/vulns") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = Buffer.concat(chunks);
      if (body.toString().includes("pkg:npm/ratelimited@")) { res.writeHead(429, { "content-type": "text/html" }); res.end("<h1>Error 1015</h1>"); return; }
      const hdrs = { ...req.headers };
      // Node's request carries no Origin for the server's own host, so stand in for the browser's.
      const r = await handle(new Request(`http://${req.headers.host}${req.url}`, { method: req.method, headers: hdrs, body: req.method === "POST" ? body : undefined }), deps);
      res.writeHead(r.status, Object.fromEntries(r.headers));
      res.end(await r.text());
      return;
    }
    let path = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, "");
    if (path.endsWith("/")) path += "index.html";
    const file = join(ROOT, path);
    if (!file.startsWith(ROOT)) { res.writeHead(403); res.end(); return; }
    try {
      const body = await readFile(file);
      res.writeHead(200, { "content-type": TYPES[extname(file)] || "application/octet-stream", ...headers });
      res.end(body);
    } catch {
      res.writeHead(404); res.end("not found");
    }
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${server.address().port}/` })));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { url } = await startServer(Number(process.env.PORT) || 8788, { fakeOsv: !!process.env.FAKE_OSV });
  console.log(`sbomcheck on ${url}`);
}
