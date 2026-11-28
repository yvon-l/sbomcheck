// POST /api/vulns  {"purls": ["pkg:npm/lodash@4.17.20", ...]}
// Looks the package URLs up in OSV.dev and returns the advisories that match.
// Only the package URLs leave the browser, and only when someone asks.
// Nothing is stored or logged.
import { lookUp, MAX_PURLS } from "../_lib/osv.js";

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
};
const MAX_BODY = 512 * 1024;

export function json(status, body) {
  return new Response(JSON.stringify(body), { status, headers: HEADERS });
}

export async function handle(request, deps = {}) {
  if (request.method !== "POST") return json(405, { ok: false, error: "method" });
  const url = new URL(request.url);
  const site = request.headers.get("sec-fetch-site");
  const origin = request.headers.get("origin");
  if ((site && site !== "same-origin") || (origin && origin !== url.origin)) return json(403, { ok: false, error: "forbidden" });
  if (!/^application\/json\b/i.test(request.headers.get("content-type") || "")) return json(415, { ok: false, error: "content-type" });
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared > MAX_BODY) return json(413, { ok: false, error: "too-big" });

  let body;
  try {
    const text = await request.text();
    if (text.length > MAX_BODY) return json(413, { ok: false, error: "too-big" });
    body = JSON.parse(text);
  } catch {
    return json(400, { ok: false, error: "bad-request" });
  }
  const purls = body && Array.isArray(body.purls) ? body.purls : null;
  if (!purls || purls.length > MAX_PURLS) return json(400, { ok: false, error: "bad-request" });

  const result = await lookUp(purls, deps);
  if (result.ok) return json(200, result);
  return json(result.error === "bad-request" ? 400 : 502, result);
}

export async function onRequest(context) {
  try {
    return await handle(context.request);
  } catch {
    return json(500, { ok: false, error: "internal" });
  }
}
