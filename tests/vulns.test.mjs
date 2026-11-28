import { test } from "node:test";
import assert from "node:assert/strict";
import { handle } from "../functions/api/vulns.js";
import { validPurl } from "../functions/_lib/osv.js";
import { fakeOsv } from "./fake-osv.mjs";

const URL_ = "https://sbomcheck.kimberly-wood.com/api/vulns";
const post = (body, headers = {}, method = "POST") => new Request(URL_, {
  method,
  headers: { "content-type": "application/json", origin: "https://sbomcheck.kimberly-wood.com", "sec-fetch-site": "same-origin", ...headers },
  body: method === "POST" ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
});

test("matches come back with plain, checked details, and withdrawn ones are dropped", async () => {
  const asked = [];
  const res = await handle(post({ purls: ["pkg:npm/lodash@4.17.20", "pkg:npm/express@4.21.2"] }), { fetch: fakeOsv(asked) });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const d = await res.json();
  assert.deepEqual(d.results[0].ids, ["GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9"]);
  assert.deepEqual(d.results[1].ids, []);
  const v = d.vulns["GHSA-35jh-r3h4-6jhm"];
  assert.equal(v.severity, "High");
  assert.deepEqual(v.aliases, ["CVE-2021-23337"]);
  assert.deepEqual(v.fixed, { lodash: ["4.17.21"] });
  assert.equal(d.vulns["GHSA-29mw-wpgm-hmr9"].severity, "Medium");
  assert.ok(!("GHSA-gone-gone-gone" in d.vulns));
  assert.ok(asked.every((a) => a.url.startsWith("https://api.osv.dev/v1/")), "only ever OSV");
  assert.ok(asked.every((a) => a.init.redirect === "manual"), "never follows a redirect (Cloudflare accepts only follow or manual)");
});

test("a hostile advisory is cut down to plain text and checked fields", async () => {
  const d = await (await handle(post({ purls: ["pkg:npm/evil@1.0.0"] }), { fetch: fakeOsv() })).json();
  assert.deepEqual(d.results[0].ids, ["OSV-HOSTILE-1"], "ids that aren't ids are dropped");
  const v = d.vulns["OSV-HOSTILE-1"];
  assert.ok(!/[\u0000‮]/.test(v.summary), "control and direction characters are removed");
  assert.equal(v.severity, null);
  assert.deepEqual(v.aliases, ["CVE-2099-0001"]);
  assert.deepEqual(v.fixed, { evil: ["2.0.0"] });
});

test("details stop at the request budget, and say how many were left out", async () => {
  const asked = [];
  const d = await (await handle(post({ purls: ["pkg:npm/many@1.0.0"] }), { fetch: fakeOsv(asked, { many: 60 }) })).json();
  assert.equal(d.results[0].ids.length, 60);
  assert.equal(Object.keys(d.vulns).length, 40);
  assert.equal(d.withoutDetails, 20);
  assert.ok(asked.length <= 41, `${asked.length} outbound requests`);
});

test("details are shared out across components, not spent on the first one", async () => {
  const d = await (await handle(post({ purls: ["pkg:npm/many@1.0.0", "pkg:npm/lodash@4.17.20"] }), { fetch: fakeOsv([], { many: 60 }) })).json();
  assert.ok(d.vulns["GHSA-35jh-r3h4-6jhm"] && d.vulns["GHSA-29mw-wpgm-hmr9"], "lodash gets its details even after a component with 60");
});

test("refusals: method, origin, content type, size, bad package URLs", async () => {
  const f = fakeOsv();
  assert.equal((await handle(post(null, {}, "GET"), { fetch: f })).status, 405);
  assert.equal((await handle(post({ purls: ["pkg:npm/a@1"] }, { "sec-fetch-site": "cross-site" }), { fetch: f })).status, 403);
  assert.equal((await handle(post({ purls: ["pkg:npm/a@1"] }, { origin: "https://evil.example" }), { fetch: f })).status, 403);
  assert.equal((await handle(post({ purls: ["pkg:npm/a@1"] }, { "content-type": "text/plain" }), { fetch: f })).status, 415);
  assert.equal((await handle(post("{not json"), { fetch: f })).status, 400);
  assert.equal((await handle(post({ purls: "pkg:npm/a@1" }), { fetch: f })).status, 400);
  assert.equal((await handle(post({ purls: [] }), { fetch: f })).status, 400);
  assert.equal((await handle(post({ purls: Array.from({ length: 1001 }, (_, i) => `pkg:npm/p${i}@1`) }), { fetch: f })).status, 400);
  assert.equal((await handle(post("x".repeat(600 * 1024)), { fetch: f })).status, 413);
  for (const bad of ["javascript:alert(1)", "pkg:npm/lodash", "pkg:npm/a b@1", "pkg:NPM/a@1", "https://evil.example/@1", `pkg:npm/${"a".repeat(400)}@1`, 42, null]) {
    const asked = [];
    const res = await handle(post({ purls: [bad] }), { fetch: fakeOsv(asked) });
    assert.equal(res.status, 400, String(bad));
    assert.equal(asked.length, 0, `${bad}: nothing sent to OSV`);
  }
});

test("when OSV is down the answer is a fixed word, nothing more", async () => {
  const res = await handle(post({ purls: ["pkg:npm/lodash@4.17.20"] }), { fetch: fakeOsv([], { down: true }) });
  assert.equal(res.status, 502);
  assert.deepEqual(await res.json(), { ok: false, error: "unavailable" });
});

test("a redirect from OSV is a failure, never followed", async () => {
  const asked = [];
  const redirecting = async (url, init) => { asked.push(url); return new Response(null, { status: 302, headers: { location: "https://evil.example/" } }); };
  const res = await handle(post({ purls: ["pkg:npm/lodash@4.17.20"] }), { fetch: redirecting });
  assert.equal(res.status, 502);
  assert.deepEqual(asked, ["https://api.osv.dev/v1/querybatch"]);
});

test("valid package URLs", () => {
  for (const p of ["pkg:npm/lodash@4.17.20", "pkg:npm/%40scope/name@1.0.0", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:pypi/requests@2.31.0", "pkg:golang/github.com/gin-gonic/gin@v1.9.1", "pkg:deb/debian/openssl@3.0.11-1~deb12u2"]) assert.ok(validPurl(p), p);
});
