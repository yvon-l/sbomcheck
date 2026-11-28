// A stand-in for api.osv.dev, so tests never touch the network.
const ADVISORIES = {
  "GHSA-35jh-r3h4-6jhm": {
    id: "GHSA-35jh-r3h4-6jhm", summary: "Command Injection in lodash", aliases: ["CVE-2021-23337"],
    database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
  },
  "GHSA-29mw-wpgm-hmr9": {
    id: "GHSA-29mw-wpgm-hmr9", summary: "Regular Expression Denial of Service (ReDoS) in lodash", aliases: ["CVE-2020-28500"],
    database_specific: { severity: "MODERATE" },
    affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "4.0.0" }, { fixed: "4.17.21" }] }] }],
  },
  "OSV-HOSTILE-1": {
    id: "OSV-HOSTILE-1", summary: "<img src=x onerror=window.__pwned=1>‮evil\u0000", aliases: ["javascript:alert(1)", "CVE-2099-0001"],
    database_specific: { severity: "<b>BAD</b>" },
    affected: [{ package: { name: "evil" }, ranges: [{ events: [{ fixed: "1.0\"><script>" }, { fixed: "2.0.0" }] }] }],
  },
  "GHSA-gone-gone-gone": { id: "GHSA-gone-gone-gone", summary: "Withdrawn", withdrawn: "2026-01-01T00:00:00Z" },
};
const MATCHES = {
  "pkg:npm/lodash@4.17.20": ["GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9", "GHSA-gone-gone-gone"],
  "pkg:npm/evil@1.0.0": ["OSV-HOSTILE-1", "<script>", "../../etc/passwd"],
};

export function fakeOsv(asked = [], { down = false, many = 0 } = {}) {
  return async (url, init = {}) => {
    asked.push({ url, init });
    if (!url.startsWith("https://api.osv.dev/")) throw new Error(`unexpected host: ${url}`);
    if (down) return new Response("unavailable", { status: 503 });
    const u = new URL(url);
    if (u.pathname === "/v1/querybatch") {
      const { queries } = JSON.parse(init.body);
      return Response.json({ results: queries.map((q) => {
        if (many && q.package.purl === "pkg:npm/many@1.0.0") return { vulns: Array.from({ length: many }, (_, i) => ({ id: `GHSA-many-${String(i).padStart(4, "0")}` })) };
        const ids = MATCHES[q.package.purl];
        return ids ? { vulns: ids.map((id) => ({ id, modified: "2026-01-01T00:00:00Z" })) } : {};
      }) });
    }
    const m = /^\/v1\/vulns\/(.+)$/.exec(u.pathname);
    if (m) {
      const id = decodeURIComponent(m[1]);
      if (ADVISORIES[id]) return Response.json(ADVISORIES[id]);
      if (id.startsWith("GHSA-many-")) return Response.json({ id, summary: "Bulk advisory" });
      return new Response("not found", { status: 404 });
    }
    return new Response("not found", { status: 404 });
  };
}
