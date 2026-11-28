// Turns a parsed SBOM into a first-pass review in plain words: does it carry
// the fields people expect, what licenses come with it, and what's in it.
import { componentGroup, GROUPS, GROUP_ORDER } from "./licenses.js";

// The fields most SBOM guidance agrees on. The first seven are the US NTIA's
// 2021 minimum elements; hashes and licenses are asked for by newer guidance
// such as Germany's BSI TR-03183, the closest thing yet to a CRA standard.
export const ELEMENTS = [
  { key: "author", label: "Who made the SBOM", why: "So you know who to ask when something in it is wrong.", base: true, level: "sbom" },
  { key: "timestamp", label: "When it was made", why: "An SBOM describes one build at one moment. Without a date you can't tell if it's stale.", base: true, level: "sbom" },
  { key: "supplier", label: "Supplier of each component", why: "Who wrote or ships each piece, so you know where fixes come from.", base: true, level: "component" },
  { key: "name", label: "Component name", why: "The name each piece is known by.", base: true, level: "component" },
  { key: "version", label: "Component version", why: "Without a version, nobody can tell whether a known vulnerability applies.", base: true, level: "component" },
  { key: "identifier", label: "A unique identifier", why: "A package URL (purl) or CPE, so tools can match components to vulnerability data without guessing.", base: true, level: "component" },
  { key: "dependencies", label: "How components depend on each other", why: "So you can tell what pulled a component in, and what an update would touch.", base: true, level: "sbom" },
  { key: "hash", label: "A hash of each component", why: "Proves which exact file it was. BSI TR-03183 asks for SHA-512.", base: false, level: "component" },
  { key: "license", label: "A license for each component", why: "What you're allowed to do with it. BSI TR-03183 asks for SPDX identifiers.", base: false, level: "component" },
];

const NOUN = { supplier: "supplier", name: "name", version: "version", identifier: "package URL or CPE", hash: "hash", license: "license" };
const orList = (xs) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} or ${xs[xs.length - 1]}`);
const andList = (xs) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

// What's missing, in a sentence: "some components have no supplier, and it has no date".
function gapWords(elements) {
  const parts = [];
  const comp = (status) => elements.filter((e) => e.status === status && NOUN[e.key]).map((e) => NOUN[e.key]);
  const has = (key, status) => elements.some((e) => e.key === key && e.status === status);
  if (has("author", "missing")) parts.push("it doesn't say who made it");
  if (has("author", "work")) parts.push("it names only the tool that made it");
  if (has("timestamp", "missing")) parts.push("it has no date");
  if (comp("missing").length) parts.push(`most components have no ${orList(comp("missing"))}`);
  if (comp("work").length) parts.push(`some components have no ${orList(comp("work"))}`);
  if (has("dependencies", "missing")) parts.push("it records no dependencies");
  if (has("dependencies", "work")) parts.push("some components aren't in the dependency data");
  return andList(parts) || "some fields are thin";
}

const validDate = (v) => !!v && !Number.isNaN(Date.parse(v));

// A package URL in the form the vulnerability database matches on:
// type, namespace, name and version, with qualifiers and subpath left off.
// The same rule the lookup function applies (functions/_lib/osv.js), so the
// page never sends one it would refuse.
const PURL = /^pkg:[a-z][a-z0-9.+-]{0,30}\/[A-Za-z0-9._~%!$&'()*+,;=:@\/-]{1,360}$/;

export function purlForLookup(c) {
  let p = (c.purl || "").trim();
  if (!/^pkg:[a-z][a-z0-9.+-]*\/[^\s]+$/i.test(p) || p.length > 400) return null;
  p = p.replace(/^pkg:[^/]+/, (t) => t.toLowerCase());
  p = p.split("#")[0].split("?")[0];
  const at = p.lastIndexOf("@");
  const slash = p.lastIndexOf("/");
  if ((at < 0 || at < slash) && c.version && /^[^\s/?#]{1,100}$/.test(c.version)) p = `${p}@${encodeURIComponent(c.version).replace(/%2B/g, "+")}`;
  if (p.lastIndexOf("@") < p.lastIndexOf("/")) return null; // no version, nothing to match
  return PURL.test(p) && p.length <= 400 ? p : null;
}

export function report(sbom, now = new Date()) {
  const comps = sbom.components;
  const total = comps.length;
  const share = (fn) => (total ? comps.filter(fn).length : 0);

  // Which components the dependency graph mentions at all.
  const inGraph = new Set();
  for (const [k, v] of Object.entries(sbom.dependencies)) { inGraph.add(k); for (const x of v) inGraph.add(x); }
  const graphCount = share((c) => inGraph.has(c.ref));

  const have = {
    author: sbom.authors.length ? 1 : 0,
    timestamp: validDate(sbom.created) ? 1 : 0,
    supplier: share((c) => !!c.supplier),
    name: share((c) => !!c.name),
    version: share((c) => !!c.version),
    identifier: share((c) => !!(c.purl || c.cpe)),
    dependencies: sbom.hasDependencyData ? graphCount : 0,
    hash: share((c) => c.hashes.length > 0),
    license: share((c) => componentGroup(c.licenses) !== "none"),
  };
  const elements = ELEMENTS.map((e) => {
    const of = e.level === "sbom" && e.key !== "dependencies" ? 1 : total;
    const count = have[e.key];
    const pct = of ? Math.round((count / of) * 100) : 0;
    let status = pct >= 95 ? "good" : pct >= 60 ? "work" : "missing";
    let note = e.level === "sbom" && e.key !== "dependencies" ? (count ? "Present" : "Missing") : `${count} of ${of} components`;
    if (e.key === "author" && !count && sbom.tools.length) { status = "work"; note = `Only the tool is named (${sbom.tools[0]})`; }
    if (e.key === "timestamp" && count) note = sbom.created;
    if (e.key === "dependencies" && !sbom.hasDependencyData) note = "None recorded";
    if (e.key === "hash" && count) {
      const strong = share((c) => c.hashes.some((h) => /sha-?(512|384|3-512)/i.test(h)));
      if (strong < count) note += `, ${strong} with SHA-512`;
    }
    return { ...e, count, of, pct, status, note };
  });

  // Licenses, by group.
  const byGroup = Object.fromEntries(GROUP_ORDER.map((g) => [g, []]));
  for (const c of comps) byGroup[componentGroup(c.licenses)].push(c);
  const licenses = GROUP_ORDER.map((g) => ({ group: g, ...GROUPS[g], count: byGroup[g].length, components: byGroup[g] })).filter((x) => x.count);

  // Same name and version listed more than once.
  const seen = new Map();
  for (const c of comps) { const k = `${c.group}/${c.name}@${c.version}`.toLowerCase(); seen.set(k, (seen.get(k) || 0) + 1); }
  const duplicates = [...seen.values()].filter((n) => n > 1).length;

  // The verdict: how well it covers the baseline fields.
  const base = elements.filter((e) => e.base);
  const worst = Math.min(...base.map((e) => e.pct));
  const missing = base.filter((e) => e.status === "missing");
  let verdict, label, line;
  if (!total) {
    verdict = "risk"; label = "No components in it";
    line = "The file is a valid SBOM, but it lists nothing. Ask for one generated from the actual build.";
  } else if (worst >= 95) {
    verdict = "good"; label = "Covers the basics";
    line = "Every field the guidance treats as a minimum is there for nearly every component. Check the licenses and, if you like, look up known vulnerabilities below.";
  } else if (missing.length <= 2) {
    verdict = "work"; label = "Has gaps";
    line = `Most of what's expected is there, but ${gapWords(base)}. Worth asking the supplier to fill them in.`;
  } else {
    verdict = "risk"; label = "Mostly gaps";
    line = "Several of the minimum fields are missing for most components, so this SBOM won't hold up well for vulnerability tracking. Ask for a better one.";
  }

  // BSI TR-03183 accepts CycloneDX 1.6 or later, or SPDX 3.0.1 or later.
  const v = parseFloat(sbom.specVersion) || 0;
  const formatNote = sbom.format === "CycloneDX"
    ? (v >= 1.6 ? null : `CycloneDX ${sbom.specVersion || "(no version)"}. BSI TR-03183 asks for 1.6 or later.`)
    : `SPDX ${sbom.specVersion || ""}. BSI TR-03183 asks for SPDX 3.0.1 or later; this page reads SPDX 2.`;

  const age = validDate(sbom.created) ? Math.floor((now - new Date(sbom.created)) / 86400000) : null;

  return {
    name: sbom.name,
    format: `${sbom.format} ${sbom.specVersion}`.trim(),
    encoding: sbom.encoding,
    created: sbom.created,
    age,
    authors: sbom.authors,
    tools: sbom.tools,
    total,
    duplicates,
    elements,
    licenses,
    verdict, label, line,
    formatNote,
    components: comps.map((c) => ({ ...c, licenseGroup: componentGroup(c.licenses), lookup: purlForLookup(c) })),
  };
}

// Plain text for a ticket or a review doc.
export function reportText(r) {
  const lines = [`sbomcheck: ${r.name || "SBOM"} (${r.format}, ${r.total} components)`, `${r.label}. ${r.line}`, ""];
  lines.push("Fields:");
  for (const e of r.elements) lines.push(`  ${e.label}: ${e.note}`);
  lines.push("", "Licenses:");
  for (const g of r.licenses) lines.push(`  ${g.label}: ${g.count}`);
  if (r.vulns) {
    lines.push("", `Known vulnerabilities (OSV.dev, ${r.vulns.checkedAt}): ${r.vulns.affected} of ${r.vulns.checked} components affected`);
    for (const c of r.vulns.list) lines.push(`  ${c.name}@${c.version}: ${c.ids.join(", ")}`);
  }
  lines.push("", "A first look, not legal advice or a full audit.");
  return lines.join("\n");
}
