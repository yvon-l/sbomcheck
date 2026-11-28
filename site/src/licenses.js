// Sorts licenses into a few groups that matter when you ship software.
// It reads SPDX identifiers and expressions ("MIT OR Apache-2.0"), and the
// common free-text names older tools write ("The Apache Software License").
// This is a first look, not legal advice; the page says so.

export const GROUPS = {
  permissive: { label: "Permissive", why: "Use, change and ship it, usually with a notice. MIT, BSD, Apache and the like." },
  weak: { label: "Weak copyleft", why: "Changes to these files must be shared, but your own code can stay closed. LGPL, MPL, EPL." },
  strong: { label: "Strong copyleft", why: "If you distribute software that includes it, the whole work may need to be under the same license. GPL." },
  network: { label: "Network copyleft", why: "Like strong copyleft, but it can also apply when people only use the software over a network. AGPL." },
  restricted: { label: "Restricted", why: "Not open source: limits on commercial use, competing services or field of use. Read the terms." },
  unknown: { label: "Unrecognised", why: "A license this page doesn't recognise, or a custom one (LicenseRef). Someone has to read it." },
  none: { label: "No license given", why: "The SBOM doesn't say. Without a license you have no permission to use it, so find out." },
};
export const GROUP_ORDER = ["network", "strong", "restricted", "unknown", "none", "weak", "permissive"];
const RANK = { permissive: 0, weak: 1, strong: 2, network: 3, restricted: 4 };

const PERMISSIVE = new Set(["MIT", "MIT-0", "MIT-CMU", "MIT-Modern-Variant", "X11", "ISC", "0BSD", "BSD-1-Clause", "BSD-2-Clause", "BSD-2-Clause-Patent", "BSD-3-Clause", "BSD-3-Clause-Clear", "BSD-4-Clause", "Apache-1.1", "Apache-2.0", "Zlib", "zlib-acknowledgement", "Unlicense", "CC0-1.0", "BSL-1.0", "PSF-2.0", "Python-2.0", "Python-2.0.1", "PostgreSQL", "curl", "NCSA", "WTFPL", "Artistic-2.0", "BlueOak-1.0.0", "UPL-1.0", "Unicode-DFS-2015", "Unicode-DFS-2016", "Unicode-3.0", "OpenSSL", "SSLeay-standalone", "CC-BY-3.0", "CC-BY-4.0", "Beerware", "AFL-2.1", "AFL-3.0", "ICU", "HPND", "Libpng", "libpng-2.0", "W3C", "W3C-20150513", "OFL-1.1", "Ruby", "PHP-3.01", "MS-PL", "Vim", "bzip2-1.0.6", "FSFAP", "FSFUL", "FSFULLR", "ImageMagick", "Info-ZIP", "MirOS", "NTP", "TCL", "Xnet", "ZPL-2.1", "EFL-2.0", "ECL-2.0", "Apache-1.0", "BSD-Source-Code", "Sendmail", "OLDAP-2.8", "CNRI-Python", "Unicode-TOU", "PDDL-1.0", "ODC-By-1.0"]);
const WEAK = /^(LGPL-(2\.0|2\.1|3\.0)(-only|-or-later|\+)?|MPL-(1\.0|1\.1|2\.0)(-no-copyleft-exception)?|EPL-(1\.0|2\.0)|CDDL-(1\.0|1\.1)|CPL-1\.0|Ms-RL|IPL-1\.0|APSL-2\.0|SPL-1\.0|CECILL-C|LGPLLR|ODbL-1\.0|ErlPL-1\.1|Nokia|RPSL-1\.0|MS-RL|CC-BY-SA-(3\.0|4\.0)|CDLA-Sharing-1\.0)$/;
const STRONG = /^(GPL-(1\.0|2\.0|3\.0)(-only|-or-later|\+)?|GPL-2\.0-with-.*|GPL-3\.0-with-.*|EUPL-(1\.0|1\.1|1\.2)|OSL-(1\.0|2\.0|2\.1|3\.0)|Sleepycat|QPL-1\.0|CECILL-2\.1|CECILL-2\.0|RPL-1\.5|AFL-1\.1|Artistic-1\.0)$/;
const NETWORK = /^(AGPL-(1\.0|3\.0)(-only|-or-later|\+)?)$/;
const RESTRICTED = /^(SSPL-1\.0|BUSL-1\.1|Elastic-2\.0|PolyForm-.*|CC-BY-NC.*|CC-BY-ND.*|Commons-Clause|JSON|Confluent-Community-1\.0|Hippocratic-.*)$/;
// Exceptions that weaken a copyleft license for code that only links to it.
const WEAKENING = /^(Classpath-exception-2\.0|GCC-exception-.*|LLVM-exception|Autoconf-exception-.*|Bison-exception-.*|Libtool-exception|OpenJDK-assembly-exception-1\.0|Universal-FOSS-exception-1\.0|Font-exception-2\.0|eCos-exception-2\.0|FLTK-exception|WxWindows-exception-3\.1|GPL-CC-1\.0)$/;

export function groupOfId(id) {
  if (!id) return "none";
  if (/^(NOASSERTION|NONE)$/i.test(id)) return "none";
  if (PERMISSIVE.has(id)) return "permissive";
  if (NETWORK.test(id)) return "network";
  if (STRONG.test(id)) return "strong";
  if (WEAK.test(id)) return "weak";
  if (RESTRICTED.test(id)) return "restricted";
  // Case-insensitive second look, since tools aren't always careful.
  for (const p of PERMISSIVE) if (p.toLowerCase() === id.toLowerCase()) return "permissive";
  return null;
}

// Free-text license names, as older tools and Maven POMs write them.
export function groupOfName(name) {
  const n = name.toLowerCase();
  if (/affero/.test(n)) return "network";
  if (/lesser general public|library general public|\blgpl/.test(n)) return "weak";
  if (/general public license|\bgpl\b|\bgplv?\d/.test(n)) return "strong";
  if (/mozilla|\bmpl\b|eclipse public|\bepl\b|cddl|common development and distribution/.test(n)) return "weak";
  if (/server side public|business source|elastic license|non-?commercial|polyform|commons clause/.test(n)) return "restricted";
  if (/apache|\bmit\b|\bbsd\b|\bisc\b|zlib|unlicense|public domain|\bcc0\b|boost software|python software|postgresql|wtfpl|0bsd/.test(n)) return "permissive";
  return "unknown";
}

// A tiny parser for SPDX license expressions: ids, AND, OR, WITH, brackets.
function tokens(expr) {
  return expr.replace(/\(/g, " ( ").replace(/\)/g, " ) ").split(/\s+/).filter(Boolean);
}

function parseExpr(list) {
  let i = 0;
  const peek = () => list[i];
  function primary() {
    const t = list[i++];
    if (t === "(") { const e = or(); if (list[i] === ")") i++; return e; }
    if (t == null) return { id: "" };
    let node = { id: t };
    if (/^with$/i.test(peek() || "")) { i++; node = { with: node, exception: list[i++] || "" }; }
    return node;
  }
  function and() { let l = primary(); while (/^and$/i.test(peek() || "")) { i++; l = { and: [l, primary()] }; } return l; }
  function or() { let l = and(); while (/^or$/i.test(peek() || "")) { i++; l = { or: [l, and()] }; } return l; }
  return or();
}

function groupOfNode(node) {
  if (node.or) {
    const g = node.or.map(groupOfNode);
    const known = g.filter((x) => x in RANK);
    if (!known.length) return g.includes("unknown") ? "unknown" : "none";
    return known.sort((a, b) => RANK[a] - RANK[b])[0]; // you may pick the easiest one
  }
  if (node.and) {
    const g = node.and.map(groupOfNode);
    if (g.includes("unknown")) return "unknown";
    const known = g.filter((x) => x in RANK);
    return known.length ? known.sort((a, b) => RANK[b] - RANK[a])[0] : "none";
  }
  if (node.with) {
    const base = groupOfNode(node.with);
    if ((base === "strong" || base === "weak") && WEAKENING.test(node.exception)) return "weak";
    return base;
  }
  const id = node.id;
  if (!id) return "none";
  if (/^(LicenseRef|DocumentRef)-/i.test(id)) return "unknown";
  return groupOfId(id) || "unknown";
}

// Whether a string reads as an SPDX expression: ids joined by AND, OR and
// WITH, with brackets. "MIT License" is two words with no operator, so it isn't.
export function isExpression(v) {
  const list = tokens(v);
  if (!list.length) return false;
  let wantOperand = true;
  let depth = 0;
  for (const t of list) {
    if (t === "(") { if (!wantOperand) return false; depth++; continue; }
    if (t === ")") { if (wantOperand || --depth < 0) return false; continue; }
    if (/^(and|or|with)$/i.test(t)) { if (wantOperand) return false; wantOperand = true; continue; }
    if (!wantOperand || !/^[A-Za-z0-9][A-Za-z0-9.+\-:]*$/.test(t)) return false;
    wantOperand = false;
  }
  return !wantOperand && depth === 0;
}

// One license string (an SPDX id or expression, or a free-text name) to a group.
export function groupOf(value) {
  const v = (value || "").trim();
  if (!v || /^(NOASSERTION|NONE)$/i.test(v)) return "none";
  if (isExpression(v)) {
    const g = groupOfNode(parseExpr(tokens(v)));
    // A single word that isn't a known id may still be a name ("BSD", "GPL").
    return g === "unknown" && !/\s/.test(v) && !/^(LicenseRef|DocumentRef)-/i.test(v) ? groupOfName(v) : g;
  }
  return groupOfName(v);
}

function combineAnd(groups) {
  if (groups.includes("unknown")) return "unknown";
  const known = groups.filter((x) => x in RANK);
  return known.length ? known.sort((a, b) => RANK[b] - RANK[a])[0] : "none";
}

// A component's licenses. SPDX may give a concluded and a declared license,
// and CycloneDX may list several; all of them are taken to apply.
export function componentGroup(licenses) {
  const list = (licenses || []).filter((l) => l && !/^(NOASSERTION|NONE)$/i.test(l));
  if (!list.length) return "none";
  return combineAnd(list.map(groupOf));
}
