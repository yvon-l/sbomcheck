// Reads an SBOM into one plain shape, whatever format it came in.
// Everything here runs in the browser. Nothing in the file is ever run,
// fetched or put into the page as markup.
//
// The shape:
//   { format, specVersion, encoding, name, created, authors[], tools[],
//     root, components[], dependencies: { ref: [ref, ...] }, hasDependencyData, warnings[] }
// and each component:
//   { ref, name, version, type, supplier, purl, cpe, licenses[], hashes[], scope }

export const MAX_BYTES = 50 * 1024 * 1024;
export const MAX_COMPONENTS = 100000;

const s = (v, max = 2000) => (typeof v === "string" ? v.trim().slice(0, max) : typeof v === "number" ? String(v) : "");
const arr = (v) => (Array.isArray(v) ? v : v == null ? [] : [v]);
const NOASSERT = /^(NOASSERTION|NONE)$/i;
const clean = (v, max) => { const t = s(v, max); return NOASSERT.test(t) ? "" : t; };

export class SbomError extends Error {}

// Which kind of file this is, from its first bytes.
export function sniff(text) {
  const head = text.slice(0, 4000).replace(/^﻿/, "").trimStart();
  if (head.startsWith("{")) {
    if (/"bomFormat"\s*:\s*"CycloneDX"/.test(head) || /"bomFormat"\s*:\s*"CycloneDX"/.test(text.slice(0, 200000))) return "cyclonedx-json";
    if (/"spdxVersion"\s*:/.test(text.slice(0, 200000))) return "spdx-json";
    if (/"@context"\s*:\s*"https:\/\/spdx\.org\/rdf\/3/.test(head)) return "spdx3";
    return "json-unknown";
  }
  if (head.startsWith("<")) {
    if (/cyclonedx\.org\/schema\/bom/.test(head)) return "cyclonedx-xml";
    if (/spdx/i.test(head)) return "spdx-xml";
    return "xml-unknown";
  }
  if (/^SPDXVersion:\s*SPDX-/m.test(head)) return "spdx-tv";
  return "unknown";
}

export function parseSbom(text, { xml } = {}) {
  if (typeof text !== "string") throw new SbomError("not-text");
  if (text.length > MAX_BYTES) throw new SbomError("too-big");
  const kind = sniff(text);
  let out;
  switch (kind) {
    case "cyclonedx-json": out = fromCycloneDX(json(text), "JSON"); break;
    case "cyclonedx-xml": out = fromCycloneDX(cdxXmlToObject(xmlDoc(text, xml)), "XML"); break;
    case "spdx-json": out = fromSpdxJson(json(text)); break;
    case "spdx-tv": out = fromSpdxTagValue(text); break;
    case "spdx3": throw new SbomError("spdx3");
    case "spdx-xml": throw new SbomError("spdx-xml");
    default: throw new SbomError("unknown-format");
  }
  if (out.components.length > MAX_COMPONENTS) throw new SbomError("too-many");
  return out;
}

function json(text) {
  try { return JSON.parse(text.replace(/^﻿/, "")); } catch { throw new SbomError("bad-json"); }
}

// ---------- CycloneDX ----------

function cdxLicenses(list) {
  const out = [];
  for (const l of arr(list)) {
    if (!l || typeof l !== "object") continue;
    if (l.expression) out.push(s(l.expression, 500));
    else if (l.license) {
      const v = s(l.license.id, 200) || s(l.license.name, 200);
      if (v) out.push(v);
    }
  }
  return out.filter(Boolean);
}

function cdxComponent(c, seen, out, depth = 0) {
  if (!c || typeof c !== "object" || depth > 50) return;
  const ref = s(c["bom-ref"], 500) || `${s(c.name, 300)}@${s(c.version, 200)}#${out.length}`;
  const supplier = s(c.supplier?.name, 300) || s(c.manufacturer?.name, 300) || s(c.publisher, 300) || s(c.author, 300) || s(arr(c.authors)[0]?.name, 300);
  out.push({
    ref,
    name: s(c.name, 300),
    group: s(c.group, 300),
    version: s(c.version, 200),
    type: s(c.type, 40),
    supplier,
    purl: s(c.purl, 1000),
    cpe: s(c.cpe, 500),
    licenses: cdxLicenses(c.licenses),
    hashes: arr(c.hashes).map((h) => s(h?.alg, 40)).filter(Boolean),
    scope: s(c.scope, 20),
  });
  for (const child of arr(c.components)) cdxComponent(child, seen, out, depth + 1);
}

function fromCycloneDX(bom, encoding) {
  if (!bom || typeof bom !== "object") throw new SbomError("bad-structure");
  const meta = bom.metadata || {};
  const tools = [];
  const t = meta.tools;
  if (Array.isArray(t)) for (const x of t) tools.push([s(x?.vendor, 100), s(x?.name, 200), s(x?.version, 60)].filter(Boolean).join(" "));
  else if (t && typeof t === "object") for (const x of [...arr(t.components), ...arr(t.services)]) tools.push([s(x?.group || x?.publisher, 100), s(x?.name, 200), s(x?.version, 60)].filter(Boolean).join(" "));
  const authors = [
    ...arr(meta.authors).map((a) => s(a?.name, 200) || s(a?.email, 200)),
    s(meta.manufacture?.name, 200), s(meta.manufacturer?.name, 200), s(meta.supplier?.name, 200),
  ].filter(Boolean);

  const components = [];
  for (const c of arr(bom.components)) cdxComponent(c, null, components);
  let root = null;
  if (meta.component && typeof meta.component === "object") {
    const holder = [];
    cdxComponent({ ...meta.component, components: [] }, null, holder);
    root = holder[0];
  }
  const dependencies = Object.create(null);
  for (const d of arr(bom.dependencies)) {
    const ref = s(d?.ref, 500);
    if (!ref) continue;
    dependencies[ref] = arr(d.dependsOn).map((x) => s(typeof x === "object" ? x?.ref : x, 500)).filter(Boolean);
  }
  return {
    format: "CycloneDX",
    specVersion: s(bom.specVersion, 10),
    encoding,
    name: root ? [root.group, root.name].filter(Boolean).join("/") + (root.version ? ` ${root.version}` : "") : "",
    created: s(meta.timestamp, 40),
    authors,
    tools: tools.filter(Boolean),
    root,
    components,
    dependencies,
    hasDependencyData: Object.keys(dependencies).length > 0,
    warnings: [],
  };
}

// CycloneDX XML, turned into the same object the JSON form gives.
function xmlDoc(text, xml) {
  // A DOCTYPE in an SBOM is never needed, and entities in it can be used to
  // blow up memory, so refuse it before parsing.
  if (/<!DOCTYPE|<!ENTITY/i.test(text)) throw new SbomError("xml-doctype");
  if (!xml) throw new SbomError("no-xml");
  let doc;
  try { doc = xml(text); } catch { throw new SbomError("bad-xml"); }
  if (!doc || !doc.documentElement || doc.getElementsByTagName("parsererror").length) throw new SbomError("bad-xml");
  return doc;
}

const kids = (el, name) => Array.from(el?.childNodes || []).filter((n) => n.nodeType === 1 && (!name || n.localName === name));
const kid = (el, name) => kids(el, name)[0];
const text = (el, name) => { const k = name ? kid(el, name) : el; return k ? (k.textContent || "").trim() : ""; };

function xmlComponent(el) {
  const o = {
    "bom-ref": el.getAttribute("bom-ref") || undefined,
    type: el.getAttribute("type") || undefined,
    name: text(el, "name"), group: text(el, "group"), version: text(el, "version"),
    purl: text(el, "purl"), cpe: text(el, "cpe"), scope: text(el, "scope"),
    publisher: text(el, "publisher"), author: text(el, "author"),
    supplier: kid(el, "supplier") ? { name: text(kid(el, "supplier"), "name") } : undefined,
    manufacturer: kid(el, "manufacturer") ? { name: text(kid(el, "manufacturer"), "name") } : undefined,
    hashes: kids(kid(el, "hashes"), "hash").map((h) => ({ alg: h.getAttribute("alg") })),
    licenses: kids(kid(el, "licenses")).map((l) => l.localName === "expression"
      ? { expression: text(l) }
      : { license: { id: text(l, "id") || undefined, name: text(l, "name") || undefined } }),
    components: kids(kid(el, "components"), "component").map(xmlComponent),
  };
  return o;
}

function cdxXmlToObject(doc) {
  const bom = doc.documentElement;
  if (bom.localName !== "bom") throw new SbomError("bad-structure");
  const ns = bom.namespaceURI || "";
  const m = /schema\/bom\/(\d+\.\d+)/.exec(ns);
  const meta = kid(bom, "metadata");
  const toolsEl = kid(meta, "tools");
  const tools = toolsEl
    ? kids(toolsEl, "tool").map((t) => ({ vendor: text(t, "vendor"), name: text(t, "name"), version: text(t, "version") }))
      .concat(kids(kid(toolsEl, "components"), "component").map((c) => ({ vendor: text(c, "group") || text(c, "publisher"), name: text(c, "name"), version: text(c, "version") })))
    : [];
  const depEls = kids(kid(bom, "dependencies"), "dependency");
  return {
    bomFormat: "CycloneDX",
    specVersion: m ? m[1] : "",
    metadata: {
      timestamp: text(meta, "timestamp"),
      tools,
      authors: kids(kid(meta, "authors"), "author").map((a) => ({ name: text(a, "name"), email: text(a, "email") })),
      manufacture: kid(meta, "manufacture") ? { name: text(kid(meta, "manufacture"), "name") } : undefined,
      supplier: kid(meta, "supplier") ? { name: text(kid(meta, "supplier"), "name") } : undefined,
      component: kid(meta, "component") ? xmlComponent(kid(meta, "component")) : undefined,
    },
    components: kids(kid(bom, "components"), "component").map(xmlComponent),
    dependencies: depEls.map((d) => ({ ref: d.getAttribute("ref"), dependsOn: kids(d, "dependency").map((x) => x.getAttribute("ref")) })),
  };
}

// ---------- SPDX 2.x ----------

function spdxActor(v) {
  const t = clean(v, 300);
  return t.replace(/^(Organization|Person|Tool):\s*/i, "").replace(/\s*\([^)]*@[^)]*\)\s*$/, "").trim();
}

function spdxPackage(p) {
  const refs = arr(p.externalRefs);
  const purl = s(refs.find((r) => /purl/i.test(r?.referenceType))?.referenceLocator, 1000);
  const cpe = s(refs.find((r) => /^cpe/i.test(r?.referenceType))?.referenceLocator, 500);
  const licenses = [clean(p.licenseConcluded, 500), clean(p.licenseDeclared, 500)].filter(Boolean);
  return {
    ref: s(p.SPDXID, 500),
    name: s(p.name, 300),
    group: "",
    version: clean(p.versionInfo, 200),
    type: s(p.primaryPackagePurpose, 40).toLowerCase(),
    supplier: spdxActor(p.supplier) || spdxActor(p.originator),
    purl,
    cpe,
    licenses: [...new Set(licenses)],
    hashes: arr(p.checksums).map((c) => s(c?.algorithm, 40)).filter(Boolean),
    scope: "",
  };
}

function spdxGraph(packages, relationships, describes) {
  const ids = new Set(packages.map((p) => p.ref));
  const dependencies = Object.create(null);
  const add = (a, b) => { if (!ids.has(a) || !ids.has(b) || a === b) return; (dependencies[a] = dependencies[a] || []).includes(b) || dependencies[a].push(b); };
  let rootId = arr(describes).map((x) => s(x, 500)).find((x) => ids.has(x)) || "";
  let any = false;
  for (const r of relationships) {
    const type = (r.type || "").toUpperCase();
    if (type === "DESCRIBES" && !rootId && ids.has(r.b)) rootId = r.b;
    if (type === "DESCRIBED_BY" && !rootId && ids.has(r.a)) rootId = r.a;
    if (/^(DEPENDS_ON|CONTAINS|STATIC_LINK|DYNAMIC_LINK|HAS_PREREQUISITE)$/.test(type)) { add(r.a, r.b); any = true; }
    if (/^(DEPENDENCY_OF|CONTAINED_BY|PREREQUISITE_FOR|RUNTIME_DEPENDENCY_OF|BUILD_DEPENDENCY_OF|DEV_DEPENDENCY_OF|OPTIONAL_DEPENDENCY_OF|TEST_DEPENDENCY_OF)$/.test(type)) { add(r.b, r.a); any = true; }
  }
  return { dependencies, rootId, any };
}

function finishSpdx({ specVersion, encoding, docName, created, creators, packages, relationships, describes }) {
  const { dependencies, rootId, any } = spdxGraph(packages, relationships, describes);
  const root = packages.find((p) => p.ref === rootId) || null;
  const components = packages.filter((p) => p !== root);
  const tools = creators.filter((c) => /^Tool:/i.test(c)).map(spdxActor).filter(Boolean);
  const authors = creators.filter((c) => /^(Organization|Person):/i.test(c)).map(spdxActor).filter(Boolean);
  return {
    format: "SPDX",
    specVersion: specVersion.replace(/^SPDX-/i, ""),
    encoding,
    name: root ? `${root.name}${root.version ? ` ${root.version}` : ""}` : docName,
    created,
    authors,
    tools,
    root,
    components,
    dependencies,
    hasDependencyData: any,
    warnings: [],
  };
}

function fromSpdxJson(doc) {
  if (!doc || typeof doc !== "object") throw new SbomError("bad-structure");
  return finishSpdx({
    specVersion: s(doc.spdxVersion, 20),
    encoding: "JSON",
    docName: s(doc.name, 300),
    created: s(doc.creationInfo?.created, 40),
    creators: arr(doc.creationInfo?.creators).map((c) => s(c, 300)),
    packages: arr(doc.packages).filter((p) => p && typeof p === "object").map(spdxPackage),
    relationships: arr(doc.relationships).map((r) => ({ a: s(r?.spdxElementId, 500), type: s(r?.relationshipType, 60), b: s(r?.relatedSpdxElement, 500) })),
    describes: doc.documentDescribes,
  });
}

function fromSpdxTagValue(textIn) {
  const lines = textIn.replace(/^﻿/, "").split(/\r?\n/);
  const doc = { creators: [], packages: [], relationships: [], describes: [] };
  let pkg = null;
  let inText = null; // a <text> value that runs over several lines
  for (const raw of lines) {
    if (inText) { if (raw.includes("</text>")) inText = null; continue; }
    const m = /^([A-Za-z][A-Za-z0-9-]*):\s?(.*)$/.exec(raw);
    if (!m) continue;
    const [, tag, valueRaw] = m;
    let value = valueRaw.trim();
    if (value.startsWith("<text>")) {
      if (!value.includes("</text>")) { inText = tag; value = value.slice(6); }
      else value = value.slice(6, value.indexOf("</text>"));
    }
    switch (tag) {
      case "SPDXVersion": doc.specVersion = value; break;
      case "DocumentName": doc.docName = value; break;
      case "Created": doc.created = value; break;
      case "Creator": doc.creators.push(value); break;
      case "PackageName": pkg = { name: value, externalRefs: [], checksums: [] }; doc.packages.push(pkg); break;
      case "SPDXID": if (pkg && !pkg.SPDXID) pkg.SPDXID = value; break;
      case "PackageVersion": if (pkg) pkg.versionInfo = value; break;
      case "PackageSupplier": if (pkg) pkg.supplier = value; break;
      case "PackageOriginator": if (pkg) pkg.originator = value; break;
      case "PackageLicenseConcluded": if (pkg) pkg.licenseConcluded = value; break;
      case "PackageLicenseDeclared": if (pkg) pkg.licenseDeclared = value; break;
      case "PrimaryPackagePurpose": if (pkg) pkg.primaryPackagePurpose = value; break;
      case "PackageChecksum": if (pkg) { const [alg] = value.split(":"); pkg.checksums.push({ algorithm: alg }); } break;
      case "ExternalRef": if (pkg) { const [, type, loc] = value.split(/\s+/); pkg.externalRefs.push({ referenceType: type, referenceLocator: loc }); } break;
      case "Relationship": { const [a, type, b] = value.split(/\s+/); doc.relationships.push({ a, type, b }); break; }
      case "FileName": case "SnippetSPDXID": pkg = null; break;
      default: break;
    }
  }
  if (!doc.specVersion) throw new SbomError("bad-structure");
  return finishSpdx({
    specVersion: doc.specVersion,
    encoding: "tag-value",
    docName: s(doc.docName, 300),
    created: s(doc.created, 40),
    creators: doc.creators.map((c) => s(c, 300)),
    packages: doc.packages.map(spdxPackage),
    relationships: doc.relationships.map((r) => ({ a: s(r.a, 500), type: s(r.type, 60), b: s(r.b, 500) })),
    describes: doc.describes,
  });
}
