import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DOMParser } from "@xmldom/xmldom";
import { parseSbom, sniff, SbomError } from "../site/src/parse.js";
import { report, purlForLookup, reportText } from "../site/src/report.js";
import { groupOf, componentGroup, isExpression } from "../site/src/licenses.js";

const fx = (f) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), "utf8");
const xml = (t) => new DOMParser({ onError: () => { throw new Error("bad"); } }).parseFromString(t, "application/xml");
const NOW = new Date("2026-11-28T00:00:00Z");

test("CycloneDX JSON: components, nested components, licenses, dependencies", () => {
  const s = parseSbom(fx("good.cdx.json"));
  assert.equal(s.format, "CycloneDX");
  assert.equal(s.specVersion, "1.6");
  assert.equal(s.name, "acme-app 1.0.0");
  assert.equal(s.components.length, 5, "nested qs is included");
  assert.deepEqual(s.authors, ["Acme Build Team"]);
  assert.match(s.tools[0], /cyclonedx-npm 2\.0\.0/);
  assert.deepEqual(s.dependencies["pkg:npm/express@4.21.2"], ["pkg:npm/qs@6.13.0"]);
  const r = report(s, NOW);
  assert.equal(r.label, "Covers the basics");
  assert.equal(r.formatNote, null, "1.6 meets BSI's format version");
  assert.equal(r.licenses.find((g) => g.group === "strong").count, 1, "GPL-2.0-only");
  assert.equal(r.licenses.find((g) => g.group === "permissive").count, 4, "MIT, BSD, and the Apache name");
  assert.match(r.elements.find((e) => e.key === "hash").note, /4 with SHA-512/);
});

test("CycloneDX XML: a thin SBOM has gaps, and only a tool is named", () => {
  const s = parseSbom(fx("thin.cdx.xml"), { xml });
  assert.equal(s.specVersion, "1.4");
  assert.equal(s.components.length, 3);
  const r = report(s, NOW);
  assert.equal(r.label, "Mostly gaps");
  assert.match(r.elements.find((e) => e.key === "author").note, /Only the tool/);
  assert.equal(r.elements.find((e) => e.key === "timestamp").status, "missing");
  assert.match(r.formatNote, /1\.6 or later/);
  assert.equal(r.components.find((c) => c.name === "libfoo").licenseGroup, "unknown");
  assert.equal(r.components.find((c) => c.name === "mystery-lib").licenseGroup, "none");
});

test("XML with a DOCTYPE or entities is refused before parsing", () => {
  const bomb = `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components/></bom>`;
  assert.throws(() => parseSbom(bomb, { xml }), (e) => e instanceof SbomError && e.message === "xml-doctype");
  const xxe = `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component><name>&e;</name></component></components></bom>`;
  assert.throws(() => parseSbom(xxe, { xml }), /xml-doctype/);
});

test("SPDX 2.3 JSON: root found, supplier cleaned, relationships both ways", () => {
  const s = parseSbom(fx("spdx23.json"));
  assert.equal(s.format, "SPDX");
  assert.equal(s.specVersion, "2.3");
  assert.equal(s.name, "acme-service 3.2.1");
  assert.equal(s.components.length, 2, "the described package is the root, not a component");
  const req = s.components.find((c) => c.name === "requests");
  assert.equal(req.supplier, "Kenneth Reitz", "the email is left off");
  assert.equal(req.purl, "pkg:pypi/requests@2.31.0");
  assert.deepEqual(s.dependencies["SPDXRef-root"].sort(), ["SPDXRef-ghostscript", "SPDXRef-requests"]);
  const gs = s.components.find((c) => c.name === "ghostscript");
  assert.equal(gs.supplier, "", "NOASSERTION counts as missing");
  assert.match(gs.cpe, /^cpe:2\.3:a:artifex/);
  const r = report(s, NOW);
  assert.equal(r.components.find((c) => c.name === "ghostscript").licenseGroup, "network");
  assert.match(r.formatNote, /SPDX 3\.0\.1/);
});

test("SPDX tag-value: packages, multi-line text that looks like tags, relationships", () => {
  const s = parseSbom(fx("spdx22.spdx"));
  assert.equal(s.encoding, "tag-value");
  assert.equal(s.name, "tiny-tool 0.1.0");
  assert.deepEqual(s.components.map((c) => c.name), ["zlib"], "the text block's fake PackageName is ignored");
  assert.equal(s.components[0].supplier, "Jean-loup Gailly");
  assert.deepEqual(s.components[0].hashes, ["SHA512"]);
  assert.equal(s.hasDependencyData, true);
  assert.equal(report(s, NOW).label, "Covers the basics");
});

test("what isn't an SBOM, or isn't supported, is named plainly", () => {
  assert.equal(sniff("{\"hello\": 1}"), "json-unknown");
  assert.throws(() => parseSbom("{\"hello\": 1}"), /unknown-format/);
  assert.throws(() => parseSbom("{\"bomFormat\":\"CycloneDX\", oops"), /bad-json/);
  assert.throws(() => parseSbom(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`), /spdx3/);
  assert.throws(() => parseSbom("just some text"), /unknown-format/);
  assert.throws(() => parseSbom("﻿" + "<html></html>"), /unknown-format/);
});

test("hostile content stays plain data", () => {
  const s = parseSbom(fx("hostile.cdx.json"));
  const r = report(s, NOW);
  assert.equal(r.components[0].lookup, null, "a javascript: purl is never looked up");
  assert.match(r.components[0].name, /<img/, "kept as text, to be shown as text");
  assert.ok(!("externalReferences" in r.components[0]), "links in the file aren't carried into the report");
});

test("references named like object internals don't break anything", () => {
  const cdx = parseSbom(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6",
    components: [{ "bom-ref": "__proto__", name: "a", version: "1" }, { "bom-ref": "constructor", name: "b", version: "1" }],
    dependencies: [{ ref: "__proto__", dependsOn: ["constructor"] }, { ref: "constructor", dependsOn: ["__proto__"] }] }));
  assert.deepEqual(cdx.dependencies.__proto__, ["constructor"]);
  assert.equal(report(cdx, NOW).total, 2);
  const spdx = parseSbom(JSON.stringify({ spdxVersion: "SPDX-2.3", creationInfo: { created: "2026-01-01T00:00:00Z", creators: [] },
    packages: [{ SPDXID: "__proto__", name: "a" }, { SPDXID: "toString", name: "b" }],
    relationships: [{ spdxElementId: "__proto__", relationshipType: "DEPENDS_ON", relatedSpdxElement: "toString" }] }));
  assert.deepEqual(spdx.dependencies.__proto__, ["toString"]);
  assert.equal({}.polluted, undefined);
});

test("deep nesting and huge input are bounded", () => {
  let c = { name: "leaf", version: "1" };
  for (let i = 0; i < 200; i++) c = { name: `n${i}`, version: "1", components: [c] };
  const s = parseSbom(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [c] }));
  assert.ok(s.components.length <= 52, "nesting stops at 50 levels");
  assert.throws(() => parseSbom("x".repeat(50 * 1024 * 1024 + 1)), /too-big/);
});

test("licenses: ids, expressions, exceptions, names", () => {
  const cases = {
    "MIT": "permissive", "MIT OR GPL-3.0-only": "permissive", "(MIT AND GPL-2.0-or-later)": "strong",
    "GPL-2.0-only WITH Classpath-exception-2.0": "weak", "Apache-2.0 WITH LLVM-exception": "permissive",
    "AGPL-3.0-only": "network", "SSPL-1.0": "restricted", "LicenseRef-acme": "unknown", "NOASSERTION": "none",
    "GNU Lesser General Public License v2.1": "weak", "The MIT License": "permissive", "BSD": "permissive",
    "Mozilla Public License 2.0": "weak", "Some Custom Terms": "unknown",
  };
  for (const [v, g] of Object.entries(cases)) assert.equal(groupOf(v), g, v);
  assert.equal(componentGroup(["MIT", "GPL-3.0-only"]), "strong");
  assert.equal(componentGroup([]), "none");
  assert.equal(isExpression("MIT License"), false);
  assert.equal(isExpression("(MIT OR Apache-2.0)"), true);
  assert.equal(isExpression("MIT OR"), false);
});

test("package URLs for the lookup: qualifiers off, version added, junk refused", () => {
  assert.equal(purlForLookup({ purl: "pkg:pypi/mysql-connector@8.0.0?arch=x86_64" }), "pkg:pypi/mysql-connector@8.0.0");
  assert.equal(purlForLookup({ purl: "pkg:npm/%40scope/name", version: "1.2.3" }), "pkg:npm/%40scope/name@1.2.3");
  assert.equal(purlForLookup({ purl: "pkg:npm/lodash" }), null, "no version, nothing to match");
  assert.equal(purlForLookup({ purl: "javascript:alert(1)" }), null);
  assert.equal(purlForLookup({ purl: "pkg:npm/a b@1" }), null);
  assert.equal(purlForLookup({ purl: `pkg:npm/${"a".repeat(500)}@1` }), null);
});

test("an empty SBOM says so, and the text report reads well", () => {
  const r = report(parseSbom(JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [] })), NOW);
  assert.equal(r.label, "No components in it");
  const t = reportText(report(parseSbom(fx("good.cdx.json")), NOW));
  assert.match(t, /Covers the basics/);
  assert.match(t, /Strong copyleft: 1/);
});
