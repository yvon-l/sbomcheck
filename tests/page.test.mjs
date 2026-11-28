// End-to-end: the real page in Chromium, under the real Content Security Policy,
// with the real function answering from the fake OSV in tests/fake-osv.mjs.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright";
import { startServer } from "./serve.mjs";

let server, browser, base;
const osvAsked = [];
const cspErrors = [];
const outside = [];
const fixture = (f) => new URL(`./fixtures/${f}`, import.meta.url).pathname;

before(async () => {
  ({ server, url: base } = await startServer(0, { fakeOsv: true, osvAsked }));
  browser = await chromium.launch({ channel: "chromium", executablePath: process.env.CHROMIUM_PATH || undefined });
});
after(async () => {
  if (browser) await browser.close();
  if (server) server.close();
  assert.deepEqual(cspErrors, [], "no Content Security Policy violations");
  assert.deepEqual(outside, [], "the page never asks another site for anything");
});

async function openPage() {
  const ctx = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"], acceptDownloads: true });
  const page = await ctx.newPage();
  page.on("console", (m) => { if (/Content Security Policy/i.test(m.text())) cspErrors.push(m.text()); });
  await page.route("**/*", (route) => {
    const u = new URL(route.request().url());
    if (u.origin === new URL(base).origin) return route.continue();
    outside.push(u.href);
    return route.abort();
  });
  await page.goto(base);
  return { page, ctx };
}
const verdict = async (page) => { await page.waitForSelector("#results .verdict-label"); return (await page.textContent("#results .verdict-label")).trim(); };
const pasteIn = async (page, text) => {
  await page.click(".paste summary");
  await page.fill("#pasted", text);
  await page.click("#read-pasted");
  return verdict(page);
};

test("the example: fields, licenses, a vulnerability lookup that sends only package URLs", async () => {
  const { page, ctx } = await openPage();
  await page.click("#example");
  assert.equal(await verdict(page), "Has gaps");
  assert.match(await page.textContent("#results .verdict-line"), /some components have no supplier/);
  assert.match(await page.textContent("#results"), /Strong copyleft/);
  assert.match(await page.textContent("#results"), /ghostscript 0\.7 \(GPL-3\.0-or-later\)/);

  osvAsked.length = 0;
  const req = page.waitForRequest((r) => r.url().endsWith("/api/vulns"));
  await page.click("text=Look up known vulnerabilities");
  const sent = JSON.parse((await req).postData());
  assert.deepEqual(Object.keys(sent), ["purls"], "only package URLs leave the page");
  assert.equal(sent.purls.length, 16);
  await page.waitForSelector(".vuln-head");
  assert.match(await page.textContent(".vuln-head"), /1 component of 16 checked has 2 known vulnerabilities/);
  const link = page.locator("#vulns-out a", { hasText: "GHSA-35jh-r3h4-6jhm" });
  assert.equal(await link.getAttribute("href"), "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm");
  assert.equal(await link.getAttribute("rel"), "noopener noreferrer");
  assert.match(await page.textContent("#vulns-out"), /Fixed in 4\.17\.21/);
  assert.match(await page.textContent("#vulns-out"), /High/);
  assert.equal(await page.locator("table.comps th", { hasText: "Advisories" }).count(), 1, "the table gains an advisories column");
  const osvBody = JSON.parse(osvAsked.find((a) => a.url.endsWith("/querybatch")).init.body);
  assert.deepEqual(Object.keys(osvBody.queries[0]), ["package"]);
  assert.deepEqual(Object.keys(osvBody.queries[0].package), ["purl"]);
  await ctx.close();
});

test("every format reads, from a file", async () => {
  const { page, ctx } = await openPage();
  for (const [f, label] of [["good.cdx.json", "Covers the basics"], ["thin.cdx.xml", "Mostly gaps"], ["spdx23.json", null], ["spdx22.spdx", "Covers the basics"]]) {
    await page.setInputFiles("#file", fixture(f));
    await page.waitForFunction((name) => document.getElementById("status").textContent.includes(name), f);
    const v = await verdict(page);
    if (label) assert.equal(v, label, f);
    assert.match(await page.textContent("#status"), new RegExp(`Read ${f.replace(/\./g, "\\.")}`));
  }
  await ctx.close();
});

test("a dropped file is read, and a drop elsewhere doesn't leave the page", async () => {
  const { page, ctx } = await openPage();
  const text = readFileSync(fixture("good.cdx.json"), "utf8");
  await page.evaluate((t) => {
    const dt = new DataTransfer();
    dt.items.add(new File([t], "dropped.json", { type: "application/json" }));
    document.getElementById("drop").dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, text);
  assert.equal(await verdict(page), "Covers the basics");
  assert.equal(new URL(page.url()).pathname, "/");
  await ctx.close();
});

test("a hostile SBOM and a hostile advisory are shown as text and never run", async () => {
  const { page, ctx } = await openPage();
  await page.setInputFiles("#file", fixture("hostile.cdx.json"));
  await verdict(page);
  const evil = JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "evil", version: "1.0.0", purl: "pkg:npm/evil@1.0.0" }] });
  await pasteIn(page, evil);
  await page.click("text=Look up known vulnerabilities");
  await page.waitForSelector(".vuln-head");
  assert.match(await page.textContent("#vulns-out"), /<img src=x/, "the advisory's markup is shown as text");
  await page.setInputFiles("#file", fixture("hostile.cdx.json"));
  await verdict(page);
  assert.match(await page.textContent("#results"), /<img src=x onerror/);
  assert.equal(await page.evaluate(() => window.__pwned), undefined);
  assert.equal(await page.locator("#results img, #results script, #results iframe, #results svg").count(), 0);
  const hrefs = await page.locator("#results a").evaluateAll((as) => as.map((a) => a.getAttribute("href")));
  assert.ok(hrefs.every((h) => h.startsWith("https://osv.dev/vulnerability/")), hrefs.join(" "));
  await ctx.close();
});

test("refusals and errors are plain", async () => {
  const { page, ctx } = await openPage();
  const bomb = `<?xml version="1.0"?><!DOCTYPE b [<!ENTITY a "aaaa">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components/></bom>`;
  assert.equal(await pasteIn(page, bomb), "Couldn't read this file");
  assert.match(await page.textContent("#results"), /DOCTYPE/);
  await page.fill("#pasted", "hello there");
  await page.click("#read-pasted");
  await page.waitForFunction(() => /CycloneDX or SPDX/.test(document.getElementById("results").textContent));
  await page.fill("#pasted", `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}`);
  await page.click("#read-pasted");
  await page.waitForFunction(() => /SPDX 3/.test(document.getElementById("results").textContent));
  const rl = JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "ratelimited", version: "1", purl: "pkg:npm/ratelimited@1" }] });
  await page.fill("#pasted", rl);
  await page.click("#read-pasted");
  await verdict(page);
  await page.click("text=Look up known vulnerabilities");
  await page.waitForFunction(() => /Wait ten seconds/.test(document.getElementById("results").textContent));
  await ctx.close();
});

test("search, filter, CSV that a spreadsheet can't turn into a formula", async () => {
  const { page, ctx } = await openPage();
  const sneaky = JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [
    { name: "=HYPERLINK(\"https://evil.example\")", version: "1", licenses: [{ license: { id: "MIT" } }] },
    { name: "copyleft-thing", version: "2", licenses: [{ license: { id: "GPL-3.0-only" } }] },
  ] });
  await pasteIn(page, sneaky);
  await page.fill("#filter", "copyleft");
  assert.equal(await page.locator("table.comps tbody tr").count(), 1);
  await page.fill("#filter", "");
  await page.selectOption("#group", "strong");
  assert.equal(await page.locator("table.comps tbody tr").count(), 1);
  const dl = page.waitForEvent("download");
  await page.click("text=Download CSV");
  const csv = readFileSync(await (await dl).path(), "utf8");
  assert.match(csv, /^component,version,licenses/);
  assert.match(csv, /"'=HYPERLINK\(""https:\/\/evil\.example""\)"/, "a leading = is neutralised");
  await page.click("text=Copy summary");
  assert.match(await page.evaluate(() => navigator.clipboard.readText()), /Strong copyleft: 1/);
  await ctx.close();
});
