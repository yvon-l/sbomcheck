// Wires the page together. The SBOM is read here, in the browser.
import { parseSbom, MAX_BYTES, SbomError } from "./parse.js";
import { report } from "./report.js";
import { renderReport, renderError, renderVulns } from "./render.js";

const $ = (id) => document.getElementById(id);
const setStatus = (t) => { $("status").textContent = t; };
const xml = (t) => new DOMParser().parseFromString(t, "application/xml");

const ERRORS = {
  "too-big": "That file is over 50 MB, which is more than this page reads.",
  "too-many": "That SBOM lists more than 100,000 components, which is more than this page shows.",
  "bad-json": "It starts like JSON, but it isn't valid JSON. The file may be cut off.",
  "bad-xml": "It starts like XML, but it isn't valid XML. The file may be cut off.",
  "xml-doctype": "This XML has a DOCTYPE. An SBOM never needs one, and it can be used to attack whatever reads the file, so it wasn't read.",
  "spdx3": "This is SPDX 3, which this page doesn't read yet. CycloneDX, or SPDX 2.2 or 2.3, work.",
  "spdx-xml": "This is SPDX in XML. Use its JSON or tag-value form instead.",
  "unknown-format": "This doesn't look like a CycloneDX or SPDX SBOM.",
  "bad-structure": "It looks like an SBOM, but it isn't laid out the way the format says, so it couldn't be read.",
  "not-text": "That file couldn't be read as text.",
};

let current = null;

function show(text, source) {
  const results = $("results");
  try {
    const r = report(parseSbom(text, { xml }));
    current = r;
    renderReport(results, r, { onLookup });
    setStatus(`Read ${source}.`);
    const h = results.querySelector("h2");
    if (h) { h.setAttribute("tabindex", "-1"); h.focus({ preventScroll: false }); }
  } catch (e) {
    current = null;
    renderError(results, "Couldn't read this file", e instanceof SbomError ? ERRORS[e.message] || ERRORS["unknown-format"] : ERRORS["unknown-format"]);
    setStatus("");
  }
}

async function readFile(file) {
  if (!file) return;
  if (file.size > MAX_BYTES) { renderError($("results"), "Couldn't read this file", ERRORS["too-big"]); return; }
  setStatus(`Reading ${file.name}…`);
  try { show(await file.text(), file.name); } catch { renderError($("results"), "Couldn't read this file", ERRORS["not-text"]); setStatus(""); }
}

let looking = false;
async function onLookup(button, box, redraw) {
  if (looking || !current) return;
  const purls = [...new Set(current.components.map((c) => c.lookup).filter(Boolean))];
  looking = true;
  button.disabled = true;
  box.replaceChildren();
  setStatus(`Looking up ${purls.length} package${purls.length === 1 ? "" : "s"}…`);
  try {
    const merged = { results: [], vulns: {}, withoutDetails: 0, checkedAt: "" };
    for (let i = 0; i < purls.length; i += 1000) {
      const res = await fetch("/api/vulns", { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ purls: purls.slice(i, i + 1000) }) });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data?.ok) {
        const words = res.status === 429 ? "That's a lot of lookups in a few seconds. Wait ten seconds and try again." : "The lookup didn't finish. OSV.dev may be busy. Try again in a moment.";
        box.replaceChildren(Object.assign(document.createElement("p"), { className: "fix-note warn", textContent: words }));
        setStatus("");
        return;
      }
      merged.results.push(...data.results);
      Object.assign(merged.vulns, data.vulns);
      merged.withoutDetails += data.withoutDetails;
      merged.checkedAt = data.checkedAt;
    }
    renderVulns(box, current, merged);
    redraw();
    setStatus("Lookup done.");
  } catch {
    box.replaceChildren(Object.assign(document.createElement("p"), { className: "fix-note warn", textContent: "The lookup didn't finish. Try again in a moment." }));
    setStatus("");
  } finally {
    looking = false;
    button.disabled = false;
  }
}

$("file").addEventListener("change", (e) => readFile(e.target.files[0]));
$("read-pasted").addEventListener("click", () => { const t = $("pasted").value; if (t.trim()) show(t, "the pasted SBOM"); });
$("example").addEventListener("click", async () => {
  try { show(await (await fetch("examples/sample.cdx.json")).text(), "the example SBOM"); } catch { setStatus("Couldn't load the example."); }
});
const drop = $("drop");
for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); });
for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); });
drop.addEventListener("drop", (e) => readFile(e.dataTransfer?.files?.[0]));
// A file dropped anywhere else shouldn't make the browser navigate away.
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", (e) => e.preventDefault());
