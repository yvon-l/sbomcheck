// Builds the results with DOM nodes and textContent only. Text from the SBOM
// or the vulnerability database is never treated as markup, and the only
// links made are to OSV.dev advisories, built from checked IDs.
import { GROUPS } from "./licenses.js";
import { reportText } from "./report.js";

export function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "text") n.textContent = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) n.append(c);
  return n;
}

async function copyText(text, button) {
  const was = button.textContent;
  try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; } catch { button.textContent = "Couldn't copy"; }
  setTimeout(() => { button.textContent = was; }, 1600);
}

const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;
const advisoryLink = (id) => (ADVISORY_ID.test(id)
  ? el("a", { href: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`, target: "_blank", rel: "noopener noreferrer", text: id })
  : el("span", { class: "mono", text: id }));

const TONE = { good: "good", work: "work", risk: "risk" };
const CHIP = { good: ["s-good", "Present"], work: ["s-work", "Partly"], missing: ["s-missing", "Missing"] };
const SEV_CHIP = { Critical: "s-risk", High: "s-risk", Medium: "s-work", Low: "s-info" };
const fullName = (c) => [c.group, c.name].filter(Boolean).join(c.purl?.startsWith("pkg:maven") ? ":" : "/") || "(no name)";

function plural(n, one, many = `${one}s`) { return `${n} ${n === 1 ? one : many}`; }

function verdictCard(r) {
  const bits = [r.format + (r.encoding ? `, ${r.encoding}` : ""), plural(r.total, "component")];
  if (r.created) bits.push(`made ${r.created.slice(0, 10)}${r.age != null && r.age >= 0 ? ` (${r.age === 0 ? "today" : plural(r.age, "day") + " ago"})` : ""}`);
  const by = [r.authors[0], r.tools[0] && `with ${r.tools[0]}`].filter(Boolean).join(" ");
  if (by) bits.push(`by ${by}`.replace(/^by with/, "with"));
  return el("section", { class: `verdict v-${TONE[r.verdict]}`, "aria-labelledby": "verdict-h" },
    el("p", { class: "verdict-domain mono", text: r.name || "Unnamed SBOM" }),
    el("h2", { id: "verdict-h", class: "verdict-label", text: r.label }),
    el("p", { class: "verdict-line", text: r.line }),
    el("p", { class: "verdict-note", text: bits.join(" · ") }),
  );
}

function fieldsSection(r) {
  const rows = r.elements.map((e) => {
    const [cls, word] = CHIP[e.status];
    return el("tr", {},
      el("td", {}, el("strong", { text: e.label }), el("span", { class: "kind", text: e.why })),
      el("td", {}, el("span", { class: `chip ${cls}`, text: word })),
      el("td", { text: e.note }),
    );
  });
  return el("section", { class: "block", "aria-labelledby": "fields-h" },
    el("h2", { id: "fields-h", class: "block-h", text: "The fields people expect" }),
    el("p", { class: "block-lede", text: "The first seven are the minimum elements most SBOM guidance agrees on, from the US NTIA's original list. Hashes and licenses are what newer guidance adds, including Germany's BSI TR-03183, the closest thing yet to a standard for the EU Cyber Resilience Act." }),
    el("div", { class: "table-wrap" }, el("table", { class: "senders" },
      el("thead", {}, el("tr", {}, el("th", { text: "Field" }), el("th", { text: "Status" }), el("th", { text: "Coverage" }))),
      el("tbody", {}, rows))),
    r.formatNote ? el("p", { class: "fix-note", text: r.formatNote }) : null,
    r.duplicates ? el("p", { class: "fix-note", text: `${plural(r.duplicates, "component is", "components are")} listed more than once with the same name and version.` }) : null,
  );
}

function licensesSection(r) {
  const items = r.licenses.map((g) => {
    const show = g.group !== "permissive";
    const names = show ? g.components.slice(0, 30).map((c) => `${fullName(c)}${c.version ? ` ${c.version}` : ""}${c.licenses.length ? ` (${c.licenses.join(", ")})` : ""}`) : [];
    return el("li", { class: "finding" },
      el("span", { class: `chip ${g.group === "permissive" ? "s-good" : g.group === "weak" ? "s-info" : "s-work"}`, text: `${g.count}` }),
      el("div", {},
        el("p", { class: "finding-title", text: g.label }),
        el("p", { class: "finding-detail", text: g.why }),
        names.length ? el("ul", { class: "names" }, names.map((n) => el("li", { text: n }))) : null,
        show && g.count > 30 ? el("p", { class: "finding-detail", text: `and ${g.count - 30} more, in the table below.` }) : null,
      ));
  });
  return el("section", { class: "block", "aria-labelledby": "lic-h" },
    el("h2", { id: "lic-h", class: "block-h", text: "Licenses" }),
    el("p", { class: "block-lede", text: "Grouped by what they ask of you when you ship. This reads the license the SBOM states, which isn't always the one in the code. Not legal advice." }),
    el("ul", { class: "findings" }, items),
  );
}

function vulnsSection(r, onLookup) {
  const can = r.components.filter((c) => c.lookup);
  const cannot = r.total - can.length;
  const box = el("div", { id: "vulns-out" });
  const button = el("button", { type: "button", class: "btn btn-solid", text: "Look up known vulnerabilities", disabled: !can.length });
  button.addEventListener("click", () => onLookup(button, box));
  const note = can.length
    ? `This sends ${plural(new Set(can.map((c) => c.lookup)).size, "package URL")} (names and versions, nothing else from the file) to this site's small function on Cloudflare, which asks OSV.dev, the open vulnerability database.${cannot ? ` ${plural(cannot, "component has", "components have")} no package URL with a version, so ${cannot === 1 ? "it can't" : "they can't"} be looked up.` : ""}`
    : "None of the components has a package URL with a version, so there's nothing to look up. Ask for an SBOM that includes purls.";
  return el("section", { class: "block", "aria-labelledby": "vuln-h" },
    el("h2", { id: "vuln-h", class: "block-h", text: "Known vulnerabilities" }),
    el("p", { class: "block-lede", text: note }),
    el("div", { class: "actions tight" }, button),
    box,
  );
}

export function renderVulns(box, r, data) {
  const byPurl = new Map(data.results.map((x) => [x.purl, x]));
  const hit = r.components.filter((c) => c.lookup && byPurl.get(c.lookup)?.ids.length);
  const checked = r.components.filter((c) => c.lookup).length;
  const ids = new Set(hit.flatMap((c) => byPurl.get(c.lookup).ids));
  r.vulns = { checkedAt: data.checkedAt.slice(0, 10), checked, affected: hit.length, list: hit.map((c) => ({ name: fullName(c), version: c.version, ids: byPurl.get(c.lookup).ids })) };
  for (const c of r.components) c.vulnCount = c.lookup ? (byPurl.get(c.lookup)?.ids.length || 0) : null;

  const head = hit.length
    ? `${plural(hit.length, "component")} of ${checked} checked ${hit.length === 1 ? "has" : "have"} ${plural(ids.size, "known vulnerability", "known vulnerabilities")}, as of ${r.vulns.checkedAt}.`
    : `None of the ${checked} components checked has a known vulnerability in OSV.dev, as of ${r.vulns.checkedAt}.`;
  const items = hit.map((c) => {
    const found = byPurl.get(c.lookup);
    const nameKey = [c.group, c.name].filter(Boolean).join(c.purl.startsWith("pkg:maven") ? ":" : "/").toLowerCase();
    const fixes = new Set();
    const ordered = [...found.ids].sort((a, b) => (data.vulns[b] ? 1 : 0) - (data.vulns[a] ? 1 : 0));
    const advisories = ordered.map((id) => {
      const d = data.vulns[id];
      for (const f of d?.fixed?.[nameKey] || d?.fixed?.[c.name.toLowerCase()] || []) fixes.add(f);
      return el("li", {},
        advisoryLink(id),
        d?.severity ? el("span", { class: `chip ${SEV_CHIP[d.severity] || "s-info"}`, text: d.severity }) : null,
        d?.aliases?.length ? el("span", { class: "muted", text: ` ${d.aliases.join(", ")}` }) : null,
        d?.summary ? el("span", { class: "adv-sum", text: d.summary }) : null,
      );
    });
    return el("li", { class: "finding" },
      el("span", { class: "chip s-risk", text: `${found.ids.length}` }),
      el("div", {},
        el("p", { class: "finding-title", text: `${fullName(c)} ${c.version}` }),
        fixes.size ? el("p", { class: "finding-detail", text: `Fixed in ${[...fixes].slice(0, 4).join(", ")}` }) : null,
        el("ul", { class: "advisories" }, advisories.slice(0, 5)),
        advisories.length > 5 ? el("details", { class: "more-adv" },
          el("summary", { text: `${advisories.length - 5} more` }),
          el("ul", { class: "advisories" }, advisories.slice(5))) : null,
        found.more ? el("p", { class: "finding-detail", text: "OSV has more advisories for this one than it returned at once. See osv.dev for the full list." }) : null,
      ));
  });
  box.replaceChildren(...[
    el("p", { class: "vuln-head", text: head }),
    hit.length ? el("ul", { class: "findings" }, items) : null,
    data.withoutDetails ? el("p", { class: "fix-note", text: `${plural(data.withoutDetails, "advisory", "advisories")} matched without details, to keep each lookup small. The IDs above still link to them.` }) : null,
    el("p", { class: "fix-note", text: "A match means that package and version is listed as affected. Whether the vulnerable code is reachable in this product is a separate question." }),
  ].filter(Boolean));
}

// The components table: search, filter by license group, and a page at a time.
function componentsSection(r) {
  const PAGE = 100;
  let shown = PAGE;
  const search = el("input", { type: "search", id: "filter", placeholder: "Search names, versions, suppliers", "aria-label": "Search components" });
  const groupSel = el("select", { id: "group", "aria-label": "License group" },
    el("option", { value: "", text: "All licenses" }),
    r.licenses.map((g) => el("option", { value: g.group, text: `${g.label} (${g.count})` })));
  const tbody = el("tbody");
  const more = el("button", { type: "button", class: "btn", text: "Show more" });
  const count = el("p", { class: "muted small" });
  const hasVulnCol = () => r.vulns != null;
  const thead = el("thead");

  function draw() {
    const q = search.value.trim().toLowerCase();
    const g = groupSel.value;
    const list = r.components.filter((c) => (!g || c.licenseGroup === g)
      && (!q || [fullName(c), c.version, c.supplier, c.purl, c.cpe, ...c.licenses].some((v) => (v || "").toLowerCase().includes(q))));
    thead.replaceChildren(el("tr", {}, el("th", { text: "Component" }), el("th", { text: "Version" }), el("th", { text: "License" }), el("th", { text: "Supplier" }), hasVulnCol() ? el("th", { class: "num", text: "Advisories" }) : null));
    tbody.replaceChildren(...list.slice(0, shown).map((c) => el("tr", {},
      el("td", {}, el("strong", { text: fullName(c) }), c.purl || c.cpe ? el("span", { class: "kind mono", text: c.purl || c.cpe }) : null),
      el("td", { class: "mono", text: c.version || "Not given" }),
      el("td", {}, el("span", { text: c.licenses.join(", ") || "None given" }), el("span", { class: "kind", text: GROUPS[c.licenseGroup].label })),
      el("td", { text: c.supplier || "Not given" }),
      hasVulnCol() ? el("td", { class: "num", text: c.vulnCount == null ? "Not checked" : String(c.vulnCount) }) : null,
    )));
    count.textContent = `Showing ${Math.min(shown, list.length)} of ${list.length}`;
    more.hidden = list.length <= shown;
  }
  search.addEventListener("input", () => { shown = PAGE; draw(); });
  groupSel.addEventListener("change", () => { shown = PAGE; draw(); });
  more.addEventListener("click", () => { shown += PAGE * 5; draw(); });
  draw();
  const section = el("section", { class: "block", "aria-labelledby": "comp-h" },
    el("h2", { id: "comp-h", class: "block-h", text: "Components" }),
    el("div", { class: "filters" }, search, groupSel),
    el("div", { class: "table-wrap" }, el("table", { class: "senders comps" }, thead, tbody)),
    el("div", { class: "actions tight" }, count, more),
  );
  section.redraw = draw;
  return section;
}

// A spreadsheet cell can't start with a formula character.
const cell = (v) => {
  let t = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`;
  return /[",\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
};
export function toCsv(r) {
  const head = ["component", "version", "licenses", "license_group", "supplier", "purl", "cpe", "hashes", ...(r.vulns ? ["advisories"] : [])];
  const rows = r.components.map((c) => [fullName(c), c.version, c.licenses.join(" | "), GROUPS[c.licenseGroup].label, c.supplier, c.purl, c.cpe, c.hashes.join(" "), ...(r.vulns ? [c.vulnCount ?? ""] : [])]);
  return [head, ...rows].map((row) => row.map(cell).join(",")).join("\r\n");
}

export function renderReport(container, r, { onLookup }) {
  container.replaceChildren();
  const comps = componentsSection(r);
  const copy = el("button", { type: "button", class: "btn btn-solid", text: "Copy summary" });
  copy.addEventListener("click", () => copyText(reportText(r), copy));
  const csv = el("button", { type: "button", class: "btn", text: "Download CSV" });
  csv.addEventListener("click", () => {
    const url = URL.createObjectURL(new Blob([toCsv(r)], { type: "text/csv;charset=utf-8" }));
    const a = el("a", { href: url, download: "sbom-components.csv" });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  });
  container.append(
    verdictCard(r),
    fieldsSection(r),
    licensesSection(r),
    vulnsSection(r, (button, box) => onLookup(button, box, () => comps.redraw())),
    comps,
    el("div", { class: "actions" }, copy, csv),
  );
}

export function renderError(container, title, words) {
  container.replaceChildren(el("section", { class: "verdict v-work" },
    el("h2", { id: "verdict-h", class: "verdict-label", text: title }),
    el("p", { class: "verdict-line", text: words }),
  ));
}
