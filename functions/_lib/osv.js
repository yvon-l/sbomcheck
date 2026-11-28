// Looks package URLs up in OSV.dev, the open vulnerability database run by
// Google and the OpenSSF. This only ever talks to one fixed address, and only
// passes back the few fields the page shows, checked and trimmed.

export const OSV = "https://api.osv.dev";
export const MAX_PURLS = 1000;
export const MAX_DETAILS = 40; // Cloudflare's free plan allows 50 outbound requests per call
const TOTAL_MS = 20000;
const MAX_RESPONSE = 8 * 1024 * 1024;

export const PURL = /^pkg:[a-z][a-z0-9.+-]{0,30}\/[A-Za-z0-9._~%!$&'()*+,;=:@\/-]{1,360}$/;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/;
const ALIAS = /^(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$/i;
const SEVERITY = { LOW: "Low", MODERATE: "Medium", MEDIUM: "Medium", HIGH: "High", CRITICAL: "Critical" };

export function validPurl(p) {
  return typeof p === "string" && p.length <= 400 && PURL.test(p) && p.lastIndexOf("@") > p.lastIndexOf("/");
}

// Plain text only: no control characters, no markup worth the name, short.
function plain(v, max) {
  if (typeof v !== "string") return "";
  return v.replace(/[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
}

async function readJson(res) {
  const reader = res.body?.getReader();
  if (!reader) return null;
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_RESPONSE) { await reader.cancel(); throw new Error("too-big"); }
    chunks.push(value);
  }
  const buf = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) { buf.set(c, at); at += c.byteLength; }
  return JSON.parse(new TextDecoder().decode(buf));
}

async function call(doFetch, path, init, deadline) {
  const left = deadline - Date.now();
  if (left <= 500) throw new Error("timeout");
  const res = await doFetch(`${OSV}${path}`, { ...init, redirect: "manual", signal: AbortSignal.timeout(Math.min(left, 12000)) });
  if (!res.ok) throw new Error(`status-${res.status}`);
  return readJson(res);
}

// The versions that fix it, by package name, from the advisory's ranges.
function fixedVersions(vuln) {
  const out = {};
  for (const a of Array.isArray(vuln.affected) ? vuln.affected.slice(0, 50) : []) {
    const name = plain(a?.package?.name, 200).toLowerCase();
    if (!name) continue;
    for (const r of Array.isArray(a.ranges) ? a.ranges.slice(0, 20) : []) {
      for (const e of Array.isArray(r?.events) ? r.events.slice(0, 50) : []) {
        const f = plain(e?.fixed, 60);
        if (f && /^[A-Za-z0-9.+:~_-]+$/.test(f)) (out[name] = out[name] || []).includes(f) || out[name].push(f);
      }
    }
  }
  for (const k of Object.keys(out)) out[k] = out[k].slice(0, 8);
  return out;
}

function detailOf(v) {
  const sev = SEVERITY[String(v?.database_specific?.severity || "").toUpperCase()] || null;
  const aliases = (Array.isArray(v?.aliases) ? v.aliases : []).filter((a) => typeof a === "string" && ALIAS.test(a)).slice(0, 5);
  return {
    summary: plain(v?.summary, 300) || plain(v?.details, 300),
    severity: sev,
    aliases,
    fixed: fixedVersions(v || {}),
    withdrawn: !!v?.withdrawn,
  };
}

export async function lookUp(purls, { fetch: doFetch = fetch, now = Date.now } = {}) {
  const list = [...new Set(purls)];
  if (!list.length || list.length > MAX_PURLS || !list.every(validPurl)) return { ok: false, error: "bad-request" };
  const deadline = now() + TOTAL_MS;

  let batch;
  try {
    batch = await call(doFetch, "/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ queries: list.map((purl) => ({ package: { purl } })) }),
    }, deadline);
  } catch (e) {
    return { ok: false, error: /timeout|abort/i.test(String(e?.message || e?.name)) ? "timeout" : "unavailable" };
  }
  const results = Array.isArray(batch?.results) ? batch.results : null;
  if (!results || results.length !== list.length) return { ok: false, error: "unavailable" };

  const out = list.map((purl, i) => {
    const r = results[i] || {};
    const ids = (Array.isArray(r.vulns) ? r.vulns : []).map((v) => v?.id).filter((id) => typeof id === "string" && ID.test(id));
    return { purl, ids: [...new Set(ids)].slice(0, 200), more: !!r.next_page_token };
  });

  // Details for as many advisories as the request budget allows.
  // Taken in turn from each component, so every affected one gets some.
  const unique = [...new Set(out.flatMap((r) => r.ids))];
  const want = [];
  for (let i = 0; want.length < MAX_DETAILS && out.some((r) => r.ids.length > i); i++) {
    for (const r of out) {
      const id = r.ids[i];
      if (id && !want.includes(id)) want.push(id);
      if (want.length >= MAX_DETAILS) break;
    }
  }
  const vulns = {};
  for (let i = 0; i < want.length; i += 10) {
    const part = want.slice(i, i + 10);
    const got = await Promise.all(part.map((id) => call(doFetch, `/v1/vulns/${encodeURIComponent(id)}`, { headers: { accept: "application/json" } }, deadline).catch(() => null)));
    part.forEach((id, j) => { if (got[j]) vulns[id] = detailOf(got[j]); });
  }
  // Withdrawn advisories no longer apply.
  for (const r of out) r.ids = r.ids.filter((id) => !vulns[id]?.withdrawn);
  for (const id of Object.keys(vulns)) if (vulns[id].withdrawn) delete vulns[id];

  return { ok: true, checkedAt: new Date(now()).toISOString(), results: out, vulns, withoutDetails: Math.max(0, unique.length - want.length) };
}
