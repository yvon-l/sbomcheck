# sbomcheck

See what's in a software bill of materials: its components, the licenses that come with them, whether it has the fields people expect, and any known vulnerabilities.

**Use it:** https://sbomcheck.kimberly-wood.com

SBOMs are turning up in contracts, customer questionnaires and, with the EU Cyber Resilience Act, in law. Most arrive as a few thousand lines of JSON that nobody reads. sbomcheck reads one in your browser and tells you in plain words whether it's any good and what's in it.

## What it shows

- **The fields people expect.** The US NTIA's minimum elements (who made the SBOM, when, and each component's supplier, name, version, unique identifier and dependencies), plus the hashes and licenses that newer guidance such as Germany's BSI TR-03183 adds. For each, how many components have it.
- **A verdict** in plain words. Covers the basics, Has gaps, Mostly gaps, or No components in it.
- **Licenses, grouped by what they ask of you.** Permissive, weak copyleft, strong copyleft, network copyleft, restricted, unrecognised, and none given. It reads SPDX expressions (`MIT OR GPL-2.0-only`, `WITH` exceptions) and the free-text names older tools write.
- **Known vulnerabilities**, if you ask for them, from [OSV.dev](https://osv.dev), with severity, CVE numbers and the version that fixes each one.
- **Every component** in a searchable table, filterable by license group, and a CSV download.

## Formats

- CycloneDX 1.2 to 1.6, JSON or XML
- SPDX 2.2 and 2.3, JSON or tag-value

SPDX 3 and SPDX in XML aren't supported yet; the page says so instead of guessing.

## What it can't tell you

It reads what the SBOM says. If the SBOM is wrong or incomplete, so is the report. The license shown is the one the SBOM states, which isn't always the one in the code, and the groups are a first look, not legal advice. A vulnerability match means that package and version is listed as affected; whether the vulnerable code is reachable in your product is a separate question.

## What it sends where

The SBOM never leaves your browser. If you press **Look up known vulnerabilities**, the page sends only the package URLs (`pkg:npm/lodash@4.17.20` and the like: names and versions, nothing else from the file) to this site's function on Cloudflare (`functions/api/vulns.js`), which asks OSV.dev and passes back the matches. Nothing is stored or logged. No cookies, no analytics.

## How it's built

- Parsing (`site/src/parse.js`), licenses (`site/src/licenses.js`) and the report (`site/src/report.js`) run in the browser. No AI is involved; the same file always gets the same answer.
- Everything from the SBOM or OSV.dev is shown with `textContent`, never as HTML. The only links made are to OSV.dev advisories, built from checked IDs. Links in the SBOM itself aren't shown.
- XML with a DOCTYPE is refused before it's parsed, so entity tricks have nothing to work with. Files over 50 MB and nesting deeper than 50 levels are refused or cut off.
- The function only talks to `api.osv.dev`, never follows redirects, checks every package URL against a strict pattern before sending anything, takes at most 1,000 at a time, reads at most 8 MB back, and passes back only checked, trimmed fields. Details are fetched for up to 40 advisories a lookup, to stay within Cloudflare's free plan; the rest are still listed and linked.
- CSV cells that start with `=`, `+`, `-` or `@` are prefixed so a spreadsheet won't run them.
- A strict Content Security Policy: no inline scripts or styles, and the page can only talk to its own site.

## Run it locally

```
npm install
npm run serve
```

Then open http://127.0.0.1:8788. The local server runs the same function, so lookups ask the real OSV.dev. Set `FAKE_OSV=1` to use the canned answers from the tests instead.

## Tests

```
npm test
```

Unit tests cover every format, license expressions, the report and hostile files (markup in names, XML entity bombs, deep nesting, huge input). The function's tests check what it refuses and what it passes back from a hostile advisory. Browser tests run the real page under its Content Security Policy, from file, drop and paste, and check that only package URLs leave the page.

## License

MIT. The fonts (Bricolage Grotesque, Instrument Sans, JetBrains Mono) are under the SIL Open Font License; their licenses are in `site/fonts/`.
