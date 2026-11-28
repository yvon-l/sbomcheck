# Security

sbomcheck is a static page plus one Cloudflare Pages Function. It has no account, no database, no analytics and no cookies. SBOMs are read in the browser and never uploaded.

## Reporting a problem

Please don't open a public issue for a security or privacy problem. Use GitHub's private reporting instead:

https://github.com/yvon-l/sbomcheck/security/advisories/new

Include what you did, what happened, and your browser if it matters. If an SBOM file triggers it, attach a cut-down copy that shows the problem.

## What counts

- Anything from an SBOM or from OSV.dev shown as HTML or run as code, instead of plain text
- Any part of the SBOM leaving the browser other than package URLs, or leaving without someone pressing the lookup button
- Any way to make the function contact anything other than api.osv.dev, or pass back fields it shouldn't
- An SBOM that freezes or crashes the page, or makes it read files it shouldn't (XML entities, for example)
- A CSV export that a spreadsheet turns into a formula
- A report that says a field, license or vulnerability is there when it isn't, or the other way round

## Supported versions

Only what's live at sbomcheck.kimberly-wood.com. Fixes land on `main` and deploy from there.
