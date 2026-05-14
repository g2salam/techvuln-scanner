# TechVuln Scanner

A Chrome extension for safe website recon. You open a page, click the icon, and it tells you what's going on under the hood — without touching, changing, or attacking the site.

## What it does (in plain words)

- **Finds the tech the site uses** — frameworks, libraries, versions.
- **Warns about old/vulnerable versions** — built-in CVE list plus optional live lookups (Retire.js, OSV.dev).
- **Looks for leaked secrets** — API keys, tokens, AWS/GCP/Stripe/GitHub keys, JWTs, private keys (~124 patterns).
- **Audits security headers** — HSTS, CSP, X-Frame-Options, Referrer-Policy, and more, with a 0–100 score.
- **Checks cookies** — Secure, HttpOnly, SameSite, `__Host-`/`__Secure-` rules.
- **Spots mixed content & missing SRI** — insecure scripts/styles on HTTPS pages.
- **Logs all network requests** — method, status, headers, with a filter box.
- **Recovers source maps & endpoints** — rebuilds original source files when available, pulls out API paths, GraphQL ops, WebSocket URLs.
- **Decodes JWTs** — checks for weak settings like `alg=none`, missing expiry, etc.

## What makes it different

- 100% **passive** — only reads what the page already gives the browser. No payloads, no probing, no traffic modification.
- **Runs locally** in your browser. No telemetry, no analytics.
- Only **two opt-in network calls**: Retire.js DB and OSV.dev lookups (both can be turned off).

## What it's NOT

- Not an active scanner (no payloads/fuzzing — use Burp/Caido for that).
- Not a DOM-XSS tool (use DOM Invader).
- Not a subdomain enumerator.

## Install

1. `git clone` / unpack this directory somewhere.
2. Open `chrome://extensions` in Chrome (or Edge / Brave / any Chromium browser).
3. Toggle **Developer mode** on (top-right).
4. Click **Load unpacked** and select this folder.
5. (Optional) Pin the extension to your toolbar.

The first page load after install is what the extension sees — the SW only captures headers/requests it observed, so for a brand-new tab, **reload once** before clicking the icon.

## Tabs

| Tab | What's in it |
|---|---|
| **Findings** | Known vulnerable library versions, ranked by severity. Sources tagged: bundled (built-in DB), `OSV` (live api.osv.dev lookup, opt-in), `RETIRE.JS` (upstream Retire.js feed). `NEW` tag marks findings introduced since the last scan of this origin. |
| **Secrets** | Hits from ~124 Trufflehog/Gitleaks-style provider regexes (AWS, GCP, Azure, Stripe, GitHub PATs, Slack, OpenAI/Anthropic, MongoDB connection strings, JWTs, PEM private keys, ~70 providers total). |
| **Headers** | Audit of HSTS, CSP (parsed for `unsafe-inline`, `unsafe-eval`, missing `frame-ancestors`/`object-src`/`base-uri`), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, and version-disclosure banners. Score: 0–100. |
| **Cookies** | Set-Cookie audit: Secure / HttpOnly / SameSite, plus `__Host-` / `__Secure-` prefix rules. |
| **Resources** | Mixed content (http subresources on https pages), missing SRI on cross-origin scripts/stylesheets. |
| **Network** | Every request the page made, with method/status/MIME, click-to-expand request + response headers (Authorization / API-key / cookies included, all local). Filter box accepts `401`, `/api/`, `.json`, etc. |
| **Recon** | Source maps (with reconstructed file tree + content viewer if `sourcesContent` is shipped), endpoint extraction (URLs / `/api/` paths / GraphQL ops / WebSocket URLs), and JWTs decoded from captured `Authorization: Bearer` + named cookies. |
| **Tech** | All detected technologies with version, category, and evidence. |

## Tag legend

| Tag | Meaning |
|---|---|
| `critical` `high` `medium` `low` `info` | Severity levels. Critical = credential-grade leak or RCE; info = informational only. |
| `pass` `fail` `warn` | Audit outcome (Headers / Cookies / Resources tabs). |
| `OSV` | Finding from opt-in api.osv.dev lookup. |
| `RETIRE.JS` | Finding from upstream Retire.js DB. |
| `NEW` | New since the previous scan of this origin. |
| `In scope ✓` / `Out of scope` | Per-origin scope tag (header pill). Stored in `chrome.storage.local`, included in JSON/MD exports. |

## Settings (gear icon → options page)

| Setting | Default | What it controls |
|---|---|---|
| Retire.js vulnerability DB | on | Fetches the upstream signature feed (JSDelivr-hosted, 7-day cache). |
| Live OSV.dev lookup | **off** | Sends `(library, version)` tuples to `api.osv.dev`. Cached 7 days. |
| Fetch loaded JS | on | Re-fetches script URLs from the extension context to scan their bodies. Required for Secrets, Endpoints, Source-Map sections. Capped: 60 scripts, 2 MB each, 4 concurrent. |
| Source-map reconstruction | on | GET detected `.map` URLs, parse, surface original sources. |
| Implicit `.map` probes | on | HEAD `*.js.map` siblings for every fetched script. Disable for stealthier recon. |
| Network request capture | on | All-local request log shown in the Network tab. |

The Settings page also shows storage usage and offers per-section clear buttons (history / scope / OSV cache / Retire.js cache).

## What goes out over the network

| Destination | When | Why | Toggleable |
|---|---|---|---|
| `cdn.jsdelivr.net/gh/RetireJS/retire.js@master/repository/jsrepository-master.json` | First scan, then every 7 days | Vulnerability signature DB | yes (Retire.js setting) |
| `api.osv.dev/v1/query` | Per detected library, once per `(tech, version)` per 7 days | Vuln cross-check | yes — **off by default** |
| Origin of the target page | When **Fetch loaded JS** is on | Re-fetch script bodies for content scans | yes |
| Origin of the target page | When **Implicit `.map` probes** is on | `HEAD <script>.map` requests | yes |

Nothing else leaves the browser. No telemetry, no analytics, no extension-side logging.

## What this is *not*

- **Not an active scanner.** Doesn't intercept, replay, or modify traffic. Doesn't fire payloads. Doesn't probe `/.env`, `/.git/HEAD`, admin paths. If you need active testing, pair this with Burp Suite or Caido.
- **Not a DOM-XSS detector.** Use DOM Invader for taint tracking.
- **Not a subdomain enumerator.** Tag scope you already know; don't expect host discovery.
- **Not Trufflehog-equivalent.** ~124 secret patterns vs. their 700+ with live verification. We win on being in-browser and passive; they win on absolute coverage.

## Architecture

```
manifest.json            MV3 manifest
background.js            SW: webRequest capture (headers + all requests), settings cache

# UI
popup.html               popup chrome (8 tabs)
popup_state.js           shared App.* namespace
popup_render.js          all render*, el helper, Markdown export, scope/settings pills
popup_scan.js            scrape DOM, page-world probe, fetch+scan JS, scan orchestration
popup.js                 tab nav, event handlers, init

options.html/css/js      settings page

# Pure modules (testable in Node)
detector.js              tech-signature matcher + vuln lookup
signatures.js            ~50 hand-rolled tech fingerprints
vulnerabilities.js       bundled CVE snapshot
header_audit.js          HSTS/CSP/XFO/XCTO/Referrer/Permissions/COOP audit
cookie_audit.js          Set-Cookie + __Host-/__Secure- prefix audit
resource_audit.js        mixed content + SRI
secrets.js               regex runtime + dedupe
secrets_db.js            ~124 Trufflehog/Gitleaks-style provider patterns
sourcemaps.js            //# sourceMappingURL= + .map sibling probe
sourcemap_recon.js       fetch + decode .map, surface sources
endpoints.js             URL / /api/ / GraphQL / WS extraction
jwt.js                   base64url decode + audit (alg=none, exp, iss, aud, lifetime)
retire.js                upstream Retire.js DB loader + scan
osv.js                   opt-in OSV.dev lookup with 7-day cache
history.js               per-origin scan snapshot + diff
scope.js                 per-origin in/out-of-scope tag
settings.js              chrome.storage.local-backed config

# Tests (Node 18+ built-in test runner)
tests/*.test.js          ~60 tests across the pure modules
```

## Tests

```sh
npm test
```

Covers `detector`, `header_audit`, `cookie_audit`, `resource_audit`, `secrets` (including 0-FP adversarial regression), `jwt`, `endpoints`, `retire`, `sourcemap_recon`, `history`. No external network calls — all fixtures inline.

## Limitations

- The SW only captures headers/requests from the time it's running — first install needs a reload before the Headers / Cookies / Network tabs fill in.
- JS-content scan is capped at 60 scripts per page and 2 MB per script; very heavy SPAs will partially miss the tail.
- Inline-script DOM dump is capped at 8 KB per script (version banners only).
- Source-map reconstruction works in-popup only — close the popup, you lose the scan state. Re-open to redo.
- Strict page CSPs can still block the MAIN-world globals probe in edge cases; everything else uses ISOLATED world or extension-context fetch and is unaffected.

## Credits

- [Retire.js](https://github.com/RetireJS/retire.js) — vulnerability signature DB.
- [OSV.dev](https://osv.dev) — open-source vulnerability API.
- [Trufflehog](https://github.com/trufflesecurity/trufflehog) / [Gitleaks](https://github.com/gitleaks/gitleaks) — inspiration for secret detector regexes (re-implemented, not bundled).
- Provider key formats — public documentation from each vendor.
