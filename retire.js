// Retire.js signature DB integration. Adopts the upstream jsrepository so we
// match thousands of (library, version, vulnerability) tuples instead of our
// hand-rolled ~50. Fetched once from JSDelivr, cached in chrome.storage for
// 7 days. Pure passive — we only run regexes against scripts the browser has
// already loaded, nothing is probed.

const RETIRE_DB_URL = "https://cdn.jsdelivr.net/gh/RetireJS/retire.js@master/repository/jsrepository-master.json";
const RETIRE_CACHE_KEY = "retire_db";
const RETIRE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

async function loadFromStorage() {
  return new Promise((r) => chrome.storage.local.get(RETIRE_CACHE_KEY, (d) => r(d[RETIRE_CACHE_KEY] || null)));
}

async function saveToStorage(db) {
  return new Promise((r) => chrome.storage.local.set({ [RETIRE_CACHE_KEY]: { ts: Date.now(), db } }, r));
}

async function loadDb() {
  const cached = await loadFromStorage();
  const fresh = cached && cached.ts && Date.now() - cached.ts < RETIRE_TTL_MS;
  if (fresh && cached.db) return { db: cached.db, fromCache: true };
  try {
    const r = await fetch(RETIRE_DB_URL, { credentials: "omit" });
    if (!r.ok) throw new Error("retire HTTP " + r.status);
    const db = await r.json();
    await saveToStorage(db);
    return { db, fromCache: false };
  } catch (e) {
    if (cached && cached.db) return { db: cached.db, fromCache: true, stale: true };
    return { db: null, error: String(e) };
  }
}

function cmpVer(a, b) {
  const pa = String(a).split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function inRange(version, atOrAbove, below) {
  if (atOrAbove && cmpVer(version, atOrAbove) < 0) return false;
  if (below && cmpVer(version, below) >= 0) return false;
  return true;
}

// Each extractor field is an array of regex source strings; group 1 is version.
function extractVersion(patterns, target) {
  if (!patterns || !target) return null;
  for (const re of patterns) {
    try {
      const m = new RegExp(re).exec(target);
      if (m && m[1]) return m[1];
    } catch (_) { /* malformed regex — skip */ }
  }
  return null;
}

function detectionsFor(libName, entry, scripts, bodies, inlineScripts) {
  if (!entry || !entry.extractors) return [];
  const seen = new Map(); // version -> evidence

  for (const url of scripts) {
    let v = extractVersion(entry.extractors.uri, url);
    if (!v) v = extractVersion(entry.extractors.filename, url);
    if (v && !seen.has(v)) seen.set(v, "url: " + url);
  }
  for (const body of bodies) {
    if (!body) continue;
    const v = extractVersion(entry.extractors.filecontent, body);
    if (v && !seen.has(v)) seen.set(v, "content match");
  }
  for (const inline of inlineScripts || []) {
    const v = extractVersion(entry.extractors.filecontent, inline);
    if (v && !seen.has(v)) seen.set(v, "inline content");
  }
  return [...seen.entries()].map(([version, evidence]) => ({ libName, version, evidence }));
}

function buildFinding(libName, version, vuln) {
  const ids = vuln.identifiers || {};
  const cve = Array.isArray(ids.CVE) && ids.CVE[0];
  const bug = ids.bug || ids.issue || ids.PR;
  const id = cve || bug || ids.summary || "retire-" + libName;
  const summary = ids.summary
    ? ids.summary
    : "Vulnerable " + libName + " version " + version + (vuln.below ? " (fixed in " + vuln.below + ")" : "");
  const url = (vuln.info && vuln.info[0])
    || (cve ? "https://nvd.nist.gov/vuln/detail/" + cve : null);
  return {
    tech: libName,
    cpe: "retire:" + libName.toLowerCase(),
    version,
    severity: vuln.severity || "medium",
    id: String(id),
    summary,
    url,
    source: "retire"
  };
}

function scan(db, scripts, bodies, inlineScripts) {
  if (!db) return { detected: [], findings: [] };
  const detected = [];
  const findings = [];
  const libs = Object.keys(db).filter((k) => k && k !== "_comment");
  for (const name of libs) {
    const entry = db[name];
    const hits = detectionsFor(name, entry, scripts, bodies, inlineScripts);
    for (const h of hits) {
      detected.push(h);
      for (const vuln of entry.vulnerabilities || []) {
        if (inRange(h.version, vuln.atOrAbove, vuln.below)) {
          findings.push(buildFinding(name, h.version, vuln));
        }
      }
    }
  }
  return { detected, findings };
}

const RetireJs = { loadDb, scan, cmpVer, inRange };
if (typeof window !== "undefined") window.RetireJs = RetireJs;
if (typeof module !== "undefined") module.exports = RetireJs;
