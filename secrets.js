// Secrets scanner runtime. The pattern catalogue lives in `secrets_db.js` —
// keeping data and code separate makes it easy to grow the catalogue without
// touching scan logic. This file just compiles patterns into RegExp objects,
// runs them over text, and deduplicates hits.

function getDb() {
  if (typeof window !== "undefined" && window.SECRETS_DB) return window.SECRETS_DB;
  if (typeof module !== "undefined") {
    try { return require("./secrets_db.js"); } catch (_) { /* not in node */ }
  }
  return [];
}

function scanText(text, source) {
  if (!text) return [];
  const db = getDb();
  const out = [];
  for (const p of db) {
    if (!p.re) continue;
    p.re.lastIndex = 0;
    let m;
    while ((m = p.re.exec(text)) !== null) {
      // Guard against zero-width matches in /g mode (would infinite-loop).
      if (m.index === p.re.lastIndex) p.re.lastIndex++;
      const value = p.group != null ? m[p.group] : m[0];
      if (!value) continue;
      out.push({
        id: p.id,
        name: p.name,
        severity: p.severity,
        value: value.length > 96 ? value.slice(0, 96) + "…" : value,
        source: source || "(unknown)"
      });
      if (out.length > 500) return out;
    }
  }
  return out;
}

function dedupe(findings) {
  const seen = new Set();
  const out = [];
  for (const f of findings) {
    const key = f.id + "::" + f.value;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

const Secrets = { scanText, dedupe, getDb };
if (typeof window !== "undefined") window.Secrets = Secrets;
if (typeof module !== "undefined") module.exports = Secrets;
