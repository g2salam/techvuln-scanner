// Live vulnerability lookup against OSV.dev. Opt-in only — sending tech names and
// versions to a third party reveals what the user is browsing, so we keep this
// behind a checkbox and cache aggressively (7 days per tech@version).

const OSV_ENDPOINT = "https://api.osv.dev/v1/query";
const CACHE_KEY = "osv_cache";
const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// Map detected-tech cpe -> { ecosystem, package }. Only includes techs that map
// cleanly to an OSV ecosystem; server-side software (nginx, apache, php, etc.)
// has spotty coverage and stays on the bundled DB.
const OSV_MAP = {
  jquery: { ecosystem: "npm", pkg: "jquery" },
  "jquery-ui": { ecosystem: "npm", pkg: "jquery-ui" },
  lodash: { ecosystem: "npm", pkg: "lodash" },
  moment: { ecosystem: "npm", pkg: "moment" },
  handlebars: { ecosystem: "npm", pkg: "handlebars" },
  dompurify: { ecosystem: "npm", pkg: "dompurify" },
  react: { ecosystem: "npm", pkg: "react" },
  vue: { ecosystem: "npm", pkg: "vue" },
  angularjs: { ecosystem: "npm", pkg: "angular" },
  bootstrap: { ecosystem: "npm", pkg: "bootstrap" },
  nextjs: { ecosystem: "npm", pkg: "next" }
};

async function loadCache() {
  return new Promise((resolve) => {
    chrome.storage.local.get(CACHE_KEY, (data) => resolve(data[CACHE_KEY] || {}));
  });
}

async function saveCache(cache) {
  return new Promise((resolve) => {
    chrome.storage.local.set({ [CACHE_KEY]: cache }, resolve);
  });
}

async function isEnabled() {
  return new Promise((resolve) => {
    chrome.storage.local.get("osv_enabled", (data) => resolve(Boolean(data.osv_enabled)));
  });
}

async function setEnabled(value) {
  return new Promise((resolve) => {
    chrome.storage.local.set({ osv_enabled: Boolean(value) }, resolve);
  });
}

function severityFromOsv(vuln) {
  // OSV severity is a list of CVSS strings. Map score => bucket.
  const sevList = vuln.severity || [];
  for (const s of sevList) {
    if (s.type && s.score) {
      const m = s.score.match(/\/(?:CVSS:\d+\.\d+\/)?[A-Z:\/0-9.]*$/);
      const scoreMatch = s.score.match(/(\d+\.\d+)$/);
      const score = scoreMatch ? parseFloat(scoreMatch[1]) : null;
      if (score != null) {
        if (score >= 9) return "critical";
        if (score >= 7) return "high";
        if (score >= 4) return "medium";
        return "low";
      }
    }
  }
  // Fall back to database-specific severity field if present.
  const dbSpec = (vuln.database_specific && vuln.database_specific.severity) || "";
  const s = dbSpec.toLowerCase();
  if (s.includes("crit")) return "critical";
  if (s.includes("high")) return "high";
  if (s.includes("mod") || s.includes("med")) return "medium";
  if (s.includes("low")) return "low";
  return "medium";
}

async function queryOsv(ecosystem, pkg, version) {
  const body = JSON.stringify({ package: { name: pkg, ecosystem }, version });
  const r = await fetch(OSV_ENDPOINT, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body
  });
  if (!r.ok) throw new Error("OSV " + r.status);
  const j = await r.json();
  return (j.vulns || []).map((v) => ({
    id: (v.aliases && v.aliases.find((a) => a.startsWith("CVE-"))) || v.id,
    summary: v.summary || (v.details ? v.details.slice(0, 240) : ""),
    severity: severityFromOsv(v),
    url: "https://osv.dev/vulnerability/" + v.id
  }));
}

async function osvFindingsFor(detected) {
  if (!(await isEnabled())) return [];
  const cache = await loadCache();
  const now = Date.now();
  const out = [];
  let cacheDirty = false;

  for (const tech of detected) {
    if (!tech.version) continue;
    const map = OSV_MAP[tech.cpe];
    if (!map) continue;
    const key = `${map.ecosystem}:${map.pkg}:${tech.version}`;
    let entry = cache[key];
    if (!entry || now - entry.ts > CACHE_TTL_MS) {
      try {
        const vulns = await queryOsv(map.ecosystem, map.pkg, tech.version);
        entry = { ts: now, vulns };
        cache[key] = entry;
        cacheDirty = true;
      } catch (e) {
        continue;
      }
    }
    for (const v of entry.vulns) {
      out.push({
        tech: tech.name,
        cpe: tech.cpe,
        version: tech.version,
        severity: v.severity,
        id: v.id,
        summary: v.summary,
        url: v.url,
        source: "osv"
      });
    }
  }
  if (cacheDirty) await saveCache(cache);
  return out;
}

if (typeof module !== "undefined") {
  module.exports = { osvFindingsFor, isEnabled, setEnabled, OSV_MAP };
}
