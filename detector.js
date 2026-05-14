// Detection + vulnerability matching. Pure functions — called from popup.js
// after it has gathered pageContext (headers, cookies, html, scripts, metas, globals).

function parseVersion(v) {
  if (typeof v !== "string") return null;
  const m = v.match(/(\d+(?:\.\d+){0,3})/);
  if (!m) return null;
  return m[1].split(".").map((n) => parseInt(n, 10));
}

function cmpVersion(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return null;
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function versionSatisfies(version, bound) {
  if (bound.lt && !(cmpVersion(version, bound.lt) < 0)) return false;
  if (bound.lte && !(cmpVersion(version, bound.lte) <= 0)) return false;
  if (bound.gt && !(cmpVersion(version, bound.gt) > 0)) return false;
  if (bound.gte && !(cmpVersion(version, bound.gte) >= 0)) return false;
  if (bound.eq && cmpVersion(version, bound.eq) !== 0) return false;
  return true;
}

function runRegex(rx, text) {
  if (!rx || !text) return null;
  const m = text.match(rx);
  if (!m) return null;
  return { matched: true, version: m[1] || null };
}

function detect(signatures, ctx) {
  const found = new Map();

  function record(sig, version, evidence) {
    const cur = found.get(sig.cpe);
    if (cur) {
      if (!cur.version && version) cur.version = version;
      cur.evidence.push(evidence);
      return;
    }
    found.set(sig.cpe, {
      cpe: sig.cpe,
      name: sig.name,
      category: sig.category,
      version: version || null,
      evidence: [evidence]
    });
  }

  for (const sig of signatures) {
    // Headers
    if (sig.headers && ctx.headers) {
      for (const [h, rx] of Object.entries(sig.headers)) {
        const val = ctx.headers[h];
        const r = runRegex(rx, val);
        if (r) record(sig, r.version, `header: ${h}: ${val}`);
      }
    }
    // Cookies
    if (sig.cookies && ctx.cookies) {
      for (const c of ctx.cookies) {
        const r = runRegex(sig.cookies, c);
        if (r) record(sig, r.version, `cookie: ${c.split(";")[0]}`);
      }
    }
    // Script sources
    if (sig.scriptSrc && ctx.scripts) {
      for (const s of ctx.scripts) {
        const r = runRegex(sig.scriptSrc, s);
        if (r) record(sig, r.version, `script: ${s}`);
      }
    }
    // Inline script bodies (version banners in bundled libs)
    if (sig.scriptText && ctx.inlineScripts) {
      for (const t of ctx.inlineScripts) {
        const r = runRegex(sig.scriptText, t);
        if (r) record(sig, r.version, "inline-script banner");
      }
    }
    // HTML body
    if (sig.html && ctx.html) {
      const r = runRegex(sig.html, ctx.html);
      if (r) record(sig, r.version, "html marker");
    }
    // Meta tags
    if (sig.meta && ctx.metas) {
      for (const [n, rx] of Object.entries(sig.meta)) {
        const content = ctx.metas[n.toLowerCase()];
        if (!content) continue;
        const r = runRegex(rx, content);
        if (r) record(sig, r.version, `<meta name="${n}" content="${content}">`);
      }
    }
    // Page-world globals
    if (sig.global && ctx.globals && ctx.globals[sig.global]) {
      record(sig, null, `global: ${sig.global}`);
    }
    if (sig.globalVersion && ctx.globals && ctx.globals[sig.globalVersion]) {
      const v = ctx.globals[sig.globalVersion];
      record(sig, typeof v === "string" ? v : null, `global: ${sig.globalVersion} = ${v}`);
    }
  }

  return Array.from(found.values());
}

function findVulns(detected, vulnDb, noVersionHints) {
  const out = [];
  for (const tech of detected) {
    const entries = vulnDb[tech.cpe] || [];
    let matched = 0;
    if (tech.version) {
      for (const v of entries) {
        if (versionSatisfies(tech.version, v)) {
          out.push({
            tech: tech.name,
            cpe: tech.cpe,
            version: tech.version,
            severity: v.severity,
            id: v.id,
            summary: v.summary,
            url: v.url
          });
          matched++;
        }
      }
    }
    if (!tech.version && noVersionHints[tech.cpe]) {
      out.push({
        tech: tech.name,
        cpe: tech.cpe,
        version: null,
        severity: "info",
        id: "version-unknown",
        summary: noVersionHints[tech.cpe],
        url: null
      });
    }
  }
  return out;
}

if (typeof module !== "undefined") {
  module.exports = { detect, findVulns, cmpVersion, versionSatisfies };
}
