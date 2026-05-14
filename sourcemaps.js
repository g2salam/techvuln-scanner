// Source-map discovery. Two strategies:
//   1. Explicit directive — `//# sourceMappingURL=...` or `//@ sourceMappingURL=...`
//      at the bottom of bundled JS. Resolved relative to the script URL.
//   2. Implicit probe — HEAD `${scriptUrl}.map` (and a few common variants).
//      Many bundlers ship maps alongside even when they strip the directive.

const SOURCEMAP_DIRECTIVE = /\/[\/*][#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/g;

function fromText(text, scriptUrl) {
  if (!text) return [];
  SOURCEMAP_DIRECTIVE.lastIndex = 0;
  const out = [];
  let m;
  while ((m = SOURCEMAP_DIRECTIVE.exec(text)) !== null) {
    try {
      out.push(new URL(m[1], scriptUrl).toString());
    } catch (_) { /* relative URL with no base — skip */ }
  }
  return out;
}

async function probeImplicit(scriptUrl) {
  const candidates = [scriptUrl + ".map"];
  // Some bundlers move maps to a sibling directory.
  try {
    const u = new URL(scriptUrl);
    const path = u.pathname;
    const base = path.replace(/\.js$/i, "");
    if (base !== path) candidates.push(u.origin + base + ".js.map");
  } catch (_) { /* ignore */ }

  for (const c of candidates) {
    try {
      const r = await fetch(c, { method: "HEAD", credentials: "omit" });
      if (r.ok || r.status === 405 || r.status === 403) return c;
    } catch (_) { /* network error — skip */ }
  }
  return null;
}

const SourceMaps = { fromText, probeImplicit };
if (typeof window !== "undefined") window.SourceMaps = SourceMaps;
if (typeof module !== "undefined") module.exports = SourceMaps;
