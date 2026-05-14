// Source-map reconstructor. Source maps are JSON files that typically ship two
// useful fields:
//   - `sources`: array of original file paths (with optional `sourceRoot`)
//   - `sourcesContent`: array of original file contents, parallel to `sources`
//
// When `sourcesContent` is populated (most webpack/vite builds enable this by
// default), the .map alone is enough to reconstruct the entire client-side
// codebase. That includes server endpoints, secrets-in-comments, internal
// hostnames, and any business logic the bundle was meant to hide.
//
// All operations here are passive — we only fetch URLs the page itself
// already advertised via //# sourceMappingURL=... or via a sibling .map file.

const MAP_SIZE_CAP = 25_000_000; // 25 MB max
const XSSI_PREFIX = /^\)\]\}'?\s*/;

async function fetchMap(url) {
  try {
    const r = await fetch(url, { credentials: "omit" });
    if (!r.ok) return { url, status: r.status, error: "HTTP " + r.status };
    const text = await r.text();
    if (text.length > MAP_SIZE_CAP) return { url, error: "too large (" + text.length + " bytes)" };
    const cleaned = text.replace(XSSI_PREFIX, "");
    let map;
    try { map = JSON.parse(cleaned); } catch (e) { return { url, error: "JSON parse failed" }; }
    return { url, map };
  } catch (e) {
    return { url, error: String(e) };
  }
}

function summarize(map) {
  if (!map || !Array.isArray(map.sources)) return null;
  const root = map.sourceRoot || "";
  const files = map.sources.map((src, i) => {
    const content = (map.sourcesContent && map.sourcesContent[i]) || null;
    return {
      path: root + src,
      hasContent: content != null,
      size: content ? content.length : 0,
      content
    };
  });
  files.sort((a, b) => b.size - a.size);
  return {
    version: map.version,
    file: map.file || null,
    fileCount: files.length,
    withContent: files.filter((f) => f.hasContent).length,
    totalBytes: files.reduce((acc, f) => acc + f.size, 0),
    files
  };
}

async function reconstruct(detectedMaps) {
  // detectedMaps is an array of { url, scriptUrl, kind } from SourceMaps.fromText
  // or SourceMaps.probeImplicit. We dedupe by .map URL.
  const seen = new Set();
  const todo = [];
  for (const m of detectedMaps) {
    if (seen.has(m.url)) continue;
    seen.add(m.url);
    todo.push(m);
  }
  const out = [];
  for (const m of todo) {
    const fetched = await fetchMap(m.url);
    out.push({
      ...m,
      reconstructed: fetched.map ? summarize(fetched.map) : null,
      error: fetched.error || null
    });
  }
  return out;
}

// Iterate all sourcesContent strings across reconstructed maps. Used by the
// popup to feed reconstructed sources back through the secrets scanner.
function iterateSources(reconstructedMaps) {
  const out = [];
  for (const m of reconstructedMaps) {
    if (!m.reconstructed) continue;
    for (const f of m.reconstructed.files) {
      if (f.content) out.push({ path: f.path, content: f.content, mapUrl: m.url });
    }
  }
  return out;
}

const SourceMapRecon = { fetchMap, summarize, reconstruct, iterateSources };
if (typeof window !== "undefined") window.SourceMapRecon = SourceMapRecon;
if (typeof module !== "undefined") module.exports = SourceMapRecon;
