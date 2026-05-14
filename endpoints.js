// Endpoint extractor. Pulls URLs, API-shaped paths, and GraphQL operation names
// out of fetched JS / inline script text. Aggressively de-duplicates and filters
// asset URLs that aren't interesting for recon.

const URL_RE      = /\bhttps?:\/\/[^\s'"`<>(){}|\\^]+/g;
const API_PATH_RE = /["'`](\/(?:api|v\d+|graphql|gql|rest|internal|admin|console|backend|service|services|svc)\/[A-Za-z0-9_\-./?=&{}:%~]*)["'`]/g;
const GQL_OP_RE   = /\b(?:query|mutation|subscription)\s+([A-Z]\w{1,80})\s*[({]/g;
const WS_RE       = /\bwss?:\/\/[^\s'"`<>(){}|\\^]+/g;

const ASSET_EXT = /\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|otf|css|map|mp4|webm|mp3|wav|pdf)(?:\?|#|$)/i;

function clean(url) {
  return url.replace(/[.,;:!?'"`)>}\]]+$/, "");
}

function extract(text) {
  if (!text) return { urls: [], paths: [], gql: [], ws: [] };
  const urls = new Set(), paths = new Set(), gql = new Set(), ws = new Set();
  let m;

  URL_RE.lastIndex = 0;
  while ((m = URL_RE.exec(text)) !== null) {
    const u = clean(m[0]);
    if (u.length < 12 || u.length > 400) continue;
    if (ASSET_EXT.test(u)) continue;
    urls.add(u);
    if (urls.size > 500) break;
  }
  API_PATH_RE.lastIndex = 0;
  while ((m = API_PATH_RE.exec(text)) !== null) {
    paths.add(m[1]);
    if (paths.size > 500) break;
  }
  GQL_OP_RE.lastIndex = 0;
  while ((m = GQL_OP_RE.exec(text)) !== null) {
    gql.add(m[1]);
    if (gql.size > 200) break;
  }
  WS_RE.lastIndex = 0;
  while ((m = WS_RE.exec(text)) !== null) {
    ws.add(clean(m[0]));
    if (ws.size > 100) break;
  }
  return { urls: [...urls], paths: [...paths], gql: [...gql], ws: [...ws] };
}

function groupByHost(urls) {
  const groups = {};
  for (const u of urls) {
    try {
      const host = new URL(u).host;
      if (!groups[host]) groups[host] = [];
      groups[host].push(u);
    } catch (_) { /* ignore malformed */ }
  }
  return groups;
}

const Endpoints = { extract, groupByHost };
if (typeof window !== "undefined") window.Endpoints = Endpoints;
if (typeof module !== "undefined") module.exports = Endpoints;
