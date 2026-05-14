// Scan orchestration. Reads settings + page state, invokes audit modules,
// fetches script bodies for the JS-content scan, reconstructs source maps,
// joins Retire.js + OSV findings, and pushes results back into App.* state +
// the DOM (via popup_render.js).

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function sendBg(msg) {
  return new Promise((resolve) => chrome.runtime.sendMessage(msg, resolve));
}

async function scrapeDOM(tabId) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    world: "ISOLATED",
    func: () => {
      const scripts = [];
      const inlineScripts = [];
      const resources = [];
      for (const s of document.scripts) {
        if (s.src) {
          scripts.push(s.src);
          resources.push({
            kind: "script", url: s.src,
            integrity: s.integrity || "", crossorigin: s.crossOrigin || ""
          });
        } else if (s.textContent) {
          inlineScripts.push(s.textContent.slice(0, 8192));
        }
      }
      for (const l of document.querySelectorAll('link[rel~="stylesheet"]')) {
        if (l.href) resources.push({
          kind: "stylesheet", url: l.href,
          integrity: l.integrity || "", crossorigin: l.crossOrigin || ""
        });
      }
      for (const i of document.querySelectorAll("iframe[src]")) {
        resources.push({ kind: "iframe", url: i.src });
      }
      const metas = {};
      for (const m of document.querySelectorAll("meta[name]")) {
        metas[m.getAttribute("name").toLowerCase()] = m.getAttribute("content") || "";
      }
      const html = document.documentElement.outerHTML.slice(0, 500000);
      const cookies = document.cookie ? document.cookie.split(/;\s*/) : [];
      return { scripts, inlineScripts, resources, metas, html, cookies, pageUrl: location.href };
    }
  });
  return results[0] && results[0].result;
}

async function probeGlobals(tabId, paths) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    world: "MAIN",
    args: [paths],
    func: (paths) => {
      const out = {};
      for (const path of paths) {
        try {
          const parts = path.split(".");
          let cur = window;
          for (const p of parts) {
            if (cur == null) break;
            cur = cur[p];
          }
          if (cur == null) out[path] = null;
          else if (typeof cur === "string" || typeof cur === "number" || typeof cur === "boolean") out[path] = String(cur);
          else out[path] = true;
        } catch (_) { out[path] = null; }
      }
      return out;
    }
  });
  return (results[0] && results[0].result) || {};
}

async function pLimit(n, items, fn) {
  const out = new Array(items.length);
  let cursor = 0;
  async function worker() {
    while (true) {
      const i = cursor++;
      if (i >= items.length) return;
      out[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, worker));
  return out;
}

async function fetchBody(url) {
  try {
    const r = await fetch(url, { credentials: "omit" });
    if (!r.ok) return { url, status: r.status, body: null };
    const text = await r.text();
    return { url, status: r.status, body: text.length > App.SCRIPT_BODY_CAP ? text.slice(0, App.SCRIPT_BODY_CAP) : text };
  } catch (_) {
    return { url, status: 0, body: null };
  }
}

function collectGlobalExprs() {
  const set = new Set();
  for (const sig of SIGNATURES) {
    if (sig.global) set.add(sig.global);
    if (sig.globalVersion) set.add(sig.globalVersion);
  }
  return Array.from(set);
}

function collectJwts(requests) {
  const tokens = [];
  for (const r of requests) tokens.push(...JWT.fromRequest(r));
  return JWT.dedupe(tokens);
}

async function scanJsContent(scriptUrls, inlineScripts) {
  const bodies = await pLimit(App.SCRIPT_FETCH_CONCURRENCY, scriptUrls.slice(0, App.SCRIPT_FETCH_LIMIT), fetchBody);

  const allSecrets = [];
  for (const s of inlineScripts || []) allSecrets.push(...Secrets.scanText(s, "(inline script)"));

  const allMaps = [];
  const allEndpoints = { urls: new Set(), paths: new Set(), gql: new Set(), ws: new Set() };

  for (const b of bodies) {
    if (!b || !b.body) continue;
    allSecrets.push(...Secrets.scanText(b.body, b.url));
    for (const map of SourceMaps.fromText(b.body, b.url)) {
      allMaps.push({ kind: "explicit", url: map, scriptUrl: b.url });
    }
    const ext = Endpoints.extract(b.body);
    for (const u of ext.urls)  allEndpoints.urls.add(u);
    for (const p of ext.paths) allEndpoints.paths.add(p);
    for (const g of ext.gql)   allEndpoints.gql.add(g);
    for (const w of ext.ws)    allEndpoints.ws.add(w);
  }

  if (App.SETTINGS && App.SETTINGS.sourcemap_probe_enabled) {
    const implicit = await pLimit(App.SCRIPT_FETCH_CONCURRENCY, bodies.filter(b => b && b.body), async (b) => {
      const r = await SourceMaps.probeImplicit(b.url);
      return r ? { kind: "implicit", url: r, scriptUrl: b.url } : null;
    });
    for (const i of implicit) if (i && !allMaps.some(m => m.url === i.url)) allMaps.push(i);
  }

  const reconstructed = (App.SETTINGS && App.SETTINGS.sourcemap_recon_enabled)
    ? await SourceMapRecon.reconstruct(allMaps)
    : allMaps.map((m) => ({ ...m, reconstructed: null }));

  for (const src of SourceMapRecon.iterateSources(reconstructed)) {
    allSecrets.push(...Secrets.scanText(src.content, src.path + " (via " + src.mapUrl + ")"));
    const ext = Endpoints.extract(src.content);
    for (const u of ext.urls)  allEndpoints.urls.add(u);
    for (const p of ext.paths) allEndpoints.paths.add(p);
    for (const g of ext.gql)   allEndpoints.gql.add(g);
    for (const w of ext.ws)    allEndpoints.ws.add(w);
  }

  return {
    secrets: Secrets.dedupe(allSecrets),
    sourceMaps: reconstructed,
    bodies,
    endpoints: {
      grouped: Endpoints.groupByHost([...allEndpoints.urls]),
      paths: [...allEndpoints.paths],
      gql: [...allEndpoints.gql],
      ws: [...allEndpoints.ws]
    }
  };
}

function hostOf(u) { try { return new URL(u).host; } catch (_) { return "(unknown)"; } }

async function scan() {
  const tab = await getActiveTab();
  if (!tab || !tab.url || !/^https?:/i.test(tab.url)) {
    renderError("This page can't be scanned. Open an http(s) page and try again.");
    return;
  }
  document.getElementById("target").textContent = tab.url;
  try { App.CURRENT_ORIGIN = new URL(tab.url).origin; } catch (_) { App.CURRENT_ORIGIN = ""; }
  await renderScopeBtn();

  App.SETTINGS = await Settings.load();
  const [headerEntry, dom, globals, requests, retireLoad] = await Promise.all([
    sendBg({ type: "getHeaders", tabId: tab.id }),
    scrapeDOM(tab.id).catch(() => null),
    probeGlobals(tab.id, collectGlobalExprs()).catch(() => ({})),
    App.SETTINGS.network_capture_enabled
      ? sendBg({ type: "getRequests", tabId: tab.id }).catch(() => [])
      : Promise.resolve([]),
    App.SETTINGS.retire_enabled
      ? RetireJs.loadDb().catch(() => ({ db: null }))
      : Promise.resolve({ db: null })
  ]);
  renderSettingsSummary();

  App.LAST_REQUESTS = requests || [];

  const headers = (headerEntry && headerEntry.headers) || {};
  const setCookies = (headerEntry && headerEntry.cookies) || [];

  const ctx = {
    headers,
    cookies: setCookies.concat((dom && dom.cookies) || []),
    scripts: (dom && dom.scripts) || [],
    inlineScripts: (dom && dom.inlineScripts) || [],
    html: (dom && dom.html) || "",
    metas: (dom && dom.metas) || {},
    globals: globals || {}
  };

  const detected = detect(SIGNATURES, ctx);
  const bundledFindings = findVulns(detected, VULN_DB, NO_VERSION_HINTS).map(f => ({ ...f, source: "bundled" }));
  let osvFindings = [];
  if (App.SETTINGS.osv_enabled) {
    try { osvFindings = await osvFindingsFor(detected); } catch (_) { osvFindings = []; }
  }
  const seen = new Map();
  for (const f of bundledFindings) seen.set(f.cpe + ":" + f.id, f);
  for (const f of osvFindings) seen.set(f.cpe + ":" + f.id, f);
  const findings = Array.from(seen.values());

  const headerResults = auditHeaders(headers, tab.url);
  const headerScore = scoreHeaders(headerResults);
  const cookieResults = auditCookies(setCookies, tab.url);
  const resourceFindings = auditResources(tab.url, (dom && dom.resources) || []);

  const previous = App.CURRENT_ORIGIN ? await getPrevious(App.CURRENT_ORIGIN) : null;
  const diffResult = diff(previous, { detected, findings, headerScore });
  const newCpes = new Set(diffResult.newTech || []);
  const newFindingIds = new Set(diffResult.newFindings || []);

  renderVulns(findings, newFindingIds);
  renderHeaders(headerResults);
  renderCookies(cookieResults);
  renderResources(resourceFindings);
  renderTech(detected, newCpes);
  renderDiff(diffResult);
  renderNetwork(App.LAST_REQUESTS, document.getElementById("network-filter").value);
  renderSummary(detected, findings, headerScore, 0);

  let jsScan;
  if (App.SETTINGS.js_fetch_enabled) {
    renderSecrets([], "Scanning " + Math.min(ctx.scripts.length, App.SCRIPT_FETCH_LIMIT) + " external scripts…");
    jsScan = await scanJsContent(ctx.scripts, ctx.inlineScripts);
  } else {
    renderSecrets([], "JS content fetch disabled in settings.");
    jsScan = { secrets: [], sourceMaps: [], bodies: [], endpoints: { grouped: {}, paths: [], gql: [], ws: [] } };
  }

  if (retireLoad && retireLoad.db) {
    const bodyTexts = (jsScan.bodies || []).map((b) => b && b.body).filter(Boolean);
    const retireScan = RetireJs.scan(retireLoad.db, ctx.scripts, bodyTexts, ctx.inlineScripts);
    for (const f of retireScan.findings) {
      const key = f.cpe + ":" + f.id;
      if (!seen.has(key)) seen.set(key, f);
    }
  }
  const finalFindings = Array.from(seen.values());

  // Inline scripts: source-map directives + endpoints (cheap, do unconditionally).
  for (const s of ctx.inlineScripts) {
    for (const map of SourceMaps.fromText(s, tab.url)) {
      jsScan.sourceMaps.push({ kind: "explicit", url: map, scriptUrl: "(inline)" });
    }
    const ext = Endpoints.extract(s);
    for (const u of ext.urls) {
      const h = hostOf(u);
      jsScan.endpoints.grouped[h] = (jsScan.endpoints.grouped[h] || []).concat(u);
    }
    for (const g of ext.gql) jsScan.endpoints.gql.push(g);
    for (const w of ext.ws) jsScan.endpoints.ws.push(w);
  }

  const jwts = collectJwts(App.LAST_REQUESTS);
  renderVulns(finalFindings, newFindingIds);
  renderSecrets(jsScan.secrets, "Scanned " + ctx.scripts.length + " scripts (capped at " + App.SCRIPT_FETCH_LIMIT + ")" +
    (retireLoad && retireLoad.db ? "; Retire.js DB loaded" + (retireLoad.fromCache ? " (cached)" : "") + "." : "; Retire.js DB unavailable."));
  renderSourceMaps(jsScan.sourceMaps);
  renderEndpoints(jsScan.endpoints.grouped, jsScan.endpoints.gql, jsScan.endpoints.ws);
  renderJwts(jwts);
  renderSummary(detected, finalFindings, headerScore, jsScan.secrets.length);

  const scopeInfo = App.CURRENT_ORIGIN ? await Scope.get(App.CURRENT_ORIGIN) : null;

  App.LAST_REPORT = {
    target: tab.url,
    scannedAt: Date.now(),
    scope: scopeInfo,
    headerScore,
    detected,
    findings: finalFindings,
    headers: headerResults,
    cookies: cookieResults,
    resources: resourceFindings,
    secrets: jsScan.secrets,
    sourceMaps: jsScan.sourceMaps.map((m) => ({
      url: m.url, scriptUrl: m.scriptUrl, kind: m.kind,
      fileCount: m.reconstructed ? m.reconstructed.fileCount : 0,
      withContent: m.reconstructed ? m.reconstructed.withContent : 0,
      totalBytes: m.reconstructed ? m.reconstructed.totalBytes : 0,
      sources: m.reconstructed ? m.reconstructed.files.map((f) => f.path) : []
    })),
    endpoints: jsScan.endpoints.grouped,
    gqlOps: jsScan.endpoints.gql,
    jwts,
    requestCount: App.LAST_REQUESTS.length,
    diff: diffResult
  };

  if (App.CURRENT_ORIGIN) {
    try { await recordScan(App.CURRENT_ORIGIN, { detected, findings: finalFindings, headerScore }); } catch (_) { /* ignore */ }
  }
}
