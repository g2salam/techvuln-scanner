// All UI rendering for the popup. Pure: every function takes its data via
// arguments. Reads `App.SEVERITY_ORDER` for sorting; otherwise stateless.

function sevRank(s) {
  const i = App.SEVERITY_ORDER.indexOf(s);
  return i < 0 ? 99 : i;
}

function el(tag, opts = {}, ...children) {
  const e = document.createElement(tag);
  if (opts.cls) e.className = opts.cls;
  if (opts.text != null) e.textContent = opts.text;
  if (opts.attrs) for (const [k, v] of Object.entries(opts.attrs)) e.setAttribute(k, v);
  if (opts.html != null) e.innerHTML = opts.html;
  if (opts.title != null) e.title = opts.title;
  for (const c of children) if (c) e.appendChild(c);
  return e;
}

function renderError(msg) {
  document.body.innerHTML = "";
  document.body.appendChild(el("div", { cls: "error", text: msg }));
}

function setEmpty(container, text) {
  container.innerHTML = "";
  container.appendChild(el("div", { cls: "empty", text }));
}

function fmtBytes(n) {
  if (n == null) return "?";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(2) + " MB";
}

// ---- Renderers ----------------------------------------------------------

function renderTech(detected, newCpes) {
  const list = document.getElementById("tech-list");
  list.innerHTML = "";
  if (!detected.length) return setEmpty(list, "No known technologies fingerprinted on this page.");
  detected.sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
  for (const t of detected) {
    const card = el("div", { cls: "card" });
    const left = el("div", {},
      el("span", { cls: "name", text: t.name }),
      el("span", { cls: "cat", text: " · " + t.category })
    );
    if (newCpes.has(t.cpe)) left.appendChild(el("span", { cls: "tag new", text: "NEW" }));
    const row = el("div", { cls: "row" });
    row.appendChild(left);
    if (t.version) row.appendChild(el("span", { cls: "ver", text: t.version }));
    card.appendChild(row);
    card.appendChild(el("div", { cls: "evidence", text: t.evidence.slice(0, 3).join(" | ") }));
    list.appendChild(card);
  }
}

function renderVulns(findings, newIds) {
  const list = document.getElementById("vulns-list");
  list.innerHTML = "";
  if (!findings.length) return setEmpty(list, "No known-vulnerable versions detected.");
  findings.sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  for (const v of findings) {
    const card = el("div", { cls: "card" });
    const left = el("div", {},
      el("span", { cls: "tag " + v.severity, text: v.severity }),
      el("span", { text: " " + v.tech + (v.version ? " " + v.version : "") })
    );
    if (v.source === "osv") left.appendChild(el("span", { cls: "tag osv", text: "OSV" }));
    if (v.source === "retire") left.appendChild(el("span", { cls: "tag retire", text: "RETIRE.JS" }));
    if (newIds.has(v.cpe + ":" + v.id)) left.appendChild(el("span", { cls: "tag new", text: "NEW" }));
    const row = el("div", { cls: "row" });
    row.appendChild(left);
    row.appendChild(el("span", { cls: "ver", text: v.id }));
    card.appendChild(row);
    card.appendChild(el("div", { cls: "summary", text: v.summary }));
    if (v.url) card.appendChild(el("a", { attrs: { href: v.url, target: "_blank", rel: "noopener" }, text: "Reference" }));
    list.appendChild(card);
  }
}

function renderHeaders(headerResults) {
  const list = document.getElementById("headers-list");
  list.innerHTML = "";
  if (!headerResults || !headerResults.length) {
    return setEmpty(list, "No response headers captured. Reload the page after enabling the extension.");
  }
  for (const r of headerResults) {
    const card = el("div", { cls: "card" });
    const row = el("div", { cls: "row" });
    row.appendChild(el("div", {},
      el("span", { cls: "tag " + r.status, text: r.status }),
      el("span", { text: " " + r.name })
    ));
    card.appendChild(row);
    if (r.message) card.appendChild(el("div", { cls: "summary", text: r.message }));
    if (r.value) card.appendChild(el("div", { cls: "evidence", text: r.value }));
    if (r.recommendation) card.appendChild(el("div", { cls: "rec", text: "→ " + r.recommendation }));
    list.appendChild(card);
  }
}

function renderCookies(cookieResults) {
  const list = document.getElementById("cookies-list");
  list.innerHTML = "";
  if (!cookieResults || !cookieResults.length) {
    return setEmpty(list, "No Set-Cookie headers captured. Reload the page after enabling the extension.");
  }
  for (const c of cookieResults) {
    const card = el("div", { cls: "card" });
    const row = el("div", { cls: "row" });
    row.appendChild(el("div", {},
      el("span", { cls: "tag " + c.status, text: c.status }),
      el("span", { text: " " + c.name })
    ));
    const flags = [];
    if ("secure" in c.attrs) flags.push("Secure");
    if ("httponly" in c.attrs) flags.push("HttpOnly");
    if ("samesite" in c.attrs) flags.push("SameSite=" + c.attrs["samesite"]);
    row.appendChild(el("span", { cls: "ver", text: flags.join(" ") || "—" }));
    card.appendChild(row);
    if (c.issues.length) {
      const ul = el("ul", { cls: "cookie-issues" });
      for (const i of c.issues) ul.appendChild(el("li", { cls: i.status, text: i.text }));
      card.appendChild(ul);
    }
    list.appendChild(card);
  }
}

function renderResources(resourceFindings) {
  const list = document.getElementById("resources-list");
  list.innerHTML = "";
  if (!resourceFindings || !resourceFindings.length) {
    return setEmpty(list, "No mixed-content or missing-SRI issues detected.");
  }
  for (const r of resourceFindings) {
    const card = el("div", { cls: "card" });
    const row = el("div", { cls: "row" });
    row.appendChild(el("div", {},
      el("span", { cls: "tag " + r.status, text: r.status }),
      el("span", { text: " " + r.kind })
    ));
    row.appendChild(el("span", { cls: "ver", text: r.type }));
    card.appendChild(row);
    card.appendChild(el("div", { cls: "summary", text: r.message }));
    card.appendChild(el("div", { cls: "evidence", text: r.url }));
    list.appendChild(card);
  }
}

function renderSecrets(secrets, status) {
  const list = document.getElementById("secrets-list");
  document.getElementById("secrets-status").textContent = status || "";
  list.innerHTML = "";
  if (!secrets.length) return setEmpty(list, "No secrets matched the bundled patterns.");
  secrets.sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  for (const s of secrets) {
    const card = el("div", { cls: "card" });
    const row = el("div", { cls: "row" });
    row.appendChild(el("div", {},
      el("span", { cls: "tag " + s.severity, text: s.severity }),
      el("span", { text: " " + s.name })
    ));
    row.appendChild(el("span", { cls: "ver", text: s.id }));
    card.appendChild(row);
    card.appendChild(el("div", { cls: "evidence", text: s.value }));
    card.appendChild(el("div", { cls: "summary", text: "from " + s.source }));
    list.appendChild(card);
  }
}

function renderSourceMaps(maps) {
  const list = document.getElementById("sourcemaps-list");
  list.innerHTML = "";
  if (!maps.length) return setEmpty(list, "No source maps discovered.");
  for (const m of maps) {
    const card = el("div", { cls: "card" });
    const row = el("div", { cls: "row" });
    let hostLabel = m.url;
    try { hostLabel = new URL(m.url).host; } catch (_) { /* ignore */ }
    row.appendChild(el("div", {},
      el("span", { cls: "tag " + (m.kind === "explicit" ? "fail" : "warn"), text: m.kind }),
      el("span", { text: " " + hostLabel })
    ));
    card.appendChild(row);
    card.appendChild(el("div", { cls: "evidence", text: m.url }));
    card.appendChild(el("div", { cls: "summary", text: "From script: " + m.scriptUrl }));
    card.appendChild(el("a", { attrs: { href: m.url, target: "_blank", rel: "noopener" }, text: "Open .map" }));

    if (m.error) {
      card.appendChild(el("div", { cls: "summary", text: "Reconstruct failed: " + m.error }));
    } else if (m.reconstructed) {
      const s = m.reconstructed;
      const summary = el("div", { cls: "map-summary" });
      summary.appendChild(el("span", { html: "<b>" + s.fileCount + "</b> files" }));
      summary.appendChild(el("span", { html: "<b>" + s.withContent + "</b> with content" }));
      summary.appendChild(el("span", { html: "<b>" + fmtBytes(s.totalBytes) + "</b> reconstructed" }));
      card.appendChild(summary);

      if (s.files.length) {
        const ul = el("ul", { cls: "map-files" });
        for (const f of s.files.slice(0, 200)) {
          const li = el("li");
          li.appendChild(el("span", { text: f.path || "(anonymous)", title: f.path }));
          li.appendChild(el("span", { cls: "size", text: f.hasContent ? fmtBytes(f.size) : "no content" }));
          if (f.content) {
            const pre = el("div", { cls: "map-content" });
            const lines = f.content.split("\n");
            pre.textContent = lines.length > 600
              ? lines.slice(0, 600).join("\n") + "\n... (" + (lines.length - 600) + " more lines — open the .map for the full file)"
              : f.content;
            li.addEventListener("click", () => pre.classList.toggle("open"));
            ul.appendChild(li);
            ul.appendChild(pre);
          } else {
            ul.appendChild(li);
          }
        }
        card.appendChild(ul);
      }
    }
    list.appendChild(card);
  }
}

function renderEndpoints(grouped, gqlOps, wsList) {
  const list = document.getElementById("endpoints-list");
  list.innerHTML = "";
  const hosts = Object.keys(grouped).sort();
  if (!hosts.length && !gqlOps.length && !wsList.length) {
    return setEmpty(list, "No interesting URLs or paths extracted from loaded JS.");
  }
  for (const host of hosts) {
    const group = el("div", { cls: "endpoint-group" });
    group.appendChild(el("div", { cls: "host", text: host + " (" + grouped[host].length + ")" }));
    const ul = el("ul");
    for (const u of grouped[host].slice(0, 30)) {
      const li = el("li");
      li.appendChild(el("a", { attrs: { href: u, target: "_blank", rel: "noopener" }, text: u }));
      ul.appendChild(li);
    }
    group.appendChild(ul);
    list.appendChild(group);
  }
  if (gqlOps.length) {
    const group = el("div", { cls: "endpoint-group" });
    group.appendChild(el("div", { cls: "host", text: "GraphQL operations (" + gqlOps.length + ")" }));
    const ul = el("ul");
    for (const op of gqlOps.slice(0, 60)) ul.appendChild(el("li", { text: op }));
    group.appendChild(ul);
    list.appendChild(group);
  }
  if (wsList.length) {
    const group = el("div", { cls: "endpoint-group" });
    group.appendChild(el("div", { cls: "host", text: "WebSocket URLs (" + wsList.length + ")" }));
    const ul = el("ul");
    for (const w of wsList.slice(0, 30)) ul.appendChild(el("li", { text: w }));
    group.appendChild(ul);
    list.appendChild(group);
  }
}

function renderJwts(tokens) {
  const list = document.getElementById("jwts-list");
  list.innerHTML = "";
  if (!tokens.length) return setEmpty(list, "No JWTs observed in captured request headers.");
  for (const t of tokens) {
    const card = el("div", { cls: "card" });
    const row = el("div", { cls: "row" });
    row.appendChild(el("div", {},
      el("span", { cls: "tag " + t.status, text: t.status }),
      el("span", { text: " " + t.where })
    ));
    row.appendChild(el("span", { cls: "ver", text: (t.header && t.header.alg) || "?" }));
    card.appendChild(row);
    if (t.issues.length) {
      const ul = el("ul", { cls: "cookie-issues" });
      for (const i of t.issues) ul.appendChild(el("li", { cls: i.status, text: i.text }));
      card.appendChild(ul);
    }
    const decoded = JSON.stringify({ header: t.header, payload: t.payload }, null, 2);
    card.appendChild(el("pre", { cls: "jwt-payload", text: decoded }));
    card.appendChild(el("div", { cls: "summary", text: "Seen on " + t.url }));
    list.appendChild(card);
  }
}

function renderNetwork(requests, filterText) {
  const list = document.getElementById("network-list");
  list.innerHTML = "";
  document.getElementById("count-requests").textContent = requests.length + " reqs";
  if (!requests.length) return setEmpty(list, "No requests captured yet — reload the page after enabling the extension.");

  const filter = (filterText || "").toLowerCase().trim();
  const filtered = !filter ? requests : requests.filter((r) => {
    const s = (r.method + " " + r.url + " " + r.status + " " + (r.responseHeaders && r.responseHeaders["content-type"] || "")).toLowerCase();
    return s.includes(filter);
  });

  if (!filtered.length) return setEmpty(list, "No requests match the filter.");

  for (const r of filtered.slice(-200).reverse()) {
    const sClass = r.status ? "s" + Math.floor(r.status / 100) : "";
    const row = el("div", { cls: "req " + sClass });
    row.appendChild(el("span", { cls: "method", text: r.method || "?" }));
    row.appendChild(el("span", { cls: "status", text: r.status || "—" }));
    row.appendChild(el("span", { cls: "url", text: r.url, title: r.url }));
    const mime = (r.responseHeaders && r.responseHeaders["content-type"] || "").split(";")[0];
    row.appendChild(el("span", { cls: "mime", text: mime.split("/").pop() || r.type }));

    const detail = el("div", { cls: "req-detail" });
    const lines = [];
    lines.push("> " + r.method + " " + r.url);
    for (const h of r.requestHeaders || []) lines.push("> " + h.name + ": " + h.value);
    lines.push("");
    lines.push("< " + (r.statusLine || r.status));
    for (const [k, v] of Object.entries(r.responseHeaders || {})) lines.push("< " + k + ": " + v);
    detail.textContent = lines.join("\n");

    row.addEventListener("click", () => row.classList.toggle("open"));
    list.appendChild(row);
    list.appendChild(detail);
  }
}

function renderSummary(detected, findings, headerScore, secretsCount) {
  document.getElementById("summary").classList.remove("hidden");
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  document.getElementById("count-tech").textContent = detected.length + " tech";
  for (const s of Object.keys(counts)) document.getElementById("count-" + s).textContent = counts[s] + " " + s;
  const hs = document.getElementById("header-score");
  hs.textContent = "Headers: " + headerScore + "/100";
  hs.className = "pill " + (headerScore >= 80 ? "sev-low" : headerScore >= 50 ? "sev-medium" : "sev-critical");
  document.getElementById("count-secrets").textContent = secretsCount + " secrets";
}

function renderDiff(diffResult) {
  const banner = document.getElementById("diff-banner");
  if (!diffResult || diffResult.isFirstVisit) { banner.classList.add("hidden"); return; }
  const parts = [];
  if (diffResult.newTech.length) parts.push(diffResult.newTech.length + " new tech");
  if (diffResult.removedTech.length) parts.push(diffResult.removedTech.length + " removed");
  if (diffResult.newFindings.length) parts.push(diffResult.newFindings.length + " new findings");
  if (diffResult.headerDelta != null && diffResult.headerDelta !== 0) {
    parts.push("headers " + (diffResult.headerDelta > 0 ? "+" : "") + diffResult.headerDelta);
  }
  if (!parts.length) { banner.classList.add("hidden"); return; }
  banner.textContent = "Since last visit: " + parts.join(", ");
  banner.classList.remove("hidden");
}

function renderSettingsSummary() {
  const el2 = document.getElementById("settings-summary");
  if (!el2 || !App.SETTINGS) return;
  const enabled = [];
  if (App.SETTINGS.retire_enabled) enabled.push("Retire");
  if (App.SETTINGS.osv_enabled) enabled.push("OSV");
  if (App.SETTINGS.js_fetch_enabled) enabled.push("JS");
  if (App.SETTINGS.sourcemap_recon_enabled) enabled.push("maps");
  if (App.SETTINGS.network_capture_enabled) enabled.push("net");
  el2.textContent = enabled.length ? enabled.join(" · ") : "all scanners off";
}

async function renderScopeBtn() {
  const btn = document.getElementById("scope-toggle");
  if (!App.CURRENT_ORIGIN) { btn.classList.add("hidden"); return; }
  btn.classList.remove("hidden");
  const cur = await Scope.get(App.CURRENT_ORIGIN);
  if (cur && cur.inScope) {
    btn.textContent = "In scope ✓";
    btn.classList.add("in-scope");
  } else {
    btn.textContent = "Out of scope";
    btn.classList.remove("in-scope");
  }
}

// ---- Export builders ----------------------------------------------------

function buildMarkdown(r) {
  const lines = [];
  lines.push("# TechVuln Scan — " + r.target);
  lines.push("");
  lines.push("- Scanned: " + new Date(r.scannedAt).toISOString());
  lines.push("- Scope: " + (r.scope ? (r.scope.inScope ? "IN" : "OUT") : "untagged"));
  lines.push("- Header score: " + r.headerScore + "/100");
  lines.push("- Requests captured: " + r.requestCount);
  lines.push("");
  lines.push("## Findings (" + r.findings.length + ")");
  for (const f of r.findings) {
    lines.push("- **[" + f.severity.toUpperCase() + "] " + f.tech + (f.version ? " " + f.version : "") + "** — " + f.id);
    lines.push("  - " + f.summary);
    if (f.url) lines.push("  - " + f.url);
  }
  lines.push("");
  lines.push("## Secrets (" + r.secrets.length + ")");
  for (const s of r.secrets) lines.push("- [" + s.severity + "] " + s.name + ": `" + s.value + "` — " + s.source);
  lines.push("");
  lines.push("## Source maps (" + r.sourceMaps.length + ")");
  for (const m of r.sourceMaps) {
    lines.push("- " + m.kind + " — " + m.url + " (from " + m.scriptUrl + ")");
    if (m.fileCount) {
      lines.push("  - " + m.fileCount + " files, " + m.withContent + " with content, " + m.totalBytes + " bytes reconstructed");
    }
  }
  lines.push("");
  lines.push("## Security headers");
  for (const h of r.headers) lines.push("- " + h.status.toUpperCase() + " · " + h.name + (h.message ? " — " + h.message : ""));
  lines.push("");
  lines.push("## Cookies");
  for (const c of r.cookies) {
    lines.push("- " + c.status.toUpperCase() + " · `" + c.name + "`");
    for (const i of c.issues) lines.push("  - " + i.text);
  }
  lines.push("");
  lines.push("## Resources");
  for (const x of r.resources) lines.push("- " + x.status.toUpperCase() + " · " + x.type + " · " + x.kind + " — " + x.url);
  lines.push("");
  lines.push("## Endpoints");
  for (const [host, urls] of Object.entries(r.endpoints || {})) {
    lines.push("### " + host);
    for (const u of urls) lines.push("- " + u);
  }
  lines.push("");
  lines.push("## JWTs (" + r.jwts.length + ")");
  for (const t of r.jwts) lines.push("- [" + t.status + "] " + (t.header && t.header.alg) + " · " + t.where + " · " + t.url);
  lines.push("");
  lines.push("## Detected tech");
  for (const t of r.detected) lines.push("- " + t.name + (t.version ? " " + t.version : "") + " (" + t.category + ")");
  return lines.join("\n");
}

async function copyToClipboard(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const orig = button.textContent;
    button.textContent = "Copied";
    button.classList.add("copied");
    setTimeout(() => { button.textContent = orig; button.classList.remove("copied"); }, 1500);
  } catch (_) { button.textContent = "Error"; }
}
