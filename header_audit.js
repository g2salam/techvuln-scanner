// Security-header audit. Pure function over a header map (lowercased keys).
// Each check returns { id, name, status, message, value?, recommendation? }
//   status: "pass" | "warn" | "fail" | "info"

function parseDirectives(value) {
  const out = {};
  if (!value) return out;
  for (const part of value.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const semi = trimmed.split(";").map((s) => s.trim());
    const [k, v] = semi[0].split("=");
    out[k.trim().toLowerCase()] = v == null ? true : v.trim();
    for (let i = 1; i < semi.length; i++) {
      const [sk, sv] = semi[i].split("=");
      out[sk.trim().toLowerCase()] = sv == null ? true : sv.trim();
    }
  }
  return out;
}

function parseCsp(value) {
  const directives = {};
  if (!value) return directives;
  for (const part of value.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...vals] = trimmed.split(/\s+/);
    directives[name.toLowerCase()] = vals;
  }
  return directives;
}

function auditHeaders(headers, pageUrl) {
  const isHttps = /^https:/i.test(pageUrl || "");
  const h = headers || {};
  const results = [];

  // ---- Strict-Transport-Security -----------------------------------------
  if (!isHttps) {
    results.push({
      id: "hsts",
      name: "Strict-Transport-Security",
      status: "info",
      message: "Not applicable on http://",
    });
  } else {
    const hsts = h["strict-transport-security"];
    if (!hsts) {
      results.push({
        id: "hsts",
        name: "Strict-Transport-Security",
        status: "fail",
        message: "Missing — browsers may downgrade to http on first visit.",
        recommendation: "max-age=31536000; includeSubDomains; preload"
      });
    } else {
      const d = parseDirectives(hsts);
      const maxAge = parseInt(d["max-age"], 10) || 0;
      if (maxAge < 15552000) {
        results.push({
          id: "hsts",
          name: "Strict-Transport-Security",
          status: "warn",
          message: `max-age=${maxAge}s is shorter than the 6-month minimum.`,
          value: hsts,
          recommendation: "Use max-age=31536000 (1 year) plus includeSubDomains."
        });
      } else if (!("includesubdomains" in d)) {
        results.push({
          id: "hsts",
          name: "Strict-Transport-Security",
          status: "warn",
          message: "Present but missing includeSubDomains.",
          value: hsts
        });
      } else {
        results.push({ id: "hsts", name: "Strict-Transport-Security", status: "pass", value: hsts });
      }
    }
  }

  // ---- Content-Security-Policy -------------------------------------------
  const csp = h["content-security-policy"];
  const cspReport = h["content-security-policy-report-only"];
  if (!csp && !cspReport) {
    results.push({
      id: "csp",
      name: "Content-Security-Policy",
      status: "fail",
      message: "No CSP set. The page can load script/style from any origin.",
      recommendation: "Start with a Report-Only policy, then tighten to default-src 'self'."
    });
  } else {
    const value = csp || cspReport;
    const d = parseCsp(value);
    const issues = [];
    const flatten = Object.values(d).flat().join(" ");
    if (flatten.includes("'unsafe-inline'")) issues.push("uses 'unsafe-inline'");
    if (flatten.includes("'unsafe-eval'")) issues.push("uses 'unsafe-eval'");
    if (flatten.includes("*") && !flatten.includes("data:")) issues.push("contains wildcard *");
    if (!d["object-src"]) issues.push("no object-src (defaults to default-src — set 'none')");
    if (!d["frame-ancestors"]) issues.push("no frame-ancestors (use 'none' or 'self')");
    if (!d["base-uri"]) issues.push("no base-uri (set 'self')");
    if (cspReport && !csp) issues.push("policy is Report-Only — not enforced");
    if (issues.length) {
      results.push({
        id: "csp",
        name: "Content-Security-Policy",
        status: "warn",
        message: "Present but weak: " + issues.join("; ") + ".",
        value
      });
    } else {
      results.push({ id: "csp", name: "Content-Security-Policy", status: "pass", value });
    }
  }

  // ---- X-Frame-Options / frame-ancestors --------------------------------
  const xfo = h["x-frame-options"];
  const fa = csp && parseCsp(csp)["frame-ancestors"];
  if (!xfo && !fa) {
    results.push({
      id: "xfo",
      name: "Clickjacking protection",
      status: "fail",
      message: "Neither X-Frame-Options nor CSP frame-ancestors is set.",
      recommendation: "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'."
    });
  } else if (xfo && !/^(DENY|SAMEORIGIN)/i.test(xfo)) {
    results.push({
      id: "xfo",
      name: "Clickjacking protection",
      status: "warn",
      message: `X-Frame-Options has unusual value: ${xfo}`,
      value: xfo
    });
  } else {
    results.push({
      id: "xfo",
      name: "Clickjacking protection",
      status: "pass",
      value: xfo || ("CSP frame-ancestors " + (fa || []).join(" "))
    });
  }

  // ---- X-Content-Type-Options -------------------------------------------
  const xcto = h["x-content-type-options"];
  if (!xcto) {
    results.push({
      id: "xcto",
      name: "X-Content-Type-Options",
      status: "fail",
      message: "Missing — browser will MIME-sniff responses.",
      recommendation: "X-Content-Type-Options: nosniff"
    });
  } else if (!/nosniff/i.test(xcto)) {
    results.push({
      id: "xcto",
      name: "X-Content-Type-Options",
      status: "warn",
      message: `Value should be 'nosniff', got: ${xcto}`,
      value: xcto
    });
  } else {
    results.push({ id: "xcto", name: "X-Content-Type-Options", status: "pass", value: xcto });
  }

  // ---- Referrer-Policy ---------------------------------------------------
  const rp = h["referrer-policy"];
  const weakRefPolicy = /^(unsafe-url|no-referrer-when-downgrade|origin-when-cross-origin)$/i;
  if (!rp) {
    results.push({
      id: "referrer-policy",
      name: "Referrer-Policy",
      status: "warn",
      message: "Not set — browser default may leak referrers cross-origin.",
      recommendation: "strict-origin-when-cross-origin or no-referrer"
    });
  } else if (weakRefPolicy.test(rp.trim())) {
    results.push({
      id: "referrer-policy",
      name: "Referrer-Policy",
      status: "warn",
      message: `Set to '${rp}', which leaks URLs cross-origin.`,
      value: rp
    });
  } else {
    results.push({ id: "referrer-policy", name: "Referrer-Policy", status: "pass", value: rp });
  }

  // ---- Permissions-Policy -----------------------------------------------
  const pp = h["permissions-policy"] || h["feature-policy"];
  if (!pp) {
    results.push({
      id: "permissions-policy",
      name: "Permissions-Policy",
      status: "warn",
      message: "Not set — sensitive features (camera, geolocation, etc.) follow browser defaults.",
      recommendation: "Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()"
    });
  } else {
    results.push({ id: "permissions-policy", name: "Permissions-Policy", status: "pass", value: pp });
  }

  // ---- COOP / COEP / CORP -----------------------------------------------
  const coop = h["cross-origin-opener-policy"];
  if (!coop) {
    results.push({
      id: "coop",
      name: "Cross-Origin-Opener-Policy",
      status: "warn",
      message: "Not set — opens window-handle leaks to/from cross-origin popups.",
      recommendation: "same-origin or same-origin-allow-popups"
    });
  } else {
    results.push({ id: "coop", name: "Cross-Origin-Opener-Policy", status: "pass", value: coop });
  }

  // ---- Server / X-Powered-By disclosure ---------------------------------
  const disclosed = [];
  if (h["server"] && /\d/.test(h["server"])) disclosed.push("Server: " + h["server"]);
  if (h["x-powered-by"]) disclosed.push("X-Powered-By: " + h["x-powered-by"]);
  if (h["x-aspnet-version"]) disclosed.push("X-AspNet-Version: " + h["x-aspnet-version"]);
  if (h["x-aspnetmvc-version"]) disclosed.push("X-AspNetMvc-Version: " + h["x-aspnetmvc-version"]);
  if (disclosed.length) {
    results.push({
      id: "version-disclosure",
      name: "Version disclosure",
      status: "warn",
      message: "Server/framework versions are exposed: " + disclosed.join(", "),
      recommendation: "Strip Server/X-Powered-By/X-AspNet-* in your reverse proxy."
    });
  } else {
    results.push({
      id: "version-disclosure",
      name: "Version disclosure",
      status: "pass",
      message: "No obvious version banners in response headers."
    });
  }

  return results;
}

function scoreHeaders(results) {
  const weights = { pass: 0, info: 0, warn: -5, fail: -15 };
  let score = 100;
  for (const r of results) score += weights[r.status] || 0;
  return Math.max(0, Math.min(100, score));
}

if (typeof module !== "undefined") module.exports = { auditHeaders, scoreHeaders };
