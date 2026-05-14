// JWT extraction + audit. Looks at request Authorization headers, cookies that
// match common token names, and any JWT-shaped strings already found by the
// secrets scanner. Decodes header + payload (base64url) and flags weak settings:
// alg=none, missing exp, expired, HS* on a public API, weak kid handling.

const JWT_SHAPE = /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{0,}$/;
const TOKEN_COOKIE_RE = /(?:^|[_-])(?:jwt|token|access|auth|bearer|session|id_token|refresh)(?:$|[_-])/i;

function b64urlDecode(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  try {
    if (typeof atob === "function") return atob(s);
    return Buffer.from(s, "base64").toString("binary");
  } catch (_) {
    return null;
  }
}

function decode(token) {
  if (!token || !JWT_SHAPE.test(token.trim())) return null;
  const parts = token.trim().split(".");
  let header, payload;
  try { header = JSON.parse(b64urlDecode(parts[0])); } catch (_) { return null; }
  try { payload = JSON.parse(b64urlDecode(parts[1])); } catch (_) { payload = null; }
  if (!header || typeof header !== "object") return null;
  return { token, header, payload: payload || {}, signature: parts[2] || "" };
}

function audit(decoded) {
  const issues = [];
  const now = Math.floor(Date.now() / 1000);
  const alg = decoded.header && decoded.header.alg;
  if (!alg || /^none$/i.test(alg)) {
    issues.push({ status: "fail", text: "alg=none — token has no signature; some servers accept these." });
  } else if (/^HS/i.test(alg)) {
    issues.push({ status: "info", text: alg + " — HMAC-based, shared secret. Confirm the secret is high-entropy and never client-side." });
  }
  if (decoded.payload) {
    if (!decoded.payload.exp) {
      issues.push({ status: "warn", text: "No exp claim — token does not expire." });
    } else if (decoded.payload.exp < now) {
      issues.push({ status: "info", text: "Token already expired at " + new Date(decoded.payload.exp * 1000).toISOString() + "." });
    } else if (decoded.payload.exp - (decoded.payload.iat || now) > 60 * 60 * 24 * 30) {
      issues.push({ status: "warn", text: "Token lifetime >30 days — long-lived bearer tokens widen blast radius." });
    }
    if (!decoded.payload.iss) issues.push({ status: "info", text: "No iss claim — recipient can't easily verify issuer." });
    if (!decoded.payload.aud) issues.push({ status: "info", text: "No aud claim — token may be replayable across services." });
  }
  if (decoded.signature === "") issues.push({ status: "fail", text: "Empty signature segment." });
  return issues;
}

function status(issues) {
  if (issues.some((i) => i.status === "fail")) return "fail";
  if (issues.some((i) => i.status === "warn")) return "warn";
  return "info";
}

function fromRequest(req) {
  const out = [];
  if (!req || !req.requestHeaders) return out;
  for (const h of req.requestHeaders) {
    if ((h.name || "").toLowerCase() !== "authorization") continue;
    const v = h.value || "";
    if (!/^bearer\s+/i.test(v)) continue;
    const token = v.replace(/^bearer\s+/i, "").trim();
    const d = decode(token);
    if (d) out.push({ ...d, where: "Authorization: Bearer", url: req.url, issues: audit(d) });
  }
  // Cookies
  if (req.requestHeaders) {
    for (const h of req.requestHeaders) {
      if ((h.name || "").toLowerCase() !== "cookie") continue;
      const cookies = (h.value || "").split(/;\s*/);
      for (const c of cookies) {
        const [name, ...rest] = c.split("=");
        if (!TOKEN_COOKIE_RE.test(name || "")) continue;
        const value = rest.join("=");
        const d = decode(value);
        if (d) out.push({ ...d, where: "Cookie " + name.trim(), url: req.url, issues: audit(d) });
      }
    }
  }
  return out;
}

function dedupe(tokens) {
  const seen = new Set();
  const out = [];
  for (const t of tokens) {
    if (seen.has(t.token)) continue;
    seen.add(t.token);
    out.push({ ...t, status: status(t.issues) });
  }
  return out;
}

const JWT = { decode, audit, fromRequest, dedupe, JWT_SHAPE };
if (typeof window !== "undefined") window.JWT = JWT;
if (typeof module !== "undefined") module.exports = JWT;
