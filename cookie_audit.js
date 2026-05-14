// Cookie-security audit. Parses Set-Cookie values from the captured response
// headers and flags missing Secure / HttpOnly / SameSite plus __Host- / __Secure-
// prefix rules. RFC 6265 + draft-ietf-httpbis-rfc6265bis.

function parseSetCookie(raw) {
  const parts = raw.split(";").map((s) => s.trim());
  const [nv, ...attrs] = parts;
  const eq = nv.indexOf("=");
  const name = eq < 0 ? nv : nv.slice(0, eq);
  const value = eq < 0 ? "" : nv.slice(eq + 1);
  const out = { name, value, attrs: {} };
  for (const a of attrs) {
    const e = a.indexOf("=");
    const k = (e < 0 ? a : a.slice(0, e)).toLowerCase();
    const v = e < 0 ? true : a.slice(e + 1);
    out.attrs[k] = v;
  }
  return out;
}

function auditCookies(setCookieValues, pageUrl) {
  const isHttps = /^https:/i.test(pageUrl || "");
  const findings = [];
  if (!setCookieValues || !setCookieValues.length) return findings;

  for (const raw of setCookieValues) {
    const c = parseSetCookie(raw);
    const issues = [];

    const isHostPrefix = c.name.startsWith("__Host-");
    const isSecurePrefix = c.name.startsWith("__Secure-");

    if (isHttps && !("secure" in c.attrs)) {
      issues.push({ status: "fail", text: "Missing Secure (cookie can be sent over http)." });
    }
    if (!("httponly" in c.attrs)) {
      issues.push({
        status: /session|sid|auth|token/i.test(c.name) ? "fail" : "warn",
        text: "Missing HttpOnly (readable from JavaScript)."
      });
    }
    if (!("samesite" in c.attrs)) {
      issues.push({ status: "warn", text: "Missing SameSite — defaults vary by browser." });
    } else if (/^none$/i.test(c.attrs["samesite"]) && !("secure" in c.attrs)) {
      issues.push({ status: "fail", text: "SameSite=None requires Secure." });
    }

    if (isHostPrefix) {
      if (!("secure" in c.attrs)) issues.push({ status: "fail", text: "__Host- prefix requires Secure." });
      if ("domain" in c.attrs) issues.push({ status: "fail", text: "__Host- prefix forbids Domain attribute." });
      if (c.attrs["path"] !== "/") issues.push({ status: "fail", text: "__Host- prefix requires Path=/." });
    }
    if (isSecurePrefix && !("secure" in c.attrs)) {
      issues.push({ status: "fail", text: "__Secure- prefix requires Secure." });
    }

    findings.push({
      name: c.name,
      raw,
      attrs: c.attrs,
      issues,
      status: issues.some((i) => i.status === "fail")
        ? "fail"
        : issues.some((i) => i.status === "warn")
        ? "warn"
        : "pass"
    });
  }
  return findings;
}

if (typeof module !== "undefined") module.exports = { auditCookies, parseSetCookie };
