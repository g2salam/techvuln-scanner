// Audits page subresources for two classes of issue:
//   1. Mixed content — https page loading http:// scripts, styles, iframes, or images.
//   2. Missing Subresource Integrity (SRI) on cross-origin <script>/<link rel="stylesheet">.
//
// Input shape (gathered in popup.js DOM scrape):
//   { pageUrl, resources: [{ kind, url, integrity, crossorigin }] }

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch (_) {
    return null;
  }
}

function auditResources(pageUrl, resources) {
  const findings = [];
  const pageOrigin = originOf(pageUrl);
  const isHttps = /^https:/i.test(pageUrl || "");

  for (const r of resources || []) {
    if (!r.url) continue;
    const isHttp = /^http:\/\//i.test(r.url);
    const sameOrigin = pageOrigin && originOf(r.url) === pageOrigin;

    if (isHttps && isHttp) {
      findings.push({
        kind: r.kind,
        url: r.url,
        status: "fail",
        type: "mixed-content",
        message: `Mixed content: ${r.kind} loaded over http:// on an https page.`
      });
    }
    if (
      (r.kind === "script" || r.kind === "stylesheet") &&
      !sameOrigin &&
      !r.integrity &&
      /^https?:\/\//i.test(r.url)
    ) {
      findings.push({
        kind: r.kind,
        url: r.url,
        status: "warn",
        type: "missing-sri",
        message: `Third-party ${r.kind} loaded without Subresource Integrity (integrity=).`
      });
    }
  }
  return findings;
}

if (typeof module !== "undefined") module.exports = { auditResources };
