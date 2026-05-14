const test = require("node:test");
const assert = require("node:assert");
const { auditHeaders, scoreHeaders } = require("../header_audit.js");

test("missing core headers fail audit", () => {
  const results = auditHeaders({}, "https://example.com");
  const byId = Object.fromEntries(results.map((r) => [r.id, r]));
  assert.equal(byId.hsts.status, "fail");
  assert.equal(byId.csp.status, "fail");
  assert.equal(byId.xfo.status, "fail");
  assert.equal(byId.xcto.status, "fail");
});

test("hardened headers all pass", () => {
  const h = {
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=()",
    "cross-origin-opener-policy": "same-origin"
  };
  const results = auditHeaders(h, "https://example.com");
  for (const r of results) {
    assert.notEqual(r.status, "fail", `${r.name} should not fail: ${r.message}`);
  }
  assert.equal(scoreHeaders(results), 100);
});

test("HSTS with too-short max-age warns", () => {
  const results = auditHeaders({ "strict-transport-security": "max-age=60" }, "https://example.com");
  const hsts = results.find((r) => r.id === "hsts");
  assert.equal(hsts.status, "warn");
});

test("CSP with unsafe-inline warns", () => {
  const results = auditHeaders({
    "content-security-policy": "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
  }, "https://example.com");
  const csp = results.find((r) => r.id === "csp");
  assert.equal(csp.status, "warn");
  assert.match(csp.message, /unsafe-inline/);
});

test("version disclosure flagged when Server / X-Powered-By exposed", () => {
  const results = auditHeaders({ server: "nginx/1.18.0", "x-powered-by": "PHP/7.2.5" }, "https://example.com");
  const vd = results.find((r) => r.id === "version-disclosure");
  assert.equal(vd.status, "warn");
});

test("hsts is N/A on http", () => {
  const results = auditHeaders({}, "http://example.com");
  const hsts = results.find((r) => r.id === "hsts");
  assert.equal(hsts.status, "info");
});

test("scoreHeaders is 0..100", () => {
  const allFail = auditHeaders({}, "https://example.com");
  const score = scoreHeaders(allFail);
  assert.ok(score >= 0 && score <= 100);
});
