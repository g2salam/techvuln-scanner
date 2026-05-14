const test = require("node:test");
const assert = require("node:assert");
const { auditCookies, parseSetCookie } = require("../cookie_audit.js");

test("parseSetCookie pulls name/value/attrs", () => {
  const c = parseSetCookie("foo=bar; Path=/; Secure; HttpOnly; SameSite=Strict");
  assert.equal(c.name, "foo");
  assert.equal(c.value, "bar");
  assert.equal(c.attrs.path, "/");
  assert.ok("secure" in c.attrs);
  assert.ok("httponly" in c.attrs);
  assert.equal(c.attrs.samesite, "Strict");
});

test("weak cookie fails on Secure + HttpOnly + SameSite", () => {
  const findings = auditCookies(["PHPSESSID=abc; Path=/"], "https://example.com");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].status, "fail");
  const reasons = findings[0].issues.map((i) => i.text);
  assert.ok(reasons.some((r) => /Secure/.test(r)));
  assert.ok(reasons.some((r) => /HttpOnly/.test(r)));
  assert.ok(reasons.some((r) => /SameSite/.test(r)));
});

test("__Host- prefix rules", () => {
  const findings = auditCookies([
    "__Host-foo=bar; Domain=example.com; Path=/sub"
  ], "https://example.com");
  const reasons = findings[0].issues.map((i) => i.text);
  assert.ok(reasons.some((r) => /__Host-.*Secure/.test(r)));
  assert.ok(reasons.some((r) => /__Host-.*Domain/.test(r)));
  assert.ok(reasons.some((r) => /__Host-.*Path=\//.test(r)));
});

test("SameSite=None without Secure fails", () => {
  const findings = auditCookies(["foo=bar; SameSite=None"], "https://example.com");
  const reasons = findings[0].issues.map((i) => i.text);
  assert.ok(reasons.some((r) => /SameSite=None requires Secure/.test(r)));
});

test("clean __Host- cookie passes", () => {
  const findings = auditCookies(["__Host-session=abc; Secure; HttpOnly; SameSite=Strict; Path=/"], "https://example.com");
  assert.equal(findings[0].status, "pass");
  assert.equal(findings[0].issues.length, 0);
});
