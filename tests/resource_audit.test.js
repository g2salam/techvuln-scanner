const test = require("node:test");
const assert = require("node:assert");
const { auditResources } = require("../resource_audit.js");

test("mixed content flagged on https page", () => {
  const findings = auditResources("https://example.com/", [
    { kind: "script", url: "http://cdn.example.com/x.js", integrity: "" }
  ]);
  assert.ok(findings.some((f) => f.type === "mixed-content" && f.status === "fail"));
});

test("missing SRI flagged on cross-origin script", () => {
  const findings = auditResources("https://example.com/", [
    { kind: "script", url: "https://cdn.other.com/x.js", integrity: "" }
  ]);
  assert.ok(findings.some((f) => f.type === "missing-sri" && f.status === "warn"));
});

test("SRI present on cross-origin script -> no finding", () => {
  const findings = auditResources("https://example.com/", [
    { kind: "script", url: "https://cdn.other.com/x.js", integrity: "sha384-abc" }
  ]);
  assert.equal(findings.filter((f) => f.type === "missing-sri").length, 0);
});

test("same-origin scripts without SRI are not flagged", () => {
  const findings = auditResources("https://example.com/", [
    { kind: "script", url: "https://example.com/local.js", integrity: "" }
  ]);
  assert.equal(findings.filter((f) => f.type === "missing-sri").length, 0);
});

test("stylesheet missing SRI on cross-origin is flagged", () => {
  const findings = auditResources("https://example.com/", [
    { kind: "stylesheet", url: "https://cdn.other.com/x.css", integrity: "" }
  ]);
  assert.ok(findings.some((f) => f.type === "missing-sri" && f.kind === "stylesheet"));
});
