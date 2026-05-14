const test = require("node:test");
const assert = require("node:assert");
const { detect, findVulns, cmpVersion, versionSatisfies } = require("../detector.js");
const { SIGNATURES } = require("../signatures.js");
const { VULN_DB, NO_VERSION_HINTS } = require("../vulnerabilities.js");

test("cmpVersion compares numerically (not lexicographically)", () => {
  assert.equal(cmpVersion("1.10.0", "1.9.9"), 1);
  assert.equal(cmpVersion("1.2.3", "1.2.3"), 0);
  assert.equal(cmpVersion("1.2.3", "1.2.4"), -1);
  assert.equal(cmpVersion("3.0.0", "2.99.99"), 1);
});

test("versionSatisfies handles lt / gte / range bounds", () => {
  assert.equal(versionSatisfies("3.4.0", { lt: "3.5.0" }), true);
  assert.equal(versionSatisfies("3.5.0", { lt: "3.5.0" }), false);
  assert.equal(versionSatisfies("2.4.50", { gte: "2.4.49", lt: "2.4.51" }), true);
  assert.equal(versionSatisfies("2.4.51", { gte: "2.4.49", lt: "2.4.51" }), false);
  assert.equal(versionSatisfies("1.0.0", { eq: "1.0.0" }), true);
});

test("detect picks up tech from headers + script src", () => {
  const ctx = {
    headers: { server: "nginx/1.18.0", "x-powered-by": "PHP/7.2.5" },
    cookies: [],
    scripts: ["https://cdn.example.com/jquery-3.3.1.min.js"],
    inlineScripts: [],
    html: "",
    metas: {},
    globals: {}
  };
  const detected = detect(SIGNATURES, ctx);
  const byCpe = Object.fromEntries(detected.map((d) => [d.cpe, d]));
  assert.equal(byCpe.nginx.version, "1.18.0");
  assert.equal(byCpe.php.version, "7.2.5");
  assert.equal(byCpe.jquery.version, "3.3.1");
});

test("detect picks up tech from inline-script banners", () => {
  const ctx = {
    headers: {}, cookies: [], scripts: [],
    inlineScripts: ["/*! jQuery v3.3.1 | (c) JS Foundation */"],
    html: "", metas: {}, globals: {}
  };
  const detected = detect(SIGNATURES, ctx);
  const jq = detected.find((d) => d.cpe === "jquery");
  assert.ok(jq, "jQuery should be detected from inline banner");
  assert.equal(jq.version, "3.3.1");
});

test("detect picks up tech from page globals", () => {
  const ctx = {
    headers: {}, cookies: [], scripts: [], inlineScripts: [],
    html: "", metas: {},
    globals: { "React.version": "18.2.0" }
  };
  const detected = detect(SIGNATURES, ctx);
  const r = detected.find((d) => d.cpe === "react");
  assert.ok(r);
  assert.equal(r.version, "18.2.0");
});

test("findVulns flags jQuery 3.3.1 against CVE-2019-11358 and CVE-2020-11022/11023", () => {
  const detected = [{ cpe: "jquery", name: "jQuery", version: "3.3.1" }];
  const findings = findVulns(detected, VULN_DB, NO_VERSION_HINTS);
  const ids = findings.map((f) => f.id);
  assert.ok(ids.includes("CVE-2019-11358"));
  assert.ok(ids.includes("CVE-2020-11022"));
  assert.ok(ids.includes("CVE-2020-11023"));
});

test("findVulns emits version-unknown hint when no version", () => {
  const detected = [{ cpe: "angularjs", name: "AngularJS", version: null }];
  const findings = findVulns(detected, VULN_DB, NO_VERSION_HINTS);
  const hint = findings.find((f) => f.id === "version-unknown");
  assert.ok(hint);
  assert.equal(hint.severity, "info");
});
