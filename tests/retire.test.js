const test = require("node:test");
const assert = require("node:assert");
const RetireJs = require("../retire.js");

test("cmpVer compares dotted numerics correctly", () => {
  assert.equal(RetireJs.cmpVer("1.10.0", "1.9.9"), 1);
  assert.equal(RetireJs.cmpVer("1.2.3", "1.2.3"), 0);
  assert.equal(RetireJs.cmpVer("0.0.1", "0.0.2"), -1);
});

test("inRange respects atOrAbove + below", () => {
  assert.equal(RetireJs.inRange("3.3.1", null, "3.5.0"), true);
  assert.equal(RetireJs.inRange("3.5.0", null, "3.5.0"), false);
  assert.equal(RetireJs.inRange("1.0.0", "0.9.0", "2.0.0"), true);
  assert.equal(RetireJs.inRange("0.8.0", "0.9.0", "2.0.0"), false);
});

test("scan matches by URI and produces findings with proper IDs", () => {
  const db = {
    jquery: {
      extractors: {
        uri: ["jquery[.-](\\d+\\.\\d+\\.\\d+)\\.(?:min\\.)?js"],
        filename: [],
        filecontent: []
      },
      vulnerabilities: [
        { below: "3.5.0", severity: "medium",
          identifiers: { CVE: ["CVE-2020-11022"], summary: "XSS in option" }, info: [] }
      ]
    }
  };
  const result = RetireJs.scan(db, ["https://cdn.example.com/jquery-3.3.1.min.js"], [], []);
  assert.equal(result.detected.length, 1);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].id, "CVE-2020-11022");
  assert.equal(result.findings[0].source, "retire");
});

test("scan with null db returns empty results", () => {
  const out = RetireJs.scan(null, ["x.js"], [], []);
  assert.equal(out.detected.length, 0);
  assert.equal(out.findings.length, 0);
});
