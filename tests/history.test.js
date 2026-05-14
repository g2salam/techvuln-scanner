const test = require("node:test");
const assert = require("node:assert");
const History = require("../history.js");

test("diff reports first visit when no previous snapshot", () => {
  const d = History.diff(null, { detected: [], findings: [], headerScore: 100 });
  assert.equal(d.isFirstVisit, true);
});

test("diff computes newTech / removedTech / newFindings", () => {
  const prev = {
    detected: [{ cpe: "jquery" }, { cpe: "lodash" }],
    findings: [{ cpe: "jquery", id: "CVE-2020-11022", severity: "medium" }],
    headerScore: 70
  };
  const curr = {
    detected: [{ cpe: "jquery" }, { cpe: "vue" }],
    findings: [
      { cpe: "jquery", id: "CVE-2020-11022", severity: "medium" },
      { cpe: "vue", id: "Vue2-EOL", severity: "info" }
    ],
    headerScore: 80
  };
  const d = History.diff(prev, curr);
  assert.deepEqual(d.newTech, ["vue"]);
  assert.deepEqual(d.removedTech, ["lodash"]);
  assert.deepEqual(d.newFindings, ["vue:Vue2-EOL"]);
  assert.equal(d.headerDelta, 10);
});
