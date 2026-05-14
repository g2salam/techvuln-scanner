const test = require("node:test");
const assert = require("node:assert");
const JWT = require("../jwt.js");

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}

test("decode parses header + payload", () => {
  const token = `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({ sub: "1", exp: 9999999999 })}.signaturehere1234567890`;
  const d = JWT.decode(token);
  assert.ok(d);
  assert.equal(d.header.alg, "HS256");
  assert.equal(d.payload.sub, "1");
});

test("audit flags alg=none + empty signature", () => {
  const token = `${b64url({ alg: "none" })}.${b64url({ sub: "admin" })}.`;
  const d = JWT.decode(token);
  const issues = JWT.audit(d);
  assert.ok(issues.some((i) => /alg=none/i.test(i.text)));
  assert.ok(issues.some((i) => /Empty signature/i.test(i.text)));
});

test("audit flags missing exp", () => {
  const token = `${b64url({ alg: "HS256" })}.${b64url({ sub: "user" })}.aaaaaaaaaaaaaaaaaaaa`;
  const d = JWT.decode(token);
  const issues = JWT.audit(d);
  assert.ok(issues.some((i) => /No exp claim/.test(i.text)));
});

test("audit notes expired token", () => {
  const past = Math.floor(Date.now() / 1000) - 3600;
  const token = `${b64url({ alg: "HS256" })}.${b64url({ exp: past })}.aaaaaaaaaaaaaaaaaaaa`;
  const d = JWT.decode(token);
  const issues = JWT.audit(d);
  assert.ok(issues.some((i) => /already expired/i.test(i.text)));
});

test("audit warns on very long lifetime", () => {
  const now = Math.floor(Date.now() / 1000);
  const longExp = now + 60 * 60 * 24 * 365;
  const token = `${b64url({ alg: "HS256" })}.${b64url({ iat: now, exp: longExp })}.aaaaaaaaaaaaaaaaaaaa`;
  const d = JWT.decode(token);
  const issues = JWT.audit(d);
  assert.ok(issues.some((i) => /lifetime >30 days/i.test(i.text)));
});

test("fromRequest extracts from Authorization header", () => {
  const token = `${b64url({ alg: "HS256" })}.${b64url({ sub: "1", exp: 9999999999 })}.aaaaaaaaaaaaaaaaaaaa`;
  const req = {
    url: "https://api.example.com/me",
    requestHeaders: [{ name: "Authorization", value: "Bearer " + token }]
  };
  const tokens = JWT.fromRequest(req);
  assert.equal(tokens.length, 1);
  assert.equal(tokens[0].where, "Authorization: Bearer");
});

test("fromRequest extracts JWT from named cookies", () => {
  const token = `${b64url({ alg: "HS256" })}.${b64url({ exp: 9999999999 })}.aaaaaaaaaaaaaaaaaaaa`;
  const req = {
    url: "https://api.example.com/me",
    requestHeaders: [{ name: "Cookie", value: "session=" + token + "; other=foo" }]
  };
  const tokens = JWT.fromRequest(req);
  assert.equal(tokens.length, 1);
  assert.match(tokens[0].where, /^Cookie session/);
});

test("non-JWT-shaped strings return null from decode", () => {
  assert.equal(JWT.decode("not a token"), null);
  assert.equal(JWT.decode("a.b.c"), null);
});
