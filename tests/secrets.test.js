const test = require("node:test");
const assert = require("node:assert");
const Secrets = require("../secrets.js");

test("DB loads with 100+ patterns", () => {
  const db = Secrets.getDb();
  assert.ok(db.length >= 100, "expected 100+ patterns, got " + db.length);
});

test("catches AWS access key", () => {
  const hits = Secrets.scanText("AWS_KEY=AKIAIOSFODNN7EXAMPLE", "t");
  assert.ok(hits.some((h) => h.id === "aws-access-key"));
});

test("catches AWS secret only with context", () => {
  const withCtx = Secrets.scanText('aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"', "t");
  assert.ok(withCtx.some((h) => h.id === "aws-secret-key"));
  // 40 random base64 chars on their own MUST NOT match.
  const noCtx = Secrets.scanText("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "t");
  assert.equal(noCtx.filter((h) => h.id === "aws-secret-key").length, 0);
});

test("OpenAI vs Anthropic prefix disambiguation", () => {
  const anthropic = Secrets.scanText(
    "sk-ant-api03-" + "a".repeat(95), "t"
  );
  // sk-ant-... should be Anthropic, not OpenAI.
  assert.ok(anthropic.some((h) => h.id === "anthropic-key"));
  assert.equal(anthropic.filter((h) => h.id === "openai-key").length, 0);

  const openai = Secrets.scanText("sk-proj-" + "a".repeat(40), "t");
  assert.ok(openai.some((h) => h.id === "openai-key"));
});

test("catches GitHub PAT variants", () => {
  const sets = [
    "ghp_" + "a".repeat(36),
    "gho_" + "a".repeat(36),
    "ghu_" + "a".repeat(36),
    "ghs_" + "a".repeat(36),
    "ghr_" + "a".repeat(36)
  ];
  for (const s of sets) {
    const hits = Secrets.scanText(s, "t");
    assert.ok(hits.some((h) => h.id === "github-pat"), "missed " + s.slice(0, 4));
  }
});

test("catches Slack token + webhook", () => {
  const tokens = Secrets.scanText("xoxb-1234567890-aaaaaaaaaaaa", "t");
  assert.ok(tokens.some((h) => h.id === "slack-token"));
  const wh = Secrets.scanText(
    "https://hooks.slack.com/services/TABCDEFGH/BABCDEFGH/aaaaaaaaaaaaaaaaaaaaaaaa", "t"
  );
  assert.ok(wh.some((h) => h.id === "slack-webhook"));
});

test("catches PEM private key blocks (multiple algorithms)", () => {
  for (const kind of ["RSA ", "EC ", "OPENSSH ", "PGP ", ""]) {
    const hits = Secrets.scanText("-----BEGIN " + kind + "PRIVATE KEY-----", "t");
    assert.ok(hits.length > 0, "missed " + kind);
  }
});

test("catches MongoDB / Postgres URIs with credentials", () => {
  const m = Secrets.scanText("mongodb+srv://admin:p4ss@cluster0.example.mongodb.net/test", "t");
  assert.ok(m.some((h) => h.id === "mongodb-uri"));
  const p = Secrets.scanText("postgres://user:correcthorsebattery@db.example.com/app", "t");
  assert.ok(p.some((h) => h.id === "postgres-uri"));
});

test("zero false positives on adversarial inputs", () => {
  const negatives = [
    "The quick brown fox jumps over the lazy dog.",
    "commit a1b2c3d4e5f6 by alice on 2024-01-01",
    "7e91c5b0-1234-4abc-9def-0123456789ab",
    "sk_live_short",
    "ghp_short",
    "X".repeat(100),
    "https://example.com:8443/admin"
  ];
  let fps = 0;
  for (const n of negatives) {
    fps += Secrets.scanText(n, "t").length;
  }
  assert.equal(fps, 0, "expected 0 false positives, got " + fps);
});

test("dedupe collapses identical (id, value) pairs", () => {
  const v = "AKIAIOSFODNN7EXAMPLE";
  const hits = [
    { id: "aws-access-key", value: v, source: "a.js", severity: "high", name: "x" },
    { id: "aws-access-key", value: v, source: "b.js", severity: "high", name: "x" }
  ];
  assert.equal(Secrets.dedupe(hits).length, 1);
});
