const test = require("node:test");
const assert = require("node:assert");
const SourceMapRecon = require("../sourcemap_recon.js");
const SourceMaps = require("../sourcemaps.js");
const Secrets = require("../secrets.js");

test("SourceMaps.fromText resolves directive relative to script URL", () => {
  const maps = SourceMaps.fromText("//# sourceMappingURL=app.js.map", "https://cdn.example.com/foo/app.js");
  assert.deepEqual(maps, ["https://cdn.example.com/foo/app.js.map"]);
});

test("SourceMaps.fromText handles //@ legacy directive", () => {
  const maps = SourceMaps.fromText("//@ sourceMappingURL=app.js.map", "https://cdn.example.com/app.js");
  assert.deepEqual(maps, ["https://cdn.example.com/app.js.map"]);
});

test("summarize counts files and bytes", () => {
  const map = {
    version: 3,
    sources: ["webpack:///src/App.tsx", "webpack:///src/api.ts"],
    sourcesContent: ["a".repeat(100), "b".repeat(200)]
  };
  const s = SourceMapRecon.summarize(map);
  assert.equal(s.fileCount, 2);
  assert.equal(s.withContent, 2);
  assert.equal(s.totalBytes, 300);
});

test("summarize handles maps without sourcesContent", () => {
  const map = { version: 3, sources: ["a.ts", "b.ts"] };
  const s = SourceMapRecon.summarize(map);
  assert.equal(s.fileCount, 2);
  assert.equal(s.withContent, 0);
  assert.equal(s.totalBytes, 0);
});

test("iterateSources yields files with content", () => {
  const reconstructed = [
    {
      url: "m.map",
      reconstructed: {
        files: [
          { path: "a.ts", content: "x", size: 1, hasContent: true },
          { path: "b.ts", content: null, size: 0, hasContent: false }
        ]
      }
    }
  ];
  const out = SourceMapRecon.iterateSources(reconstructed);
  assert.equal(out.length, 1);
  assert.equal(out[0].path, "a.ts");
});

test("reconstructed sourcesContent feeds secrets scanner (AWS key in source)", () => {
  const map = {
    version: 3,
    sources: ["webpack:///src/secrets.ts"],
    sourcesContent: ['export const SECRET = "AKIAIOSFODNN7EXAMPLE";']
  };
  const s = SourceMapRecon.summarize(map);
  const iter = SourceMapRecon.iterateSources([{ url: "m.map", reconstructed: s }]);
  const secrets = [];
  for (const src of iter) secrets.push(...Secrets.scanText(src.content, src.path));
  assert.ok(secrets.some((h) => h.id === "aws-access-key"));
});
