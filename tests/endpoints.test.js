const test = require("node:test");
const assert = require("node:assert");
const Endpoints = require("../endpoints.js");

test("extracts absolute URLs and skips asset extensions", () => {
  const text = `
    fetch('https://api.example.com/v1/users');
    const logo = 'https://cdn.example.com/logo.png';
    const css  = 'https://cdn.example.com/app.css';
    const map  = 'https://cdn.example.com/app.js.map';
  `;
  const { urls } = Endpoints.extract(text);
  assert.ok(urls.includes("https://api.example.com/v1/users"));
  assert.ok(!urls.some((u) => u.endsWith(".png")));
  assert.ok(!urls.some((u) => u.endsWith(".css")));
  assert.ok(!urls.some((u) => u.endsWith(".map")));
});

test("extracts /api/ paths from quoted strings", () => {
  const text = `fetch("/api/v2/orders"); doStuff("/v3/internal/secret");`;
  const { paths } = Endpoints.extract(text);
  assert.ok(paths.includes("/api/v2/orders"));
  assert.ok(paths.includes("/v3/internal/secret"));
});

test("extracts GraphQL operation names", () => {
  const text = `query Hero { hero { name } }  mutation UpdateUser(name) { ... }`;
  const { gql } = Endpoints.extract(text);
  assert.ok(gql.includes("Hero"));
  assert.ok(gql.includes("UpdateUser"));
});

test("extracts WebSocket URLs", () => {
  const text = `const sock = new WebSocket('wss://realtime.example.com/socket');`;
  const { ws } = Endpoints.extract(text);
  assert.ok(ws.includes("wss://realtime.example.com/socket"));
});

test("groupByHost groups urls by host", () => {
  const grouped = Endpoints.groupByHost([
    "https://a.example.com/x",
    "https://a.example.com/y",
    "https://b.example.com/z"
  ]);
  assert.equal(grouped["a.example.com"].length, 2);
  assert.equal(grouped["b.example.com"].length, 1);
});
