// Per-origin scope tagging. Bug-bounty programs are scoped — a finding on an
// out-of-scope subdomain is wasted work. We store an in/out boolean per origin
// (+ optional engagement note) and tag exports accordingly.

const SCOPE_KEY = "scope_map";

async function loadMap() {
  return new Promise((resolve) => {
    chrome.storage.local.get(SCOPE_KEY, (data) => resolve(data[SCOPE_KEY] || {}));
  });
}

async function saveMap(map) {
  return new Promise((resolve) => {
    chrome.storage.local.set({ [SCOPE_KEY]: map }, resolve);
  });
}

async function get(origin) {
  if (!origin) return null;
  const m = await loadMap();
  return m[origin] || null;
}

async function set(origin, value) {
  if (!origin) return;
  const m = await loadMap();
  if (value == null) {
    delete m[origin];
  } else {
    m[origin] = {
      inScope: !!value.inScope,
      note: value.note || "",
      ts: Date.now()
    };
  }
  await saveMap(m);
}

async function toggle(origin) {
  const current = await get(origin);
  const next = !(current && current.inScope);
  await set(origin, { inScope: next, note: current ? current.note : "" });
  return next;
}

const Scope = { get, set, toggle, loadMap };
if (typeof window !== "undefined") window.Scope = Scope;
if (typeof module !== "undefined") module.exports = Scope;
