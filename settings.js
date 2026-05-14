// Central settings loader/saver. All keys live in chrome.storage.local under
// the prefix `setting_*`. Defaults match the behaviour the extension shipped
// with before settings existed, so an upgrade is a no-op for the user.

const DEFAULTS = {
  osv_enabled: false,                 // off — sends tech+version to a third party
  retire_enabled: true,               // on — bundled vuln coverage is the main value
  js_fetch_enabled: true,             // on — required for secrets / source maps / endpoints
  sourcemap_recon_enabled: true,      // on — passive read of exposed assets
  sourcemap_probe_enabled: true,      // on — HEAD probes for *.js.map siblings
  network_capture_enabled: true,      // on — local-only, never leaves the browser
  secrets_severity_floor: "info"      // include all severities (info/low/medium/high/critical)
};

function load() {
  const keys = Object.keys(DEFAULTS);
  return new Promise((resolve) => {
    chrome.storage.local.get(keys, (data) => {
      const out = {};
      for (const k of keys) out[k] = data[k] === undefined ? DEFAULTS[k] : data[k];
      resolve(out);
    });
  });
}

function save(partial) {
  return new Promise((resolve) => {
    chrome.storage.local.set(partial, resolve);
  });
}

async function setOne(key, value) { return save({ [key]: value }); }

async function reset() {
  const keys = Object.keys(DEFAULTS);
  return new Promise((resolve) => chrome.storage.local.remove(keys, resolve));
}

async function clearAll() {
  // Wipes scan history + scope + OSV cache + Retire cache + settings.
  return new Promise((resolve) => chrome.storage.local.clear(resolve));
}

const Settings = { DEFAULTS, load, save, setOne, reset, clearAll };
if (typeof window !== "undefined") window.Settings = Settings;
if (typeof module !== "undefined") module.exports = Settings;
