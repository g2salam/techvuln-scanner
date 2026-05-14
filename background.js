// Background service worker. Captures two streams per tab:
//
//   1. tabHeaders[tabId]   — main-frame response headers + Set-Cookie. Used by
//                            the popup to audit security headers / cookies.
//
//   2. tabRequests[tabId]  — *all* requests (xhr, fetch, script, image, etc.)
//                            with method, url, type, status, content-type, and
//                            a filtered slice of request/response headers
//                            (auth-relevant + caching + CORS). Capped per tab.
//
// We assemble each entry from three webRequest events (onBeforeRequest,
// onBeforeSendHeaders, onCompleted) keyed by requestId.

const HISTORY_LIMIT = 500;

const tabHeaders = new Map();   // tabId -> main-frame response detail
const tabRequests = new Map();  // tabId -> array of completed requests
const inFlight = new Map();     // requestId -> partial entry

// Settings cache. We re-read on storage change so the popup options page takes
// effect immediately without an SW restart.
let CAPTURE_ENABLED = true;
chrome.storage.local.get("network_capture_enabled", (d) => {
  if (d.network_capture_enabled === false) CAPTURE_ENABLED = false;
});
chrome.storage.onChanged.addListener((changes) => {
  if (changes.network_capture_enabled) {
    CAPTURE_ENABLED = changes.network_capture_enabled.newValue !== false;
    if (!CAPTURE_ENABLED) tabRequests.clear();
  }
});

// ---- main-frame header capture (unchanged from v1) ----------------------
function captureMainFrameHeaders(details) {
  if (details.type !== "main_frame") return;
  const entry = {
    url: details.url,
    statusLine: details.statusLine,
    headers: {},
    cookies: []
  };
  for (const h of details.responseHeaders || []) {
    const name = h.name.toLowerCase();
    if (name === "set-cookie") {
      entry.cookies.push(h.value);
    } else {
      entry.headers[name] = entry.headers[name]
        ? entry.headers[name] + ", " + h.value
        : h.value;
    }
  }
  tabHeaders.set(details.tabId, entry);
}

chrome.webRequest.onResponseStarted.addListener(
  captureMainFrameHeaders,
  { urls: ["<all_urls>"], types: ["main_frame"] },
  ["responseHeaders", "extraHeaders"]
);

// ---- all-requests capture ----------------------------------------------
const KEEP_REQUEST_HEADERS = new Set([
  "authorization", "x-api-key", "x-auth-token", "x-csrf-token",
  "x-xsrf-token", "cookie", "origin", "referer"
]);
const KEEP_RESPONSE_HEADERS = new Set([
  "content-type", "content-length", "server", "set-cookie",
  "access-control-allow-origin", "access-control-allow-credentials",
  "access-control-allow-methods", "access-control-allow-headers",
  "strict-transport-security", "location", "x-powered-by"
]);

function pushRequest(tabId, entry) {
  if (tabId == null || tabId < 0) return;
  let arr = tabRequests.get(tabId);
  if (!arr) {
    arr = [];
    tabRequests.set(tabId, arr);
  }
  arr.push(entry);
  if (arr.length > HISTORY_LIMIT) arr.splice(0, arr.length - HISTORY_LIMIT);
}

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!CAPTURE_ENABLED) return;
    inFlight.set(details.requestId, {
      id: details.requestId,
      method: details.method,
      url: details.url,
      type: details.type,
      tabId: details.tabId,
      ts: details.timeStamp,
      initiator: details.initiator || null
    });
  },
  { urls: ["<all_urls>"] }
);

chrome.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
    const e = inFlight.get(details.requestId);
    if (!e) return;
    e.requestHeaders = (details.requestHeaders || []).filter(
      (h) => KEEP_REQUEST_HEADERS.has((h.name || "").toLowerCase())
    );
  },
  { urls: ["<all_urls>"] },
  ["requestHeaders", "extraHeaders"]
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    const e = inFlight.get(details.requestId);
    if (!e) return;
    e.status = details.statusCode;
    e.statusLine = details.statusLine;
    e.fromCache = !!details.fromCache;
    const rh = {};
    for (const h of details.responseHeaders || []) {
      const n = (h.name || "").toLowerCase();
      if (!KEEP_RESPONSE_HEADERS.has(n)) continue;
      rh[n] = rh[n] ? rh[n] + ", " + h.value : h.value;
    }
    e.responseHeaders = rh;
    e.completedAt = details.timeStamp;
    pushRequest(e.tabId, e);
    inFlight.delete(details.requestId);
  },
  { urls: ["<all_urls>"] },
  ["responseHeaders", "extraHeaders"]
);

chrome.webRequest.onErrorOccurred.addListener(
  (details) => { inFlight.delete(details.requestId); },
  { urls: ["<all_urls>"] }
);

// ---- lifecycle / messaging ---------------------------------------------
chrome.tabs.onRemoved.addListener((tabId) => {
  tabHeaders.delete(tabId);
  tabRequests.delete(tabId);
});

// Clear request history when a tab navigates to a new main_frame URL.
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.type === "main_frame") tabRequests.delete(details.tabId);
  },
  { urls: ["<all_urls>"], types: ["main_frame"] }
);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return false;
  if (msg.type === "getHeaders") {
    sendResponse(tabHeaders.get(msg.tabId) || null);
    return false;
  }
  if (msg.type === "getRequests") {
    sendResponse(tabRequests.get(msg.tabId) || []);
    return false;
  }
  if (msg.type === "clearRequests") {
    tabRequests.delete(msg.tabId);
    sendResponse(true);
    return false;
  }
  return false;
});
