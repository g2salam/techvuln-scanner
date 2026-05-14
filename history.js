// Per-origin scan history. Stores the most recent scan summary so we can show
// "new since last visit" / "disappeared" markers when the user re-scans.

const HISTORY_KEY = "scan_history";
const HISTORY_LIMIT = 50; // origins kept; oldest evicted

function summarize(scan) {
  return {
    ts: Date.now(),
    detected: scan.detected.map((t) => ({ cpe: t.cpe, name: t.name, version: t.version || null })),
    findings: scan.findings.map((f) => ({ id: f.id, cpe: f.cpe, severity: f.severity })),
    headerScore: scan.headerScore != null ? scan.headerScore : null
  };
}

async function loadHistory() {
  return new Promise((resolve) => {
    chrome.storage.local.get(HISTORY_KEY, (data) => resolve(data[HISTORY_KEY] || {}));
  });
}

async function saveHistory(history) {
  return new Promise((resolve) => {
    chrome.storage.local.set({ [HISTORY_KEY]: history }, resolve);
  });
}

async function getPrevious(origin) {
  const h = await loadHistory();
  return h[origin] || null;
}

async function recordScan(origin, scan) {
  const h = await loadHistory();
  h[origin] = summarize(scan);
  // Evict oldest if over limit.
  const keys = Object.keys(h);
  if (keys.length > HISTORY_LIMIT) {
    keys.sort((a, b) => h[a].ts - h[b].ts);
    for (const k of keys.slice(0, keys.length - HISTORY_LIMIT)) delete h[k];
  }
  await saveHistory(h);
}

function diff(previous, current) {
  if (!previous) {
    return { isFirstVisit: true, newTech: [], removedTech: [], newFindings: [], headerDelta: null };
  }
  const prevTech = new Set(previous.detected.map((t) => t.cpe));
  const currTech = new Set(current.detected.map((t) => t.cpe));
  const newTech = [...currTech].filter((c) => !prevTech.has(c));
  const removedTech = [...prevTech].filter((c) => !currTech.has(c));

  const prevFindingIds = new Set(previous.findings.map((f) => f.cpe + ":" + f.id));
  const newFindings = current.findings
    .filter((f) => !prevFindingIds.has(f.cpe + ":" + f.id))
    .map((f) => f.cpe + ":" + f.id);

  const headerDelta =
    previous.headerScore != null && current.headerScore != null
      ? current.headerScore - previous.headerScore
      : null;

  return { isFirstVisit: false, newTech, removedTech, newFindings, headerDelta };
}

if (typeof module !== "undefined") {
  module.exports = { recordScan, getPrevious, diff };
}
