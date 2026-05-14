// Shared mutable state for the popup. Three classic <script> files
// (popup_render.js, popup_scan.js, popup.js) collaborate through this single
// namespace; load order ensures `App` exists before anything else runs.
window.App = {
  // populated by popup_scan.js, read by popup_render.js + popup.js
  LAST_REPORT: null,
  LAST_REQUESTS: [],
  CURRENT_ORIGIN: "",
  SETTINGS: null,

  // tunables — kept here so a future settings UI can override them
  SEVERITY_ORDER: ["critical", "high", "medium", "low", "info"],
  SCRIPT_FETCH_LIMIT: 60,
  SCRIPT_FETCH_CONCURRENCY: 4,
  SCRIPT_BODY_CAP: 2_000_000
};
