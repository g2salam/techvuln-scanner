// Popup entry: tab nav, event wire-up, kick off the initial scan. The actual
// rendering lives in popup_render.js; scan orchestration in popup_scan.js.

function bindTabs() {
  for (const btn of document.querySelectorAll(".tab")) {
    btn.addEventListener("click", () => {
      for (const b of document.querySelectorAll(".tab")) b.classList.remove("active");
      btn.classList.add("active");
      const target = btn.dataset.tab;
      for (const p of document.querySelectorAll(".tab-panel")) p.classList.add("hidden");
      document.getElementById("tab-" + target).classList.remove("hidden");
    });
  }
}

bindTabs();

document.getElementById("rescan").addEventListener("click", () => {
  scan().catch((e) => renderError(String(e)));
});

document.getElementById("copy-json").addEventListener("click", (e) => {
  if (!App.LAST_REPORT) return;
  copyToClipboard(JSON.stringify(App.LAST_REPORT, null, 2), e.currentTarget);
});

document.getElementById("copy-md").addEventListener("click", (e) => {
  if (!App.LAST_REPORT) return;
  copyToClipboard(buildMarkdown(App.LAST_REPORT), e.currentTarget);
});

document.getElementById("network-filter").addEventListener("input", (e) => {
  renderNetwork(App.LAST_REQUESTS, e.target.value);
});

document.getElementById("clear-requests").addEventListener("click", async () => {
  const tab = (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
  await new Promise((r) => chrome.runtime.sendMessage({ type: "clearRequests", tabId: tab.id }, r));
  App.LAST_REQUESTS = [];
  renderNetwork(App.LAST_REQUESTS, document.getElementById("network-filter").value);
});

document.getElementById("scope-toggle").addEventListener("click", async () => {
  if (!App.CURRENT_ORIGIN) return;
  await Scope.toggle(App.CURRENT_ORIGIN);
  await renderScopeBtn();
});

document.getElementById("open-settings").addEventListener("click", () => {
  if (chrome.runtime.openOptionsPage) chrome.runtime.openOptionsPage();
});

// Re-scan when the user toggles settings on the options page.
chrome.storage.onChanged.addListener((changes) => {
  const settingKeys = Object.keys(Settings.DEFAULTS);
  if (Object.keys(changes).some((k) => settingKeys.includes(k))) {
    scan().catch((e) => renderError(String(e)));
  }
});

scan().catch((e) => renderError(String(e)));
