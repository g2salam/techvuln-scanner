// Options page wire-up. Loads current settings, reflects them on the checkboxes,
// persists changes immediately on input, and exposes the storage-management actions.

async function hydrate() {
  const s = await Settings.load();
  for (const cb of document.querySelectorAll("input[type=checkbox][data-key]")) {
    cb.checked = !!s[cb.dataset.key];
    cb.addEventListener("change", async () => {
      await Settings.setOne(cb.dataset.key, cb.checked);
      refreshStorageInfo();
    });
  }
}

async function refreshStorageInfo() {
  const info = document.getElementById("storage-info");
  const all = await new Promise((r) => chrome.storage.local.get(null, r));
  const counts = {
    scope: Object.keys(all.scope_map || {}).length,
    history: Object.keys(all.scan_history || {}).length,
    osvCache: Object.keys(all.osv_cache || {}).length,
    retireDb: all.retire_db && all.retire_db.db ? Object.keys(all.retire_db.db).length : 0,
    retireFetchedAt: all.retire_db && all.retire_db.ts ? new Date(all.retire_db.ts).toISOString() : "never"
  };
  const bytes = new TextEncoder().encode(JSON.stringify(all)).length;
  info.textContent =
    "Storage used:   " + (bytes / 1024).toFixed(1) + " KB\n" +
    "Scope tags:     " + counts.scope + " origins\n" +
    "Scan history:   " + counts.history + " origins\n" +
    "OSV cache:      " + counts.osvCache + " entries\n" +
    "Retire.js DB:   " + counts.retireDb + " library entries (fetched " + counts.retireFetchedAt + ")";
}

function confirmingButton(id, action) {
  const btn = document.getElementById(id);
  let armed = false;
  btn.addEventListener("click", async () => {
    if (!armed) {
      armed = true;
      const orig = btn.textContent;
      btn.textContent = "Click again to confirm";
      btn.classList.add("confirmed");
      setTimeout(() => { armed = false; btn.textContent = orig; btn.classList.remove("confirmed"); }, 4000);
      return;
    }
    await action();
    btn.textContent = "Cleared";
    setTimeout(() => location.reload(), 600);
  });
}

confirmingButton("clear-history", () => new Promise((r) => chrome.storage.local.remove("scan_history", r)));
confirmingButton("clear-scope", () => new Promise((r) => chrome.storage.local.remove("scope_map", r)));
confirmingButton("clear-osv-cache", () => new Promise((r) => chrome.storage.local.remove("osv_cache", r)));
confirmingButton("clear-retire-cache", () => new Promise((r) => chrome.storage.local.remove("retire_db", r)));
confirmingButton("reset-settings", () => Settings.reset());
confirmingButton("clear-everything", () => Settings.clearAll());

hydrate().then(refreshStorageInfo);
