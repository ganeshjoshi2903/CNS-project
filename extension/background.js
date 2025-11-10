// extension/background.js
// CyberProtect extension background worker
const BACKEND_BASE = "http://127.0.0.1:8000";
const ANALYZE_ENDPOINT = BACKEND_BASE + "/analyze";
const SAVE_LOG_ENDPOINT = BACKEND_BASE + "/save-log";
const MAX_BYTES = 4 * 1024 * 1024; // 4 MB demo cap
const HISTORY_KEY = "scan_history_v1";
const HISTORY_LIMIT = 50;

console.log("CyberProtect background started");

// Save one entry to history (most recent first)
async function pushHistory(entry) {
  try {
    const res = await chrome.storage.local.get(HISTORY_KEY);
    const list = res[HISTORY_KEY] || [];
    list.unshift(entry);
    await chrome.storage.local.set({ [HISTORY_KEY]: list.slice(0, HISTORY_LIMIT) });
  } catch (e) {
    console.warn("pushHistory failed", e);
  }
}

// Create a Chrome notification
function notify(title, message) {
  try {
    chrome.notifications.create({
      type: "basic",
      iconUrl: "icons/icon128.png",
      title,
      message
    });
  } catch (e) {
    console.warn("notify failed", e);
  }
}

// Send visited URL to backend for logging
async function sendUrlLog(url, clientPhishHint = null) {
  try {
    const body = { url };
    if (clientPhishHint !== null) body.phishing = !!clientPhishHint;
    const res = await fetch(SAVE_LOG_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      console.warn("save-log failed", res.status, await res.text());
    } else {
      // optionally push a simple history entry (not the download history)
      await pushHistory({ url, type: "visit", time: new Date().toISOString() });
      console.log("Sent visit log to backend:", url);
    }
  } catch (e) {
    console.error("Failed to send visit log:", e);
  }
}

// Simple heuristic to flag suspicious URLs client-side (helpful hint)
function clientPhishHeuristic(url) {
  return /(login|free|verify|account|secure|bank)/i.test(url) || /https?:\/\/(\d{1,3}\.){3}\d{1,3}/.test(url) || url.length > 120 || url.includes("@");
}

// Listen for tab updates to log visited URLs
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  try {
    if (changeInfo.status === "complete" && tab && tab.url && tab.url.startsWith("http")) {
      const url = tab.url;
      const hint = clientPhishHeuristic(url);
      // send log (fire-and-forget)
      sendUrlLog(url, hint);
    }
  } catch (e) {
    console.warn("tabs.onUpdated error:", e);
  }
});

// Listen for download creation (existing logic) - scan file before allowing download
chrome.downloads.onCreated.addListener(async (item) => {
  try {
    const url = item?.url;
    if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
      return; // only HTTP(s) downloads
    }

    // Cancel the automatic download so we can scan first
    try { await chrome.downloads.cancel(item.id); } catch (e) { /* ignore */ }

    console.log("Intercepted download:", url, "filename:", item.filename);

    const started = {
      url,
      filename: item.filename || "download",
      time: new Date().toISOString(),
      status: "scanning"
    };
    await pushHistory(started);

    // Fetch the file (demo: small files only)
    let resp;
    try {
      resp = await fetch(url, { method: "GET" });
    } catch (e) {
      notify("CyberProtect: Fetch error", `Could not fetch ${item.filename}`);
      await pushHistory({ ...started, status: "error", reason: "fetch_failed" });
      return;
    }

    if (!resp.ok) {
      notify("CyberProtect: Fetch failed", `${item.filename} (${resp.status})`);
      await pushHistory({ ...started, status: "error", reason: "fetch_http", httpStatus: resp.status });
      return;
    }

    const contentLength = resp.headers.get("content-length");
    if (contentLength && Number(contentLength) > MAX_BYTES) {
      notify("CyberProtect: File too large", `${item.filename} > ${MAX_BYTES} bytes — blocked (demo).`);
      await pushHistory({ ...started, status: "blocked", reason: "too_large" });
      return;
    }

    const arrayBuffer = await resp.arrayBuffer();
    const blob = new Blob([arrayBuffer]);

    // Prepare form-data and send to backend analyze endpoint
    const fd = new FormData();
    fd.append("file", new File([blob], item.filename || "download"));

    let analyzeJson = null;
    try {
      const ar = await fetch(ANALYZE_ENDPOINT, { method: "POST", body: fd });
      if (!ar.ok) {
        const text = await ar.text();
        console.warn("analyze returned error:", ar.status, text);
        notify("CyberProtect: Scan failed", "Backend analyze returned error; blocked for safety.");
        await pushHistory({ ...started, status: "error", reason: "analyze_failed", backendStatus: ar.status });
        return;
      }
      analyzeJson = await ar.json();
    } catch (e) {
      console.error("Analyze exception:", e);
      notify("CyberProtect: Backend unreachable", "Could not contact local backend.");
      await pushHistory({ ...started, status: "error", reason: "backend_unreachable" });
      return;
    }

    const entropy = typeof analyzeJson.entropy === "number" ? analyzeJson.entropy : (analyzeJson.entropy ? Number(analyzeJson.entropy) : null);
    const verdict = (analyzeJson.verdict || analyzeJson.status) || (entropy !== null ? (entropy >= 7.0 ? "suspect" : "benign") : "unknown");

    if (verdict === "suspect" || (entropy !== null && entropy >= 7.0)) {
      notify("⚠ Suspicious file blocked", `${item.filename || "file"} — entropy ${entropy !== null ? entropy.toFixed(4) : "?"}`);
      await pushHistory({ ...started, status: "blocked", entropy, verdict });
      // Also send a visit/log for the download URL flagged
      try { await sendUrlLog(url, true); } catch(e){/*ignore*/ }
      return; // do not re-download
    }

    // Safe: create object URL and trigger downloads API to save file
    const objectUrl = URL.createObjectURL(blob);
    chrome.downloads.download({ url: objectUrl, filename: item.filename, saveAs: true }, async (downloadId) => {
      if (chrome.runtime.lastError) {
        console.warn("downloads.download error:", chrome.runtime.lastError);
        await pushHistory({ ...started, status: "error", reason: "download_failed", downloadError: chrome.runtime.lastError.message });
      } else {
        await pushHistory({ ...started, status: "allowed", entropy, verdict });
        notify("CyberProtect: File allowed", `${item.filename || "file"} downloaded`);
        // Log successful allowed download as visit
        try { await sendUrlLog(url, false); } catch(e){/*ignore*/ }
      }
      // Release the URL after a delay
      setTimeout(() => URL.revokeObjectURL(objectUrl), 30000);
    });

  } catch (err) {
    console.error("background.onCreated error:", err);
    try { notify("CyberProtect: Internal error", String(err)); } catch(e){}
  }
});
