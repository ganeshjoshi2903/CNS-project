document.addEventListener("DOMContentLoaded", () => {
  const historyContainer = document.getElementById("history");
  const clearBtn = document.getElementById("clearBtn");
  const openDashboard = document.getElementById("openDashboard");
  const showLogsBtn = document.getElementById("showLogs");

  // ✅ Load history from storage
  chrome.storage.local.get(["scanHistory"], (result) => {
    const history = result.scanHistory || [];
    renderHistory(history);
  });

  // ✅ Render scan history
  function renderHistory(history) {
    if (history.length === 0) {
      historyContainer.innerHTML = `<p>No recent scans</p>`;
      return;
    }

    historyContainer.innerHTML = history
      .map(
        (item) => `
        <div class="history-item">
          <strong>${item.fileName}</strong><br/>
          Entropy: ${item.entropy.toFixed(2)}<br/>
          Verdict: <span class="${item.verdict.toLowerCase()}">${item.verdict}</span>
        </div>
      `
      )
      .join("");
  }

  // ✅ Clear button
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      chrome.storage.local.remove("scanHistory", () => {
        historyContainer.innerHTML = `<p>History cleared</p>`;
      });
    });
  }

  // ✅ Open Dashboard
  if (openDashboard) {
    openDashboard.addEventListener("click", (e) => {
      e.preventDefault();
      chrome.tabs.create({ url: "http://localhost:3000" });
    });
  }

  // ✅ Show Logs (for teacher demo)
  if (showLogsBtn) {
    showLogsBtn.addEventListener("click", () => {
      chrome.tabs.create({ url: "http://localhost:3000/#phishing" });
    });
  }
});
