import React, { useEffect, useState } from "react";
import "../styles/Dashboard.css";
import FileUpload from "../components/FileUpload";
import axios from "axios";

const API_BASE = process.env.REACT_APP_API_BASE || "http://localhost:8000";

export default function Dashboard() {
  const [analysisHistory, setAnalysisHistory] = useState(() => {
    try {
      const raw = localStorage.getItem("entropy_history");
      return raw ? JSON.parse(raw) : [];
    } catch {
      return [];
    }
  });

  const [phishingLogs, setPhishingLogs] = useState([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [sandboxFiles, setSandboxFiles] = useState([]);
  const [simOutput, setSimOutput] = useState("");
  const [simLoading, setSimLoading] = useState(false);

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmAction, setConfirmAction] = useState(null);

  const PAGE_SIZE = 8;
  const [page, setPage] = useState(1);
  const totalPages = Math.max(1, Math.ceil(analysisHistory.length / PAGE_SIZE));

  useEffect(() => {
    localStorage.setItem("entropy_history", JSON.stringify(analysisHistory));
  }, [analysisHistory]);

  useEffect(() => {
    fetchLogs();
    fetchSandbox();
  }, []);

  const handleNewAnalysis = (result) => {
    setAnalysisHistory((prev) => [result, ...prev].slice(0, 200));
    setPage(1);
  };

  async function fetchLogs() {
    setLoadingLogs(true);
    try {
      const res = await axios.get(`${API_BASE}/phish/logs`, { timeout: 8000 });
      setPhishingLogs(Array.isArray(res.data) ? res.data : []);
    } catch (e) {
      console.warn("Could not fetch phish logs", e.message);
      setPhishingLogs([]);
    } finally {
      setLoadingLogs(false);
    }
  }

  async function fetchSandbox() {
    try {
      const res = await axios.get(`${API_BASE}/sandbox/list`, { timeout: 8000 });
      setSandboxFiles(Array.isArray(res.data) ? res.data : []);
    } catch (e) {
      console.warn("Could not fetch sandbox list", e.message);
      setSandboxFiles([]);
    }
  }

  async function runSimulateEncrypt() {
    setSimLoading(true);
    setSimOutput("Running encryption simulation...");
    try {
      const res = await axios.post(`${API_BASE}/simulate_encrypt_demo`, {}, { timeout: 30000 });
      setSimOutput(res.data ? JSON.stringify(res.data, null, 2) : "No response from server");
      await fetchSandbox();
    } catch (e) {
      setSimOutput("Error: " + (e.response?.data?.message || e.message));
    } finally {
      setSimLoading(false);
    }
  }

  async function runSimulateDecrypt() {
    setSimLoading(true);
    setSimOutput("Running decrypt / recovery...");
    try {
      const res = await axios.post(`${API_BASE}/simulate_decrypt_demo`, {}, { timeout: 30000 });
      setSimOutput(res.data ? JSON.stringify(res.data, null, 2) : "No response from server");
      await fetchSandbox();
    } catch (e) {
      setSimOutput("Error: " + (e.response?.data?.message || e.message));
    } finally {
      setSimLoading(false);
    }
  }

  const requestDeleteItem = (index) => {
    setConfirmAction({ type: "deleteOne", index });
    setConfirmOpen(true);
  };
  const requestClearAll = () => {
    setConfirmAction({ type: "clearAll" });
    setConfirmOpen(true);
  };
  const runConfirm = () => {
    if (!confirmAction) return;
    if (confirmAction.type === "deleteOne") {
      setAnalysisHistory((prev) =>
        prev.filter((_, i) => i !== confirmAction.index)
      );
    } else if (confirmAction.type === "clearAll") {
      setAnalysisHistory([]);
    }
    setConfirmOpen(false);
    setConfirmAction(null);
  };
  const cancelConfirm = () => {
    setConfirmOpen(false);
    setConfirmAction(null);
  };

  const pageStart = (page - 1) * PAGE_SIZE;
  const pageItems = analysisHistory.slice(pageStart, pageStart + PAGE_SIZE);

  return (
    <div className="dashboard-container">
      <aside className="sidebar glass">
        <h2 className="brand">🛡 CyberProtect</h2>
        <nav className="nav">
          <a href="#entropy" className="nav-link">
            Ransomware Detection
          </a>
          <a href="#phishing" className="nav-link">
            Phishing Logs
          </a>
        </nav>
        <div className="sidebar-footer">
          <small>
            API: <code>{API_BASE}</code>
          </small>
        </div>
      </aside>

      <main className="main-content">
        <section id="entropy" className="card glass">
          <div className="card-header">
            <h1>Ransomware Detection</h1>
            <div className="actions">
              <button className="btn outline" onClick={requestClearAll}>
                Clear History
              </button>
            </div>
          </div>

          <p className="muted">
            Upload or drop a file — entropy & verdict will display. Use the
            simulator to create encrypted files in sandbox and then recover them.
          </p>

          <FileUpload apiBase={API_BASE} onResult={handleNewAnalysis} />

          <div style={{ marginTop: 14, display: "flex", gap: 10, alignItems: "center" }}>
            <button className="btn" onClick={runSimulateEncrypt} disabled={simLoading}>
              {simLoading ? "Running..." : "Simulate Encrypt"}
            </button>
            <button className="btn outline" onClick={runSimulateDecrypt} disabled={simLoading}>
              {simLoading ? "Running..." : "Simulate Recover"}
            </button>
            <button className="btn outline" onClick={fetchSandbox}>
              Refresh Sandbox
            </button>
          </div>

          {simOutput && (
            <pre
              style={{
                marginTop: 12,
                background: "#0d0d0d",
                padding: 12,
                borderRadius: 8,
                maxHeight: 240,
                overflow: "auto",
              }}
            >
              {simOutput}
            </pre>
          )}

          <div className="history-section">
            <h2>Recent Analyses</h2>
            {analysisHistory.length === 0 ? (
              <p className="muted">
                No analyses yet. Try uploading a sample file.
              </p>
            ) : (
              <>
                <div className="history-list">
                  {pageItems.map((a, idx) => {
                    const globalIndex = pageStart + idx;
                    return (
                      <div className="history-item glass" key={globalIndex}>
                        <div className="history-left">
                          <div className="file-name">{a.filename}</div>
                          <div className="muted small">{a.time}</div>
                        </div>

                        <div className="history-right">
                          <div className="entropy-block">
                            <div className="entropy-value">
                              {Number(a.entropy).toFixed(4)}
                            </div>
                            <div
                              className={`status-badge ${
                                a.status === "suspect"
                                  ? "suspect"
                                  : a.status === "benign"
                                  ? "benign"
                                  : "unknown"
                              }`}
                            >
                              {(a.status || "UNKNOWN").toUpperCase()}
                            </div>
                          </div>
                          <div className="history-actions">
                            <button
                              className="icon-btn"
                              title="Delete"
                              onClick={() => requestDeleteItem(globalIndex)}
                            >
                              🗑
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="pagination">
                  <button
                    className="small-btn"
                    disabled={page <= 1}
                    onClick={() => setPage((s) => Math.max(1, s - 1))}
                  >
                    Prev
                  </button>
                  <div className="muted small">
                    Page {page} / {totalPages}
                  </div>
                  <button
                    className="small-btn"
                    disabled={page >= totalPages}
                    onClick={() => setPage((s) => Math.min(totalPages, s + 1))}
                  >
                    Next
                  </button>
                </div>
              </>
            )}
          </div>

          <div style={{ marginTop: 18 }}>
            <h3>Sandbox Files</h3>
            <div
              style={{
                maxHeight: 180,
                overflow: "auto",
                padding: 8,
                borderRadius: 8,
                border: "1px solid rgba(255,255,255,0.03)",
              }}
            >
              {sandboxFiles.length === 0 && (
                <div className="muted">
                  No files in sandbox (or could not fetch)
                </div>
              )}
              <ul>
                {sandboxFiles.map((f, i) => (
                  <li key={i}>
                    {f.name} — {f.size} bytes &nbsp;
                    <a
                      href={`${API_BASE}/sandbox/download/${encodeURIComponent(
                        f.name
                      )}`}
                      target="_blank"
                      rel="noreferrer"
                      style={{ color: "#00e6a8" }}
                    >
                      Download
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        <section id="phishing" className="card glass">
          <div className="card-header">
            <h1>Phishing Logs</h1>
            <div className="actions">
              <button className="btn" onClick={fetchLogs}>
                {loadingLogs ? "Refreshing..." : "Refresh Logs"}
              </button>
            </div>
          </div>
          <p className="muted">Live logs from browser extension / backend.</p>

          <div className="table-wrap">
            <table className="phishing-table">
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Status</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {phishingLogs.length === 0 && (
                  <tr>
                    <td colSpan={3} className="muted">
                      No logs yet.
                    </td>
                  </tr>
                )}
                {phishingLogs.map((log, i) => (
                  <tr key={i} className={log.phishing ? "phishing" : "safe"}>
                    <td className="mono">{log.url}</td>
                    <td>
                      <span
                        className={`log-badge ${
                          log.phishing ? "phish" : "safe"
                        }`}
                      >
                        {log.phishing ? "phishing" : "safe"}
                      </span>
                    </td>
                    <td className="muted">{log.time}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </main>

      {confirmOpen && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal glass">
            <h3>Confirm action</h3>
            <p>
              Are you sure you want to{" "}
              {confirmAction?.type === "clearAll"
                ? "clear all history"
                : "delete this record"}
              ?
            </p>
            <div
              style={{
                display: "flex",
                gap: 12,
                justifyContent: "flex-end",
                marginTop: 12,
              }}
            >
              <button className="btn outline" onClick={cancelConfirm}>
                Cancel
              </button>
              <button className="btn" onClick={runConfirm}>
                Yes, proceed
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
