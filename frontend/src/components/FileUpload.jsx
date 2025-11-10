import React, { useRef, useState } from "react";
import axios from "axios";

export default function FileUpload({
  apiBase = process.env.REACT_APP_API_BASE || "http://localhost:8000",
  onResult,
}) {
  const [file, setFile] = useState(null);
  const [entropy, setEntropy] = useState(null);
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const dropRef = useRef();

  function handleFileChange(e) {
    const f = e.target.files?.[0];
    setFile(f || null);
    setEntropy(null);
    setStatus("");
    setError("");
  }

  function handleDrop(e) {
    e.preventDefault();
    const f = e.dataTransfer.files?.[0];
    if (f) {
      setFile(f);
      setEntropy(null);
      setStatus("");
      setError("");
    }
  }

  function allowDrop(e) {
    e.preventDefault();
  }

  async function analyzeFile() {
    if (!file) {
      setError("Please select or drop a file");
      return;
    }
    setLoading(true);
    setError("");
    setEntropy(null);
    setStatus("");
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await axios.post(`${apiBase}/analyze`, fd, {
        headers: { "Content-Type": "multipart/form-data" },
        timeout: 30000,
      });
      const data = res.data;
      setEntropy(data.entropy);
      setStatus(data.verdict || data.status || "unknown");
      if (onResult)
        onResult({
          filename: data.filename || file.name,
          entropy: data.entropy,
          status: data.verdict || data.status || "unknown",
          time:
            data.time ||
            new Date().toISOString().replace("T", " ").slice(0, 19),
        });
    } catch (err) {
      console.error("Analyze error:", err);
      if (err.code === "ECONNABORTED" || err.message.includes("timeout"))
        setError("Request timed out. Please ensure backend is running.");
      else
        setError(
          err.response?.data?.message ||
            "Analyze failed. Is backend running on localhost:8000?"
        );
    } finally {
      setLoading(false);
    }
  }

  const meterWidth = entropy ? Math.min(100, (entropy / 8) * 100) : 0;
  const meterClass =
    entropy >= 7.0 ? "high" : entropy >= 5.0 ? "medium" : "low";

  return (
    <div>
      <div
        className="upload-area"
        ref={dropRef}
        onDrop={handleDrop}
        onDragOver={allowDrop}
        onDragEnter={(e) => {
          e.preventDefault();
          dropRef.current?.classList?.add("drag-over");
        }}
        onDragLeave={(e) => {
          e.preventDefault();
          dropRef.current?.classList?.remove("drag-over");
        }}
      >
        <input
          type="file"
          id="file-input"
          onChange={handleFileChange}
          style={{ display: "none" }}
        />
        <label htmlFor="file-input" className="small-btn choose-btn">
          Choose File
        </label>

        <div className="file-name-area">
          {file ? file.name : "Drop file here or click Choose File"}
        </div>

        <div className="upload-actions">
          <button className="btn" onClick={analyzeFile} disabled={loading}>
            {loading ? "Analyzing..." : "Analyze"}
          </button>
          <button
            className="btn outline"
            onClick={() => {
              setFile(null);
              setEntropy(null);
              setStatus("");
              setError("");
            }}
          >
            Reset
          </button>
        </div>
      </div>

      {error && <p className="error-msg">{error}</p>}

      {entropy !== null && (
        <div className="result-card">
          <div className="result-top">
            <div>
              <div className="result-filename">{file?.name ?? "file"}</div>
              <div className="result-time">{new Date().toLocaleString()}</div>
            </div>
            <div className="result-right">
              <div className="entropy-value">{Number(entropy).toFixed(4)}</div>
              <div className={`status-badge ${status}`}>
                {status.toUpperCase()}
              </div>
            </div>
          </div>

          <div className="entropy-row">
            <div className="entropy-meter">
              <div
                className={`entropy-fill ${meterClass}`}
                style={{ width: `${meterWidth}%` }}
              ></div>
            </div>
            <div className="percent-text">
              {(Number(entropy) / 8 * 100).toFixed(0)}%
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
