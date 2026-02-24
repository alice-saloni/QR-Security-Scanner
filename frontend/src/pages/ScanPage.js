import React, { useState } from "react";
import WebcamScanner from "../components/WebcamScanner";
import FileUploader from "../components/FileUploader";
import SecurityReport from "../components/SecurityReport";
import { scanText, scanImage } from "../services/api";

function ScanPage() {
  const [mode, setMode] = useState("text");
  const [textInput, setTextInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);

  async function handleAnalyze(payload) {
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const result = await scanText(payload);
      setReport(result);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || "Analysis failed");
    } finally {
      setLoading(false);
    }
  }

  async function handleFileUpload(file) {
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const result = await scanImage(file);
      setReport(result);
    } catch (err) {
      setError(err.response?.data?.detail || err.message || "Analysis failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="scan-page">
      <h2>Scan QR Code</h2>
      <p className="scan-subtitle">
        Paste a URL, upload a QR image, or scan with your camera to analyze for security threats.
      </p>

      <div className="scan-tabs">
        <button className={mode === "text" ? "active" : ""} onClick={() => setMode("text")}>
          <span className="tab-icon">{"\u270D\uFE0F"}</span> Paste Text
        </button>
        <button className={mode === "file" ? "active" : ""} onClick={() => setMode("file")}>
          <span className="tab-icon">{"\uD83D\uDCC2"}</span> Upload Image
        </button>
        <button className={mode === "webcam" ? "active" : ""} onClick={() => setMode("webcam")}>
          <span className="tab-icon">{"\uD83D\uDCF7"}</span> Webcam
        </button>
      </div>

      <div className="scan-input-area">
        {mode === "text" && (
          <div>
            <textarea
              placeholder="Paste a URL or QR payload here...&#10;&#10;Examples:&#10;  https://example.com&#10;  WIFI:T:WPA;S:MyNetwork;P:password123;;"
              value={textInput}
              onChange={(e) => setTextInput(e.target.value)}
            />
            <button
              className="scan-btn"
              disabled={!textInput.trim() || loading}
              onClick={() => handleAnalyze(textInput.trim())}
              style={{ marginTop: "1rem" }}
            >
              {loading ? "Analyzing..." : "\uD83D\uDD0D Analyze"}
            </button>
          </div>
        )}

        {mode === "file" && (
          <FileUploader onDecode={handleAnalyze} onFileSelected={handleFileUpload} />
        )}

        {mode === "webcam" && (
          <WebcamScanner onDecode={handleAnalyze} />
        )}
      </div>

      {loading && (
        <div className="loading">
          <div className="spinner" />
          <div className="loading-text">Running security analysis...</div>
        </div>
      )}

      {error && <div className="error-msg">{"\u26A0"} {error}</div>}

      {report && <SecurityReport report={report} />}
    </div>
  );
}

export default ScanPage;
