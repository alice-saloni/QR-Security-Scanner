import React, { useEffect, useState } from "react";
import { getReports, getReport } from "../services/api";
import SecurityReport from "../components/SecurityReport";

function verdictColor(verdict) {
  switch (verdict) {
    case "SAFE": return "#00e676";
    case "CAUTION": return "#ffc107";
    case "SUSPICIOUS": return "#ff9800";
    case "DANGEROUS": return "#f44336";
    default: return "#8888b0";
  }
}

function verdictClass(verdict) {
  return (verdict || "safe").toLowerCase();
}

function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expandedId, setExpandedId] = useState(null);
  const [expandedReport, setExpandedReport] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  useEffect(() => { fetchReports(); }, []);

  async function fetchReports() {
    setLoading(true);
    setError(null);
    try {
      const data = await getReports();
      setReports(data);
    } catch (err) {
      setError("Failed to load reports. Is the backend running?");
    } finally {
      setLoading(false);
    }
  }

  async function handleRowClick(id) {
    if (expandedId === id) {
      setExpandedId(null);
      setExpandedReport(null);
      return;
    }
    setExpandedId(id);
    setExpandedReport(null);
    setDetailLoading(true);
    try {
      const detail = await getReport(id);
      setExpandedReport(detail.full_report);
    } catch (err) {
      setExpandedReport(null);
    } finally {
      setDetailLoading(false);
    }
  }

  if (loading) {
    return (
      <div className="loading">
        <div className="spinner" />
        <div className="loading-text">Loading scan history...</div>
      </div>
    );
  }

  if (error) return <div className="error-msg">{"\u26A0"} {error}</div>;

  return (
    <div className="reports-page">
      <h2>Scan History</h2>
      <p className="reports-subtitle">Review past QR code security analyses. Click any entry to expand the full report.</p>

      <div className="reports-toolbar">
        <button className="refresh-btn" onClick={fetchReports}>
          {"\u21BB"} Refresh
        </button>
        <span className="report-count">{reports.length} scan{reports.length !== 1 ? "s" : ""}</span>
      </div>

      {reports.length === 0 ? (
        <div className="empty-state">
          <div className="empty-icon">{"\uD83D\uDD0D"}</div>
          <p>No scans yet. Go to the Scan tab to analyze your first QR code.</p>
        </div>
      ) : (
        <div className="reports-list">
          {reports.map((r) => (
            <React.Fragment key={r.id}>
              <div
                className={`report-row ${expandedId === r.id ? "expanded" : ""}`}
                onClick={() => handleRowClick(r.id)}
              >
                <div className={`row-score-mini ${verdictClass(r.verdict)}`}>
                  {r.score != null ? Math.round(r.score) : "?"}
                </div>
                <div className="row-payload">
                  <div className="row-payload-text" title={r.payload}>
                    {r.payload}
                  </div>
                  <div className="row-type">{r.content_type || "unknown"}</div>
                </div>
                <div className="row-verdict" style={{ color: verdictColor(r.verdict) }}>
                  {r.verdict || "-"}
                </div>
                <div className="row-date">
                  {new Date(r.created_at).toLocaleDateString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                </div>
                <div className={`row-chevron ${expandedId === r.id ? "open" : ""}`}>
                  {"\u25BC"}
                </div>
              </div>
              {expandedId === r.id && (
                <div className="expanded-detail">
                  {detailLoading ? (
                    <div className="loading">
                      <div className="spinner" />
                      <div className="loading-text">Loading report...</div>
                    </div>
                  ) : expandedReport ? (
                    <SecurityReport report={expandedReport} />
                  ) : (
                    <div className="error-msg">Could not load report detail.</div>
                  )}
                </div>
              )}
            </React.Fragment>
          ))}
        </div>
      )}
    </div>
  );
}

export default ReportsPage;
