import React, { useState } from "react";

/**
 * SecurityReport - rich visual display of the security analysis.
 * Shows an SVG gauge, verdict badge, human-readable interpretation,
 * score breakdown bars, threat flag chips, and collapsible detail sections.
 */

function verdictClass(verdict) {
  return (verdict || "safe").toLowerCase();
}

function barClass(value) {
  if (value <= 30) return "bar-safe";
  if (value <= 60) return "bar-caution";
  if (value <= 85) return "bar-suspicious";
  return "bar-dangerous";
}

function valueColorClass(value) {
  if (value <= 30) return "safe";
  if (value <= 60) return "caution";
  if (value <= 85) return "suspicious";
  return "dangerous";
}

function getInterpretation(report) {
  const score = report.score;
  if (!score) return "";
  const v = score.verdict;
  const ct = report.content_type;

  if (v === "SAFE") {
    if (ct === "url") return "This URL appears to be legitimate. No malicious indicators were detected across reputation databases, heuristic patterns, or the ML classifier. The domain has a healthy age and valid HTTPS certificate.";
    if (ct === "wifi") return "This Wi-Fi network configuration uses adequate encryption. No security concerns detected.";
    return "No security threats were detected in this payload. It appears safe to use.";
  }
  if (v === "CAUTION") {
    if (ct === "url") return "Some minor risk indicators were found. The URL may use a less common TLD, have a relatively young domain, or trigger low-confidence heuristic flags. Proceed with awareness.";
    if (ct === "wifi") return "This Wi-Fi configuration has some security concerns. Check the encryption type before connecting.";
    return "Minor risk indicators were detected. Review the details below before proceeding.";
  }
  if (v === "SUSPICIOUS") {
    if (ct === "url") return "Multiple risk indicators were triggered. This URL shows patterns commonly associated with phishing or malicious sites, including suspicious domain characteristics, heuristic matches, or blocklist proximity. Exercise significant caution.";
    return "Significant risk indicators detected. This content shows suspicious patterns. Avoid interacting with it unless you can verify its source.";
  }
  if (ct === "url") return "This URL is highly likely to be malicious. It was flagged by multiple detection systems including reputation databases, heuristic analysis, and the ML classifier. Do NOT visit this URL or enter any personal information.";
  return "This content is flagged as dangerous. Multiple detection systems identified serious security threats. Do not interact with this content.";
}

function ScoreGauge({ score, verdict }) {
  const vc = verdictClass(verdict);
  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const pct = Math.min(score / 100, 1);
  const offset = circumference * (1 - pct);

  return (
    <div className="score-gauge">
      <svg width="140" height="140" viewBox="0 0 140 140">
        <circle className="gauge-bg" cx="70" cy="70" r={radius} />
        <circle
          className={`gauge-fill ${vc}`}
          cx="70" cy="70" r={radius}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="score-value">
        <span className={`score-number ${vc}`}>{score}</span>
        <span className="score-label">/ 100</span>
      </div>
    </div>
  );
}

function BreakdownBar({ label, value, icon }) {
  const displayVal = value != null ? Math.round(value) : 0;
  return (
    <div className="breakdown-item">
      <div className="breakdown-label">
        <span className="breakdown-name">{icon} {label}</span>
        <span className={`breakdown-value ${valueColorClass(displayVal)}`}>{displayVal}</span>
      </div>
      <div className="breakdown-bar">
        <div
          className={`breakdown-bar-fill ${barClass(displayVal)}`}
          style={{ width: `${displayVal}%` }}
        />
      </div>
    </div>
  );
}

function CollapsibleSection({ title, children, defaultOpen = false }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="detail-section">
      <div className="detail-section-header" onClick={() => setOpen(!open)}>
        <h4>{title}</h4>
        <span className={`chevron ${open ? "open" : ""}`}>{open ? "\u25B2" : "\u25BC"}</span>
      </div>
      {open && <div className="detail-section-body">{children}</div>}
    </div>
  );
}

function DetailRow({ label, value, status }) {
  return (
    <div className="detail-row">
      <span className="detail-key">{label}</span>
      <span className={`detail-val ${status || ""}`}>{String(value)}</span>
    </div>
  );
}

function ThreatFlags({ heuristics, reputation, ml, urlAnalysis }) {
  const flags = [];

  if (heuristics) {
    if (heuristics.suspicious_tld) flags.push({ text: "Suspicious TLD", type: "danger" });
    if (heuristics.ip_address_url) flags.push({ text: "IP Address URL", type: "danger" });
    if (heuristics.excessive_subdomains) flags.push({ text: "Excessive Subdomains", type: "warn" });
    if (heuristics.high_entropy) flags.push({ text: "High Entropy URL", type: "warn" });
    if (heuristics.long_url) flags.push({ text: "Unusually Long URL", type: "warn" });
    if (heuristics.phishing_keywords && heuristics.phishing_keywords.length > 0)
      flags.push({ text: `Phishing Keywords (${heuristics.phishing_keywords.join(", ")})`, type: "danger" });
    if (heuristics.obfuscated_content && heuristics.obfuscated_content.length > 0)
      flags.push({ text: "Obfuscated Content Detected", type: "danger" });
    if (heuristics.warning)
      flags.push({ text: heuristics.warning, type: "warn" });
  }

  if (reputation) {
    if (reputation.is_malicious) flags.push({ text: "Blocklist Match", type: "danger" });
    const checks = reputation.checks || {};
    if (checks.google_safe_browsing?.is_flagged) flags.push({ text: "Google Safe Browsing Flag", type: "danger" });
    if (checks.virustotal?.is_flagged) flags.push({ text: "VirusTotal Detection", type: "danger" });
    if (checks.local_blocklist?.is_flagged) flags.push({ text: "Local Blocklist Match", type: "danger" });
  }

  if (ml && ml.label === "malicious") flags.push({ text: `ML: Malicious (${(ml.probability * 100).toFixed(0)}%)`, type: "danger" });

  if (urlAnalysis) {
    if (urlAnalysis.scheme !== "https") flags.push({ text: "No HTTPS", type: "warn" });
    if (urlAnalysis.ssl && !urlAnalysis.ssl.is_valid) flags.push({ text: "Invalid SSL Certificate", type: "warn" });
    const age = urlAnalysis.whois?.domain_age_days;
    if (age != null && age < 30) flags.push({ text: `New Domain (${age} days)`, type: "danger" });
    else if (age != null && age < 90) flags.push({ text: `Young Domain (${age} days)`, type: "warn" });
    const redir = urlAnalysis.redirects?.redirect_count;
    if (redir != null && redir > 2) flags.push({ text: `${redir} Redirects`, type: "warn" });
  }

  if (flags.length === 0) {
    flags.push({ text: "No Threats Detected", type: "ok" });
    if (urlAnalysis?.ssl?.is_valid) flags.push({ text: "Valid SSL", type: "ok" });
    if (urlAnalysis?.whois?.domain_age_days > 365) flags.push({ text: "Established Domain", type: "ok" });
  }

  return (
    <div className="threat-flags">
      <h4>Threat Indicators</h4>
      <div className="flags-grid">
        {flags.map((f, i) => (
          <span key={i} className={`flag-chip ${f.type}`}>
            <span className="flag-icon">{f.type === "danger" ? "\u26A0" : f.type === "warn" ? "\u26A1" : "\u2713"}</span>
            {f.text}
          </span>
        ))}
      </div>
    </div>
  );
}


function SecurityReport({ report }) {
  if (!report) return null;

  const score = report.score;
  if (!score) return <div className="report-card">No score data available.</div>;

  const vc = verdictClass(score.verdict);
  const breakdown = score.breakdown || {};

  return (
    <div className="report-card">
      {/* Score Gauge + Verdict */}
      <div className="score-header">
        <ScoreGauge score={score.final_score} verdict={score.verdict} />
        <div className="score-summary">
          <div className={`verdict-badge ${vc}`}>{score.verdict}</div>
          <p className="score-interpretation">{getInterpretation(report)}</p>
        </div>
      </div>

      {/* Payload Bar */}
      <div className="payload-bar">
        <span className="content-type-tag">{report.content_type}</span>
        <span className="payload-text" title={report.payload}>{report.payload}</span>
      </div>

      {/* Score Breakdown Bars */}
      <div className="breakdown-grid">
        <BreakdownBar label="Reputation" value={breakdown.reputation_score} icon={"\uD83D\uDEE1\uFE0F"} />
        <BreakdownBar label="Heuristics" value={breakdown.heuristic_score} icon={"\uD83D\uDD0D"} />
        <BreakdownBar label="URL Analysis" value={breakdown.url_analysis_score} icon={"\uD83C\uDF10"} />
        <BreakdownBar label="ML Prediction" value={breakdown.ml_score != null ? breakdown.ml_score : 0} icon={"\uD83E\uDD16"} />
      </div>

      {/* Threat Flags */}
      <ThreatFlags
        heuristics={report.heuristics}
        reputation={report.reputation}
        ml={report.ml_prediction}
        urlAnalysis={report.url_analysis}
      />

      {/* Collapsible Detail Sections */}
      {report.url_analysis && (
        <CollapsibleSection title="URL Analysis Details">
          <DetailRow label="Hostname" value={report.url_analysis.hostname} />
          <DetailRow label="Scheme" value={report.url_analysis.scheme} status={report.url_analysis.scheme === "https" ? "good" : "bad"} />
          <DetailRow label="Redirects" value={report.url_analysis.redirects?.redirect_count || 0} status={report.url_analysis.redirects?.redirect_count > 2 ? "bad" : "good"} />
          {report.url_analysis.redirects?.final_url && (
            <DetailRow label="Final URL" value={report.url_analysis.redirects.final_url} />
          )}
          <DetailRow label="SSL Valid" value={report.url_analysis.ssl?.is_valid ? "Yes" : "No"} status={report.url_analysis.ssl?.is_valid ? "good" : "bad"} />
          {report.url_analysis.ssl?.issuer && <DetailRow label="SSL Issuer" value={report.url_analysis.ssl.issuer} />}
          {report.url_analysis.ssl?.days_remaining != null && <DetailRow label="SSL Expires In" value={`${report.url_analysis.ssl.days_remaining} days`} status={report.url_analysis.ssl.days_remaining > 30 ? "good" : "bad"} />}
          {report.url_analysis.whois?.domain_age_days != null && <DetailRow label="Domain Age" value={`${report.url_analysis.whois.domain_age_days} days`} status={report.url_analysis.whois.domain_age_days > 365 ? "good" : report.url_analysis.whois.domain_age_days < 30 ? "bad" : "neutral"} />}
          {report.url_analysis.whois?.registrar && <DetailRow label="Registrar" value={report.url_analysis.whois.registrar} />}
        </CollapsibleSection>
      )}

      {report.reputation && (
        <CollapsibleSection title="Reputation Details">
          <DetailRow label="Overall Score" value={`${report.reputation.reputation_score} / 100`} status={report.reputation.is_malicious ? "bad" : "good"} />
          {Object.entries(report.reputation.checks || {}).map(([key, val]) => (
            <DetailRow
              key={key}
              label={key.replace(/_/g, " ")}
              value={val.is_flagged ? "FLAGGED" : val.error || "Clean"}
              status={val.is_flagged ? "bad" : val.error ? "neutral" : "good"}
            />
          ))}
        </CollapsibleSection>
      )}

      {report.heuristics && (
        <CollapsibleSection title="Heuristic Analysis Details">
          {report.heuristics.heuristic_score != null && (
            <DetailRow label="Heuristic Score" value={`${report.heuristics.heuristic_score} / 100`} />
          )}
          {report.heuristics.url_entropy_value != null && (
            <DetailRow label="URL Entropy" value={report.heuristics.url_entropy_value} status={report.heuristics.high_entropy ? "bad" : "good"} />
          )}
          {report.heuristics.phishing_keywords && report.heuristics.phishing_keywords.length > 0 && (
            <DetailRow label="Phishing Keywords" value={report.heuristics.phishing_keywords.join(", ")} status="bad" />
          )}
          {report.heuristics.obfuscated_content && report.heuristics.obfuscated_content.length > 0 && (
            <DetailRow label="Obfuscation Patterns" value={`${report.heuristics.obfuscated_content.length} found`} status="bad" />
          )}
        </CollapsibleSection>
      )}

      {report.ml_prediction && report.ml_prediction.prediction != null && (
        <CollapsibleSection title="ML Classifier Details">
          <DetailRow label="Prediction" value={report.ml_prediction.label} status={report.ml_prediction.label === "benign" ? "good" : "bad"} />
          <DetailRow label="Malicious Probability" value={`${(report.ml_prediction.probability * 100).toFixed(1)}%`} status={report.ml_prediction.probability > 0.5 ? "bad" : "good"} />
        </CollapsibleSection>
      )}
    </div>
  );
}

export default SecurityReport;
