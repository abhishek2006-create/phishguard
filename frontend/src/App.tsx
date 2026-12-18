import { type FormEvent, useCallback, useEffect, useState } from "react";
import {
  getHistory,
  getStats,
  getReports,
  getDomainRules,
  createDomainRule,
  deleteDomainRule,
  scanUrl,
  submitReport,
  updateReportStatus,
  type DashboardStats,
  type HistoryItem,
  type ScanResult,
  type URLReport,
  type ReportReason,
  type DomainRule,
  type DomainRuleType,
} from "./services/api";
import "./App.css";

function formatDate(value: string) {
  return new Date(value).toLocaleString();
}

function percentage(value?: number) {
  if (value === undefined || !Number.isFinite(value)) return "N/A";
  return `${(value * 100).toFixed(2)}%`;
}

function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [pageLoading, setPageLoading] = useState(true);
  const [error, setError] = useState("");
  const [refreshError, setRefreshError] = useState("");
  const [reports, setReports] = useState<URLReport[]>([]);
  const [reportReason, setReportReason] =
    useState<ReportReason>("false_positive");
  const [reportDescription, setReportDescription] = useState("");
  const [reportLoading, setReportLoading] = useState(false);
  const [reportMessage, setReportMessage] = useState("");
  const [reportError, setReportError] = useState("");
  const [domainRules, setDomainRules] = useState<DomainRule[]>([]);
  const [ruleDomain, setRuleDomain] = useState("");
  const [ruleType, setRuleType] = useState<DomainRuleType>("block");
  const [ruleDescription, setRuleDescription] = useState("");
  const [ruleLoading, setRuleLoading] = useState(false);
  const [ruleError, setRuleError] = useState("");
  const [ruleMessage, setRuleMessage] = useState("");

  const refreshDashboard = useCallback(async () => {
    setRefreshError("");

    const [historyResult, statsResult, reportsResult, rulesResult] =
      await Promise.allSettled([
        getHistory(10),
        getStats(),
        getReports(),
        getDomainRules(),
      ]);

    const errors: string[] = [];

    if (historyResult.status === "fulfilled") {
      setHistory(historyResult.value.items);
    } else {
      errors.push("Could not load scan history.");
    }

    if (statsResult.status === "fulfilled") {
      setStats(statsResult.value);
    } else {
      errors.push("Could not load dashboard statistics.");
    }

    if (reportsResult.status === "fulfilled") {
      setReports(reportsResult.value.items);
    } else {
      errors.push("Could not load submitted reports.");
    }

    if (rulesResult.status === "fulfilled") {
      setDomainRules(rulesResult.value.items);
    } else {
      console.error("Failed to load domain rules:", rulesResult.reason);
    }

    if (rulesResult.status === "fulfilled") {
      setDomainRules(rulesResult.value.items);
    } else {
      setRefreshError((previous) =>
        previous
          ? `${previous} Domain rules are unavailable.`
          : "Could not load domain rules.",
      );
    }
    if (rulesResult.status === "fulfilled") {
      setDomainRules(rulesResult.value.items);
    } else {
      errors.push("Could not load domain rules.");
    }

    if (errors.length > 0) {
      setRefreshError(errors.join(" "));
    }
  }, []);

  useEffect(() => {
    let active = true;

    async function loadDashboard() {
      const [historyResult, statsResult, reportsResult, rulesResult] =
        await Promise.allSettled([
          getHistory(10),
          getStats(),
          getReports(),
          getDomainRules(),
        ]);
      if (rulesResult.status === "fulfilled") {
        setDomainRules(rulesResult.value.items);
      } else {
        console.error("Failed to load domain rules:", rulesResult.reason);
      }
      if (!active) return;

      if (historyResult.status === "fulfilled") {
        setHistory(historyResult.value.items);
      } else {
        setRefreshError("Could not load scan history. Check the backend.");
      }

      if (statsResult.status === "fulfilled") {
        setStats(statsResult.value);
      } else {
        setRefreshError((previous) =>
          previous
            ? `${previous} Statistics are unavailable.`
            : "Could not load dashboard statistics.",
        );
      }
      if (reportsResult.status === "fulfilled") {
        setReports(reportsResult.value.items);
      } else {
        setRefreshError((previous) =>
          previous
            ? `${previous} Submitted reports are unavailable.`
            : "Could not load submitted reports.",
        );
      }
      setPageLoading(false);
    }

    loadDashboard();

    return () => {
      active = false;
    };
  }, []);

  async function handleScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const trimmedUrl = url.trim();

    if (!trimmedUrl) {
      setError("Please enter a URL to scan.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const data = await scanUrl(trimmedUrl);
      setResult(data);
      await refreshDashboard();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "An unexpected error occurred.",
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleReportSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (!result) {
      setReportError("Scan a URL before submitting a report.");
      return;
    }

    setReportLoading(true);
    setReportError("");
    setReportMessage("");

    try {
      await submitReport({
        url: result.normalized_url,
        reason: reportReason,
        description: reportDescription.trim() || undefined,
      });

      setReportMessage("Your report was submitted successfully.");
      setReportDescription("");
      setReportReason("false_positive");

      const reportsResult = await getReports();
      setReports(reportsResult.items);
    } catch (err) {
      setReportError(
        err instanceof Error ? err.message : "Could not submit your report.",
      );
    } finally {
      setReportLoading(false);
    }
  }

  async function handleModeration(
    reportId: number,
    status: "reviewed" | "rejected",
  ) {
    try {
      setReportError("");

      const updatedReport = await updateReportStatus(reportId, status);

      setReports((previous) =>
        previous.map((report) =>
          report.id === reportId ? updatedReport : report,
        ),
      );
    } catch (err) {
      setReportError(
        err instanceof Error ? err.message : "Could not update report status.",
      );
    }
  }

  async function handleDomainRuleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    const domain = ruleDomain.trim().toLowerCase();

    if (!domain) {
      setRuleError("Enter a domain.");
      return;
    }

    setRuleLoading(true);
    setRuleError("");
    setRuleMessage("");

    try {
      await createDomainRule({
        domain,
        rule_type: ruleType,
        description: ruleDescription.trim() || undefined,
      });

      setRuleDomain("");
      setRuleDescription("");
      setRuleMessage(`Domain successfully added to the ${ruleType} list.`);

      const response = await getDomainRules();
      setDomainRules(response.items);
    } catch (err) {
      setRuleError(
        err instanceof Error ? err.message : "Could not create domain rule.",
      );
    } finally {
      setRuleLoading(false);
    }
  }

  async function handleDeleteDomainRule(ruleId: number) {
    setRuleError("");
    setRuleMessage("");

    try {
      await deleteDomainRule(ruleId);

      setDomainRules((previous) =>
        previous.filter((rule) => rule.id !== ruleId),
      );

      setRuleMessage("Domain rule deleted successfully.");
    } catch (err) {
      setRuleError(
        err instanceof Error ? err.message : "Could not delete domain rule.",
      );
    }
  }

  const prediction = result?.ml?.prediction?.toLowerCase();
  const isPhishing = prediction === "phishing";
  const mlAvailable = result?.ml?.status === "available";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">P</div>
          <div>
            <h1>PhishGuard</h1>
            <span>URL SECURITY PLATFORM</span>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <a className="nav-link active" href="#overview">
          <span>▦</span> Overview
        </a>
        <a className="nav-link" href="#scanner">
          <span>⌕</span> URL Scanner
        </a>
        <a className="nav-link" href="#history">
          <span>◷</span> Scan History
        </a>
        <a className="nav-link" href="#reports">
          <span>!</span> Reports
        </a>
        <a className="nav-link" href="#domain-rules">
          <span>⚙</span> Domain Rules
        </a>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot" />
            <div>
              <strong>Security Engine</strong>
              <small>Connected to API</small>
            </div>
          </div>
          <p>PhishGuard · MVP</p>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div>
            <span className="eyebrow">SECURITY CENTER</span>
            <h2>Overview</h2>
          </div>
          <div className="topbar-status">
            <span className="status-dot" />
            Backend integration
          </div>
        </header>

        <section className="welcome-section">
          <div>
            <span className="eyebrow">THREAT DETECTION DASHBOARD</span>
            <h2>Protect your digital space.</h2>
            <p>
              Analyze suspicious URLs using machine learning and rule-based
              security signals.
            </p>
          </div>
          <div className="welcome-shield">⬡</div>
        </section>

        <section className="stats-grid">
          <StatCard
            label="Total scans"
            value={stats?.total_checks}
            icon="↗"
            description="All recorded URL checks"
          />
          <StatCard
            label="Suspicious scans"
            value={stats?.suspicious_checks}
            icon="⚠"
            description="Flagged by rule-based analysis"
          />
          <StatCard
            label="High risk"
            value={stats?.high_risk_checks}
            icon="!"
            description="High rule-based risk level"
          />
          <StatCard
            label="Low / medium"
            value={stats?.low_or_medium_checks}
            icon="✓"
            description="Other rule-based risk levels"
          />
        </section>

        {refreshError && (
          <div className="notice warning-notice">{refreshError}</div>
        )}

        <section className="scanner-section panel" id="scanner">
          <div className="section-heading">
            <div>
              <span className="eyebrow">URL ANALYSIS</span>
              <h2>Scan a website</h2>
              <p>Enter a URL to check its potential phishing risk.</p>
            </div>
            <div className="scanner-icon">⌕</div>
          </div>

          <form className="scanner-form" onSubmit={handleScan}>
            <label htmlFor="url-input">Website URL</label>
            <div className="input-row">
              <span className="input-icon">↗</span>
              <input
                id="url-input"
                type="text"
                placeholder="https://example.com"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                disabled={loading}
                autoComplete="url"
              />
              <button type="submit" disabled={loading}>
                {loading ? "Analyzing..." : "Scan URL"}
                {!loading && <span> →</span>}
              </button>
            </div>
            <small>
              The URL is analyzed by your backend. Do not open suspicious links.
            </small>
          </form>

          {error && (
            <div className="notice error-notice" role="alert">
              {error}
            </div>
          )}

          {result && (
            <div className="results-area" aria-live="polite">
              <div className="result-header">
                <div>
                  <span className="eyebrow">SCAN RESULT · #{result.id}</span>
                  <h3>Analysis complete</h3>
                </div>
                <span
                  className={`risk-badge ${isPhishing ? "danger" : mlAvailable ? "safe" : "neutral"}`}
                >
                  {mlAvailable
                    ? result.ml?.prediction?.toUpperCase()
                    : "ML UNAVAILABLE"}
                </span>
              </div>

              <div className="scanned-url">
                <span>SCANNED DOMAIN</span>
                <strong>{result.domain}</strong>
                <small>{result.normalized_url}</small>
              </div>

              <div className="result-grid">
                <div className="result-card">
                  <span className="card-label">ML PHISHING PROBABILITY</span>
                  <strong
                    className={`probability ${isPhishing ? "danger-text" : "safe-text"}`}
                  >
                    {percentage(result.ml?.phishing_probability)}
                  </strong>
                  <p>Estimated probability from the ML model</p>
                  <div className="progress-track">
                    <div
                      className={`progress-fill ${isPhishing ? "danger-fill" : ""}`}
                      style={{
                        width: `${Math.min(
                          100,
                          Math.max(
                            0,
                            (result.ml?.phishing_probability ?? 0) * 100,
                          ),
                        )}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="result-card">
                  <span className="card-label">RULE-BASED RISK SCORE</span>
                  <strong className="probability">
                    {result.risk_score.toFixed(0)}
                    <span className="score-out-of"> / 100</span>
                  </strong>
                  <p>
                    Risk level:{" "}
                    <strong className="inline-value">
                      {result.risk_level.toUpperCase()}
                    </strong>
                  </p>
                  <div className="progress-track">
                    <div
                      className="progress-fill risk-fill"
                      style={{
                        width: `${Math.min(100, Math.max(0, result.risk_score))}%`,
                      }}
                    />
                  </div>
                </div>
              </div>

              <div className="model-details">
                <div>
                  <span>Algorithm</span>
                  <strong>{result.ml?.algorithm ?? "Unavailable"}</strong>
                </div>
                <div>
                  <span>Decision threshold</span>
                  <strong>
                    {result.ml?.threshold !== undefined
                      ? percentage(result.ml.threshold)
                      : "N/A"}
                  </strong>
                </div>
                <div>
                  <span>Model version</span>
                  <strong>{result.ml?.model_version ?? "N/A"}</strong>
                </div>
                <div>
                  <span>Detection method</span>
                  <strong>{result.detection_method}</strong>
                </div>
              </div>

              <div className="reasons-section">
                <h4>Rule-based detection signals</h4>
                {result.reasons.length > 0 ? (
                  <ul className="reason-list">
                    {result.reasons.map((reason, index) => (
                      <li key={`${reason.signal}-${index}`}>
                        <span>⚠</span>
                        <span>{reason.signal}</span>
                        <strong>+{reason.points}</strong>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="empty-message">
                    No suspicious rule-based signals were detected.
                  </p>
                )}
              </div>

              <p className="disclaimer">{result.disclaimer}</p>
              <div className="report-form-section">
                <h4>Report an incorrect result</h4>
                <p>
                  Help improve PhishGuard by reporting a potentially incorrect
                  classification.
                </p>

                <form onSubmit={handleReportSubmit}>
                  <label htmlFor="report-reason">Report reason</label>

                  <select
                    id="report-reason"
                    value={reportReason}
                    onChange={(event) =>
                      setReportReason(event.target.value as ReportReason)
                    }
                    disabled={reportLoading}
                  >
                    <option value="false_positive">
                      False positive — legitimate URL flagged
                    </option>
                    <option value="false_negative">
                      False negative — suspicious URL marked legitimate
                    </option>
                    <option value="other">Other issue</option>
                  </select>

                  <label htmlFor="report-description">
                    Additional details (optional)
                  </label>

                  <textarea
                    id="report-description"
                    rows={3}
                    maxLength={1000}
                    placeholder="Explain why you think this result is incorrect..."
                    value={reportDescription}
                    onChange={(event) =>
                      setReportDescription(event.target.value)
                    }
                    disabled={reportLoading}
                  />

                  <button type="submit" disabled={reportLoading}>
                    {reportLoading ? "Submitting..." : "Submit report"}
                  </button>
                </form>

                {reportMessage && (
                  <div className="notice success-notice" role="status">
                    {reportMessage}
                  </div>
                )}

                {reportError && (
                  <div className="notice error-notice" role="alert">
                    {reportError}
                  </div>
                )}
              </div>
            </div>
          )}
        </section>

        <section className="history-section panel" id="history">
          <div className="section-heading history-heading">
            <div>
              <span className="eyebrow">RECENT ACTIVITY</span>
              <h2>Scan history</h2>
              <p>Your latest saved URL analysis results.</p>
            </div>
            <button
              className="secondary-button"
              onClick={refreshDashboard}
              type="button"
            >
              ↻ Refresh
            </button>
          </div>

          {pageLoading ? (
            <p className="empty-message">Loading scan history...</p>
          ) : history.length === 0 ? (
            <p className="empty-message">No scans recorded yet.</p>
          ) : (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Website</th>
                    <th>ML prediction</th>
                    <th>Probability</th>
                    <th>Risk score</th>
                    <th>Date</th>
                  </tr>
                </thead>
                <tbody>
                  {history.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <strong>{item.domain}</strong>
                        <small>Scan #{item.id}</small>
                      </td>
                      <td>
                        {item.ml?.status === "available" ? (
                          <span
                            className={`table-badge ${
                              item.ml.prediction?.toLowerCase() === "phishing"
                                ? "danger"
                                : "safe"
                            }`}
                          >
                            {item.ml.prediction}
                          </span>
                        ) : (
                          <span className="muted">Not available</span>
                        )}
                      </td>
                      <td>{percentage(item.ml?.phishing_probability)}</td>
                      <td>{item.risk_score.toFixed(0)} / 100</td>
                      <td className="date-cell">
                        {formatDate(item.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="domain-rules-section panel" id="domain-rules">
          <div className="section-heading">
            <div>
              <span className="eyebrow">ADMINISTRATION</span>
              <h2>Domain allowlist &amp; blocklist</h2>
              <p>
                Manage domains that should always be allowed or blocked by the
                administrator.
              </p>
            </div>
          </div>

          <form className="scanner-form" onSubmit={handleDomainRuleSubmit}>
            <label htmlFor="rule-domain">Domain name</label>
            <input
              id="rule-domain"
              type="text"
              placeholder="example.com"
              value={ruleDomain}
              onChange={(event) => setRuleDomain(event.target.value)}
              disabled={ruleLoading}
              required
            />

            <label htmlFor="rule-type">Policy action</label>
            <select
              id="rule-type"
              value={ruleType}
              onChange={(event) =>
                setRuleType(event.target.value as DomainRuleType)
              }
              disabled={ruleLoading}
            >
              <option value="allow">Allowlist — Always allow</option>
              <option value="block">Blocklist — Block navigation</option>
            </select>

            <label htmlFor="rule-description">Description (optional)</label>
            <textarea
              id="rule-description"
              rows={2}
              maxLength={1000}
              placeholder="Why is this domain being allowed or blocked?"
              value={ruleDescription}
              onChange={(event) => setRuleDescription(event.target.value)}
              disabled={ruleLoading}
            />

            <button type="submit" disabled={ruleLoading}>
              {ruleLoading ? "Saving rule..." : "Add domain rule"}
            </button>
          </form>

          {ruleMessage && (
            <div className="notice success-notice" role="status">
              {ruleMessage}
            </div>
          )}

          {ruleError && (
            <div className="notice error-notice" role="alert">
              {ruleError}
            </div>
          )}

          <div className="section-heading">
            <div>
              <h3>Configured domain rules</h3>
              <p>{domainRules.length} rule(s) configured</p>
            </div>

            <button
              type="button"
              className="secondary-button"
              onClick={async () => {
                try {
                  const response = await getDomainRules();
                  setDomainRules(response.items);
                  setRuleError("");
                } catch (err) {
                  setRuleError(
                    err instanceof Error
                      ? err.message
                      : "Could not refresh domain rules.",
                  );
                }
              }}
            >
              Refresh rules
            </button>
          </div>

          {domainRules.length === 0 ? (
            <p className="empty-message">
              No administrator domain rules configured.
            </p>
          ) : (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Domain</th>
                    <th>Policy</th>
                    <th>Description</th>
                    <th>Created</th>
                    <th>Action</th>
                  </tr>
                </thead>

                <tbody>
                  {domainRules.map((rule) => (
                    <tr key={rule.id}>
                      <td>
                        <strong>{rule.domain}</strong>
                      </td>

                      <td>
                        <span
                          className={`table-badge ${
                            rule.rule_type === "block" ? "danger" : "safe"
                          }`}
                        >
                          {rule.rule_type.toUpperCase()}
                        </span>
                      </td>

                      <td>{rule.description || "No description"}</td>

                      <td className="date-cell">
                        {formatDate(rule.created_at)}
                      </td>

                      <td>
                        <button
                          type="button"
                          className="reject-button"
                          disabled={ruleLoading}
                          onClick={() => handleDeleteDomainRule(rule.id)}
                        >
                          Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="reports-section panel" id="reports">
          <div className="section-heading history-heading">
            <div>
              <span className="eyebrow">USER FEEDBACK</span>
              <h2>Submitted reports</h2>
              <p>Review reported URL classification issues.</p>
            </div>

            <button
              className="secondary-button"
              onClick={refreshDashboard}
              type="button"
            >
              Refresh reports
            </button>
          </div>

          {reports.length === 0 ? (
            <p className="empty-message">No reports submitted yet.</p>
          ) : (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Report ID</th>
                    <th>Reported URL</th>
                    <th>Reason</th>
                    <th>Description</th>
                    <th>Status</th>
                    <th>Submitted</th>
                    <th>Actions</th>
                  </tr>
                </thead>

                <tbody>
                  {reports.map((report) => (
                    <tr key={report.id}>
                      <td>#{report.id}</td>

                      <td className="report-url">{report.url}</td>

                      <td>{report.reason.replaceAll("_", " ")}</td>

                      <td>{report.description || "No details provided"}</td>

                      <td>
                        <span className="table-badge neutral">
                          {report.status}
                        </span>
                      </td>

                      <td className="date-cell">
                        {formatDate(report.created_at)}
                      </td>
                      <td>
                        {report.status === "pending" ? (
                          <div className="report-actions">
                            <button
                              type="button"
                              onClick={() =>
                                handleModeration(report.id, "reviewed")
                              }
                            >
                              Review
                            </button>

                            <button
                              type="button"
                              className="reject-button"
                              onClick={() =>
                                handleModeration(report.id, "rejected")
                              }
                            >
                              Reject
                            </button>
                          </div>
                        ) : (
                          <span className="muted">Completed</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <footer className="footer">
          <span>PhishGuard · URL Security Platform</span>
          <span>ML-powered detection · Hybrid analysis</span>
        </footer>
      </main>
    </div>
  );
}

interface StatCardProps {
  label: string;
  value?: number;
  icon: string;
  description: string;
}

function StatCard({ label, value, icon, description }: StatCardProps) {
  return (
    <article className="stat-card">
      <div className="stat-top">
        <span>{label}</span>
        <span className="stat-icon">{icon}</span>
      </div>
      <strong className="stat-value">
        {value === undefined ? "—" : value.toLocaleString()}
      </strong>
      <small>{description}</small>
    </article>
  );
}

export default App;
