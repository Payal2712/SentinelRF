import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  FileSearch,
  Globe,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import RiskBadge from "../components/RiskBadge";
import StatCard from "../components/StatCard";
import { fetchDashboardStats } from "../services/api";
import {
  extractApiErrorMessage,
  formatTimestamp,
  truncateHash,
} from "../utils/formatters";

const STATUS_BREAKDOWN = [
  { key: "Clean (no threats detected)", label: "Clean", color: "var(--status-clean)" },
  { key: "Suspicious", label: "Suspicious", color: "var(--status-suspicious)" },
  { key: "High Risk", label: "Confirmed Threat / High Risk", color: "var(--status-high)" },
  { key: "Critical", label: "Critical Threat", color: "var(--status-critical)" },
  { key: "Unable to Analyze", label: "Unable to Analyze", color: "var(--text-muted)" },
];

export default function DashboardPage({ onNavigate }) {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const dashData = await fetchDashboardStats(8);
      setStats(dashData);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const totalScans = stats?.total_scans ?? 0;
  const cleanCount = stats?.benign_count ?? 0;
  const flaggedCount = (stats?.suspicious_count ?? 0) + (stats?.malicious_count ?? 0);
  const quarantinedCount = stats?.active_quarantined_count ?? 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Threat Protection Dashboard</h1>
          <p>Summary of your file scans, URL checks, and quarantine vault.</p>
        </div>
        <div style={{ display: "flex", gap: "0.55rem", flexWrap: "wrap" }}>
          <button type="button" className="btn btn-secondary" onClick={loadData} disabled={loading}>
            <RefreshCw size={15} />
            {loading ? "Refreshing..." : "Refresh"}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => onNavigate("url-scan")}
          >
            <Globe size={15} />
            Scan URL
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => onNavigate("file-scan")}
          >
            <FileSearch size={15} />
            Scan File
          </button>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          <AlertTriangle size={17} />
          <span>Unable to load dashboard summary: {error}</span>
        </div>
      )}

      {loading && !stats ? (
        <div className="card">Loading scan overview...</div>
      ) : (
        <>
          <div className="stats-grid-4">
            <StatCard label="Total Files Scanned" value={totalScans} icon={Activity} />
            <StatCard
              label="Clean Files"
              value={cleanCount}
              icon={ShieldCheck}
              accentColor="var(--status-clean)"
            />
            <StatCard
              label="Flagged Files"
              value={flaggedCount}
              icon={ShieldAlert}
              accentColor="var(--status-high)"
            />
            <StatCard
              label="Quarantine Vault"
              value={quarantinedCount}
              icon={Lock}
              accentColor="var(--accent-primary)"
            />
          </div>

          <div className="card">
            <h2 className="section-title">Classification Summary</h2>
            <div className="risk-bars">
              {STATUS_BREAKDOWN.map(({ key, label, color }) => {
                const count =
                  key === "Unable to Analyze"
                    ? (stats?.unable_to_analyze_count ?? stats?.risk_distribution?.[key] ?? 0)
                    : (stats?.risk_distribution?.[key] ?? 0);
                const pct = totalScans > 0 ? Math.round((count / totalScans) * 100) : 0;
                return (
                  <div key={key} className="risk-bar-row">
                    <div className="risk-bar-label">
                      <span>{label}</span>
                      <span style={{ color: "var(--text-secondary)" }}>
                        {count} ({pct}%)
                      </span>
                    </div>
                    <div className="progress-track">
                      <div
                        className="progress-fill"
                        style={{ width: `${pct}%`, background: color }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="card">
            <div className="page-header" style={{ marginBottom: "0.85rem", alignItems: "center" }}>
              <h2 className="section-title" style={{ margin: 0 }}>
                Recent Scan Activity
              </h2>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onNavigate("history")}
              >
                Full Scan History
              </button>
            </div>
            {!stats?.recent_scans?.length ? (
              <p style={{ margin: 0, color: "var(--text-secondary)" }}>
                No scans recorded yet. Use File Scanner or URL Scanner to inspect a file or link.
              </p>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Type</th>
                      <th>SHA-256</th>
                      <th>Classification</th>
                      <th>Action</th>
                      <th>Scanned At</th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.recent_scans.map((scan) => (
                      <tr key={scan.scan_id}>
                        <td>{scan.original_filename}</td>
                        <td>{scan.detected_file_type || "—"}</td>
                        <td className="mono" title={scan.sha256}>
                          {truncateHash(scan.sha256)}
                        </td>
                        <td>
                          <RiskBadge level={scan.threat_status || scan.risk_level} />
                        </td>
                        <td>{scan.action_taken}</td>
                        <td>{formatTimestamp(scan.scanned_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
