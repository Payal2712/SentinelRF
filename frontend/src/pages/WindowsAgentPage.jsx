import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Laptop, RefreshCw, ShieldCheck } from "lucide-react";
import RiskBadge from "../components/RiskBadge";
import { fetchScanHistory } from "../services/api";
import { extractApiErrorMessage, formatTimestamp, truncateHash } from "../utils/formatters";

export default function WindowsAgentPage() {
  const [agentScans, setAgentScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadAgentHistory = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchScanHistory({ limit: 100 });
      const filtered = (data.items || []).filter((item) => item.scan_source === "windows_agent");
      setAgentScans(filtered);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAgentHistory();
  }, [loadAgentHistory]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Windows Protection Agent</h1>
          <p>
            Optional Windows local endpoint agent for verified quarantine and confirmed deletion of
            local Downloads/Desktop originals.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={loadAgentHistory}
          disabled={loading}
        >
          <RefreshCw size={15} />
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
        </div>
      )}

      <div className="two-col-grid">
        <div className="card">
          <h2 className="section-title">
            <Laptop size={17} />
            Agent Installation &amp; Commands
          </h2>
          <pre className="code-block">
{`# 1. Install lightweight agent environment (Windows)
.\\agent\\install_agent.ps1

# 2. Scan a local file with explicit deletion confirmation
.\\agent\\.venv\\Scripts\\python.exe agent\\windows_agent.py \`
  --api-url <YOUR_BACKEND_HTTPS_URL>/api \`
  --username <YOUR_USERNAME> \`
  scan-file --path "$env:USERPROFILE\\Downloads\\sample.pdf"

# 3. Restore a quarantined file safely (non-executable)
.\\agent\\.venv\\Scripts\\python.exe agent\\windows_agent.py \`
  --api-url <YOUR_BACKEND_HTTPS_URL>/api \`
  --username <YOUR_USERNAME> \`
  restore --quarantine-id <ID> --dest-dir "$env:USERPROFILE\\Desktop\\Restored"`}
          </pre>
        </div>

        <div className="card">
          <h2 className="section-title">
            <ShieldCheck size={17} />
            Safety Boundaries &amp; Cross-Platform Note
          </h2>
          <ul style={{ margin: 0, paddingLeft: "1.2rem", color: "var(--text-secondary)", fontSize: "0.86rem", display: "flex", flexDirection: "column", gap: "0.45rem" }}>
            <li>Never executes scanned or restored files.</li>
            <li>Blocks drive roots (C:\, D:\), Windows system directories, symlinks, and traversal.</li>
            <li>
              Requires explicit user confirmation <strong>and</strong> backend AES-256-GCM + SHA-256
              verification (<code>/quarantine/&#123;id&#125;/verify</code>) before deleting the local original.
            </li>
            <li>
              <strong>Ubuntu &amp; Web Browser Users:</strong> This agent is not required for cloud
              scanning on Ubuntu Linux or Windows browsers.
            </li>
          </ul>
        </div>
      </div>

      <div className="card">
        <h2 className="section-title">Windows Agent Scan &amp; Local Deletion Audit</h2>
        {loading && !agentScans.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>Loading agent scan records...</p>
        ) : !agentScans.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>
            No Windows Local Protection Agent scans have been submitted yet.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>SHA-256</th>
                  <th>Risk</th>
                  <th>Action</th>
                  <th>Original Local File</th>
                  <th>Status Note</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {agentScans.map((item) => (
                  <tr key={item.scan_id}>
                    <td>{item.original_filename}</td>
                    <td className="mono" title={item.sha256}>
                      {truncateHash(item.sha256)}
                    </td>
                    <td>
                      <RiskBadge level={item.risk_level} />
                    </td>
                    <td>{item.action_taken}</td>
                    <td>
                      <span
                        className={`badge ${
                          item.original_file_deleted ? "badge-low" : "badge-neutral"
                        }`}
                      >
                        {item.original_file_deleted ? "Deleted" : "Retained"}
                      </span>
                    </td>
                    <td style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                      {item.original_file_note}
                    </td>
                    <td>{formatTimestamp(item.scanned_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
