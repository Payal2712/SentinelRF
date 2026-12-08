import React, { useCallback, useEffect, useState } from "react";
import { Activity, AlertTriangle, Cpu, Database, RefreshCw, Signature } from "lucide-react";
import { fetchSystemStatus } from "../services/api";
import { extractApiErrorMessage, formatTimestamp } from "../utils/formatters";

export default function EngineStatusPage() {
  const [statusData, setStatusData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchSystemStatus();
      setStatusData(data);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const yara = statusData?.signature_engines?.yara;
  const clamav = statusData?.signature_engines?.clamav;
  const mlEval = statusData?.ml_evaluation;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Security Engine Status</h1>
          <p>
            Live diagnostic readout for YARA rules, ClamAV signatures, EMBER PE Random Forest, and
            MongoDB persistence.
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadStatus} disabled={loading}>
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

      {loading && !statusData ? (
        <div className="card">Checking security engines...</div>
      ) : (
        statusData && (
          <div className="two-col-grid">
            <div className="card">
              <h2 className="section-title">
                <Signature size={17} />
                YARA Pattern Engine
              </h2>
              <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", fontSize: "0.86rem" }}>
                <div>
                  <strong>Availability:</strong>{" "}
                  <span className={`badge ${yara?.available ? "badge-low" : "badge-critical"}`}>
                    {yara?.available ? "Active" : "Unavailable"}
                  </span>
                </div>
                <div>
                  <strong>Rule Files:</strong> {yara?.rule_files?.join(", ") || "None"}
                </div>
                <div>
                  <strong>Rules Updated:</strong> {formatTimestamp(yara?.rules_updated_at)}
                </div>
                <div>
                  <strong>Staleness Check:</strong>{" "}
                  {yara?.outdated ? "Outdated (>30 days)" : "Up to date"}
                </div>
              </div>
            </div>

            <div className="card">
              <h2 className="section-title">
                <Activity size={17} />
                ClamAV Antivirus Engine
              </h2>
              <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", fontSize: "0.86rem" }}>
                <div>
                  <strong>Availability:</strong>{" "}
                  <span className={`badge ${clamav?.available ? "badge-low" : "badge-medium"}`}>
                    {clamav?.available ? "Installed & Ready" : "Not Installed on Host"}
                  </span>
                </div>
                <div>
                  <strong>Database Updated:</strong>{" "}
                  {clamav?.database_updated_at ? formatTimestamp(clamav.database_updated_at) : "N/A"}
                </div>
                <div>
                  <strong>Database Freshness:</strong>{" "}
                  {clamav?.outdated === true
                    ? "Outdated (>7 days)"
                    : clamav?.outdated === false
                      ? "Current"
                      : "Unavailable"}
                </div>
                <div style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                  {clamav?.update_instructions}
                </div>
              </div>
            </div>

            <div className="card">
              <h2 className="section-title">
                <Cpu size={17} />
                Machine Learning Engine (PE Only)
              </h2>
              <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", fontSize: "0.86rem" }}>
                <div>
                  <strong>Status:</strong>{" "}
                  <span
                    className={`badge ${
                      statusData.ml_model_loaded ? "badge-low" : "badge-critical"
                    }`}
                  >
                    {statusData.ml_model_loaded ? "Loaded" : "Unavailable"}
                  </span>
                </div>
                <div>
                  <strong>Model:</strong> {mlEval?.model_type || "N/A"}
                </div>
                <div>
                  <strong>Dataset:</strong> {mlEval?.dataset?.name || "N/A"}
                </div>
                <div>
                  <strong>PE Feature Count:</strong> {mlEval?.feature_count ?? "N/A"}
                </div>
                <div>
                  <strong>Trained At:</strong> {formatTimestamp(mlEval?.trained_at_utc)}
                </div>
              </div>
            </div>

            <div className="card">
              <h2 className="section-title">
                <Database size={17} />
                Database &amp; Quarantine Persistence
              </h2>
              <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", fontSize: "0.86rem" }}>
                <div>
                  <strong>MongoDB Connection:</strong>{" "}
                  <span
                    className={`badge ${
                      statusData.database_connected ? "badge-low" : "badge-critical"
                    }`}
                  >
                    {statusData.database_connected ? "Connected" : "Disconnected"}
                  </span>
                </div>
                <div>
                  <strong>Quarantine Storage Mode:</strong> {statusData.quarantine_storage_mode}
                </div>
                <div>
                  <strong>Encryption Standard:</strong> AES-256-GCM + SHA-256 Verification
                </div>
              </div>
            </div>
          </div>
        )
      )}
    </div>
  );
}
