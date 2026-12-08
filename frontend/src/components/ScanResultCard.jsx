import React, { useState } from "react";
import { AlertTriangle, Check, Copy, HelpCircle, Link2, Lock, ShieldCheck } from "lucide-react";
import RiskBadge from "./RiskBadge";
import { formatBytes, formatProbability, formatTimestamp } from "../utils/formatters";

export default function ScanResultCard({
  result,
  onConfirmQuarantine = null,
  onDismissQuarantine = null,
  isQuarantining = false,
}) {
  const [copied, setCopied] = useState(false);

  if (!result) return null;

  const handleCopyHash = async () => {
    try {
      await navigator.clipboard.writeText(result.sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const primaryStatus = result.threat_status || result.risk_level;
  const reasons = result.reasons || [];
  const ml = result.ml_result || {};
  const mlApplicable = Boolean(ml.applicable);
  const warnings = result.structural_result?.warnings || [];

  return (
    <div className="card" data-testid="scan-result-card">
      <div className="page-header" style={{ marginBottom: "0.95rem" }}>
        <div>
          <h2 style={{ margin: 0, fontSize: "1.1rem" }}>{result.original_filename}</h2>
          <p style={{ margin: "0.22rem 0 0", color: "var(--text-secondary)", fontSize: "0.83rem" }}>
            Type: <strong>{result.detected_file_type || "UNKNOWN"}</strong> &bull; Size:{" "}
            {formatBytes(result.file_size_bytes)} &bull; Source: {result.scan_source} &bull;{" "}
            {formatTimestamp(result.scanned_at)}
          </p>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
          <RiskBadge level={primaryStatus} />
          {result.action_taken === "QUARANTINED" ? (
            <span className="badge badge-high">
              <Lock size={13} />
              Quarantined (AES-256-GCM)
            </span>
          ) : result.action_taken === "PENDING_CONFIRMATION" ? (
            <span className="badge badge-medium">
              <AlertTriangle size={13} />
              Awaiting Confirmation
            </span>
          ) : result.action_taken === "UNABLE_TO_ANALYZE" ? (
            <span className="badge badge-neutral">
              <HelpCircle size={13} />
              Unable to Analyze
            </span>
          ) : (
            <span className="badge badge-low">
              <ShieldCheck size={13} />
              Cleared
            </span>
          )}
        </div>
      </div>

      <div className="feature-chip" style={{ marginBottom: "0.9rem" }}>
        <div className="feature-chip-label">Scan Result &amp; Findings</div>
        <div style={{ marginTop: "0.28rem", fontSize: "0.88rem" }}>
          {result.assessment_summary || result.verdict}
        </div>

        {reasons.length > 0 && (
          <ul
            style={{
              margin: "0.45rem 0 0",
              paddingLeft: "1.15rem",
              fontSize: "0.82rem",
              color: "#fdba74",
            }}
          >
            {reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        )}

        {warnings.length > 0 && reasons.length === 0 && (
          <ul
            style={{
              margin: "0.45rem 0 0",
              paddingLeft: "1.15rem",
              fontSize: "0.82rem",
              color: "var(--text-secondary)",
            }}
          >
            {warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        )}

        {result.source_url && (
          <div
            style={{
              marginTop: "0.5rem",
              fontSize: "0.8rem",
              color: "var(--text-secondary)",
              wordBreak: "break-all",
            }}
          >
            <Link2 size={12} style={{ verticalAlign: "middle", marginRight: "0.25rem" }} />
            <strong>Source URL:</strong> {result.source_url}
            {result.url_resolution_note && <span> ({result.url_resolution_note})</span>}
          </div>
        )}

        {result.extension_mismatch && (
          <div style={{ marginTop: "0.4rem", fontSize: "0.8rem", color: "#fbbf24" }}>
            Notice: File extension mismatch detected relative to file signature.
          </div>
        )}

        {mlApplicable && ml.probability !== null && ml.probability !== undefined && (
          <div style={{ marginTop: "0.4rem", fontSize: "0.8rem", color: "var(--text-secondary)" }}>
            Executable risk score: <strong>{formatProbability(ml.probability)}</strong>
          </div>
        )}
      </div>

      {result.action_taken === "PENDING_CONFIRMATION" && result.quarantine_recommended && (
        <div
          className="feature-chip"
          data-testid="quarantine-confirmation-box"
          style={{
            marginBottom: "0.9rem",
            borderColor: "rgba(245, 158, 11, 0.45)",
            background: "rgba(245, 158, 11, 0.08)",
          }}
        >
          <div className="feature-chip-label" style={{ color: "#fbbf24" }}>
            Quarantine Confirmation Required
          </div>
          <p style={{ margin: "0.35rem 0 0.65rem", fontSize: "0.84rem", color: "var(--text-primary)" }}>
            This file was classified as <strong>{primaryStatus}</strong> and has{" "}
            <strong>not</strong> been quarantined automatically. Confirm below if you want to encrypt
            and store it in the Quarantine Vault.
          </p>
          {onConfirmQuarantine && (
            <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                data-testid="confirm-quarantine-btn"
                disabled={isQuarantining}
                onClick={() => onConfirmQuarantine(result)}
              >
                <Lock size={14} />
                {isQuarantining ? "Quarantining..." : "Confirm & Quarantine"}
              </button>
              {onDismissQuarantine && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={isQuarantining}
                  onClick={onDismissQuarantine}
                >
                  Leave Unquarantined
                </button>
              )}
            </div>
          )}
        </div>
      )}

      <div
        className="feature-chip"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "0.75rem",
          flexWrap: "wrap",
        }}
      >
        <div style={{ minWidth: 0 }}>
          <div className="feature-chip-label">SHA-256 Hash</div>
          <div className="mono" style={{ wordBreak: "break-all" }}>
            {result.sha256}
          </div>
        </div>
        <button type="button" className="btn btn-secondary btn-sm" onClick={handleCopyHash}>
          {copied ? <Check size={14} /> : <Copy size={14} />}
          {copied ? "Copied" : "Copy Hash"}
        </button>
      </div>
    </div>
  );
}
