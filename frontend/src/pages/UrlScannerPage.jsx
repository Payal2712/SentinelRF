import React, { useState } from "react";
import { AlertTriangle, Globe, Loader2, ShieldCheck } from "lucide-react";
import ScanResultCard from "../components/ScanResultCard";
import { scanFileUrl } from "../services/api";
import { extractApiErrorMessage } from "../utils/formatters";

export default function UrlScannerPage({ onScanComplete }) {
  const [urlInput, setUrlInput] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [isQuarantining, setIsQuarantining] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError("Please enter a public http:// or https:// PDF link.");
      return;
    }

    setIsScanning(true);
    setError("");
    setResult(null);
    try {
      const data = await scanFileUrl(trimmed);
      setResult(data);
      onScanComplete?.();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setIsScanning(false);
    }
  };

  const handleConfirmQuarantine = async (pendingResult) => {
    const targetUrl = pendingResult?.source_url || urlInput.trim();
    if (!targetUrl || !pendingResult?.scan_id) return;
    setIsQuarantining(true);
    setError("");
    try {
      const quarantined = await scanFileUrl(targetUrl, {
        autoQuarantine: true,
        confirmScanId: pendingResult.scan_id,
      });
      setResult(quarantined);
      onScanComplete?.();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setIsQuarantining(false);
    }
  };

  const handleDismissQuarantine = () => {
    setResult((prev) =>
      prev ? { ...prev, action_taken: "CLEARED", quarantine_recommended: false } : prev
    );
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>URL Scanner</h1>
          <p>
            Safely inspect public PDF URLs (with or without .pdf extensions) and single-link landing
            pages without execution.
          </p>
        </div>
      </div>

      <form className="card" onSubmit={handleSubmit}>
        <label
          htmlFor="scan-url-input"
          style={{ display: "block", fontWeight: 600, marginBottom: "0.45rem" }}
        >
          Public PDF or File Download URL (HTTP / HTTPS)
        </label>
        <div style={{ display: "flex", gap: "0.65rem", flexWrap: "wrap" }}>
          <input
            id="scan-url-input"
            type="url"
            className="input-control"
            style={{ flex: "1 1 300px" }}
            placeholder="https://example.com/reports/annual-report"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            disabled={isScanning}
          />
          <button type="submit" className="btn btn-primary" disabled={isScanning}>
            {isScanning ? <Loader2 size={15} /> : <Globe size={15} />}
            {isScanning ? "Scanning URL..." : "Scan URL"}
          </button>
        </div>
        <p style={{ margin: "0.65rem 0 0", fontSize: "0.8rem", color: "var(--text-secondary)" }}>
          Blocks private/internal addresses, login/CAPTCHA gates, Drive previews, disguised HTML,
          and non-PDF payloads.
        </p>
      </form>

      {isScanning && (
        <div className="card" data-testid="url-scan-progress">
          <div className="risk-bar-label" style={{ marginBottom: "0.4rem" }}>
            <span>Fetching and analyzing remote document safely...</span>
            <ShieldCheck size={15} />
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: "65%" }} />
          </div>
        </div>
      )}

      {error && (
        <div className="alert alert-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
        </div>
      )}

      <ScanResultCard
        result={result}
        isQuarantining={isQuarantining}
        onConfirmQuarantine={handleConfirmQuarantine}
        onDismissQuarantine={handleDismissQuarantine}
      />
    </div>
  );
}
