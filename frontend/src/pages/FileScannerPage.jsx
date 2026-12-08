import React, { useRef, useState } from "react";
import { AlertTriangle, FileUp, Loader2, ShieldAlert } from "lucide-react";
import ScanResultCard from "../components/ScanResultCard";
import { uploadAndScanFile } from "../services/api";
import {
  ALLOWED_UPLOAD_ACCEPT,
  ALLOWED_UPLOAD_EXTENSIONS,
  extractApiErrorMessage,
  formatBytes,
  isAllowedUploadFile,
} from "../utils/formatters";

export default function FileScannerPage({ onScanComplete }) {
  const fileInputRef = useRef(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [scanStage, setScanStage] = useState("");
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [isQuarantining, setIsQuarantining] = useState(false);

  const handleSelectFile = (file) => {
    setError("");
    setResult(null);
    if (!file) return;

    if (!isAllowedUploadFile(file.name)) {
      setSelectedFile(null);
      setError(`Unsupported file type. Allowed formats: ${ALLOWED_UPLOAD_EXTENSIONS.join(", ")}.`);
      return;
    }
    setSelectedFile(file);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!selectedFile) {
      setError("Please select a supported file to scan.");
      return;
    }

    setIsScanning(true);
    setUploadProgress(0);
    setScanStage("Uploading file securely over HTTPS...");
    setError("");
    setResult(null);

    try {
      const data = await uploadAndScanFile(selectedFile, (pct) => {
        setUploadProgress(pct);
        if (pct >= 100) {
          setScanStage("Analyzing file structure and threat indicators...");
        }
      });
      setUploadProgress(100);
      setResult(data);
      onScanComplete?.();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setIsScanning(false);
      setScanStage("");
    }
  };

  const handleConfirmQuarantine = async (pendingResult) => {
    if (!selectedFile || !pendingResult?.scan_id) return;
    setIsQuarantining(true);
    setError("");
    try {
      const quarantined = await uploadAndScanFile(selectedFile, undefined, {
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
    setResult((prev) => (prev ? { ...prev, action_taken: "CLEARED", quarantine_recommended: false } : prev));
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>File Scanner</h1>
          <p>Upload a document, archive, image, or executable for safe static scanning.</p>
        </div>
      </div>

      <form className="card" onSubmit={handleSubmit}>
        <div
          className={`dropzone ${isDragging ? "dragging" : ""}`}
          onClick={() => fileInputRef.current?.click()}
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            handleSelectFile(e.dataTransfer.files?.[0]);
          }}
        >
          <FileUp size={30} style={{ color: "var(--accent-primary)", marginBottom: "0.55rem" }} />
          <div style={{ fontWeight: 600, fontSize: "0.96rem" }}>
            {selectedFile
              ? `Selected: ${selectedFile.name} (${formatBytes(selectedFile.size)})`
              : "Drag and drop a file here, or click to browse"}
          </div>
          <div style={{ color: "var(--text-secondary)", fontSize: "0.82rem", marginTop: "0.35rem" }}>
            Supported formats: PDF, DOC, DOCX, TXT, JPG, JPEG, PNG, ZIP, EXE (Max 10 MB)
          </div>
          <input
            ref={fileInputRef}
            type="file"
            accept={ALLOWED_UPLOAD_ACCEPT}
            style={{ display: "none" }}
            data-testid="file-upload-input"
            onChange={(e) => handleSelectFile(e.target.files?.[0])}
          />
        </div>

        <div style={{ marginTop: "0.95rem", display: "flex", gap: "0.65rem", flexWrap: "wrap" }}>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={!selectedFile || isScanning}
          >
            {isScanning ? <Loader2 size={15} /> : <ShieldAlert size={15} />}
            {isScanning ? "Scanning..." : "Scan File"}
          </button>
          {selectedFile && !isScanning && (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                setSelectedFile(null);
                setError("");
                setResult(null);
                if (fileInputRef.current) fileInputRef.current.value = "";
              }}
            >
              Clear Selection
            </button>
          )}
        </div>
      </form>

      {isScanning && (
        <div className="card" data-testid="scan-progress">
          <div className="risk-bar-label" style={{ marginBottom: "0.4rem" }}>
            <span>{scanStage || "Scanning in progress..."}</span>
            <strong>{uploadProgress}%</strong>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${uploadProgress}%` }} />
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
