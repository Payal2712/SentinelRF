import React from "react";
import { Eye, X } from "lucide-react";
import { formatBytes } from "../utils/formatters";

export default function SafePreviewModal({ open, preview, loading, error, onClose }) {
  if (!open) return null;

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="preview-title">
      <div className="modal-card" style={{ maxWidth: "700px" }}>
        <div className="page-header" style={{ marginBottom: "0.85rem", alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <Eye size={18} style={{ color: "var(--accent-primary)" }} />
            <h2 id="preview-title" style={{ margin: 0, fontSize: "1.02rem" }}>
              Safe Read-Only Preview
            </h2>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            <X size={14} />
            Close
          </button>
        </div>

        {loading && <p style={{ color: "var(--text-secondary)" }}>Decrypting safely in memory...</p>}
        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {preview && !loading && (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
            <div className="alert alert-info">{preview.safety_notice}</div>
            <div style={{ fontSize: "0.83rem", color: "var(--text-secondary)" }}>
              <strong>{preview.original_filename}</strong> &bull; Type:{" "}
              <strong>{preview.detected_file_type}</strong> &bull; Size:{" "}
              {formatBytes(preview.byte_size)}
            </div>
            <div>
              <div className="feature-chip-label" style={{ marginBottom: "0.3rem" }}>
                Hex &amp; ASCII Header (First 256 Bytes)
              </div>
              <pre className="code-block">{preview.hex_dump_preview || "(empty)"}</pre>
            </div>
            {preview.text_excerpt !== null && preview.text_excerpt !== undefined ? (
              <div>
                <div className="feature-chip-label" style={{ marginBottom: "0.3rem" }}>
                  Sanitized Plain-Text Excerpt
                </div>
                <pre className="code-block">{preview.text_excerpt}</pre>
              </div>
            ) : (
              <div style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                Binary or structured container format: only the read-only hex header is displayed so
                active content is never rendered.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
