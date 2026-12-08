import React from "react";
import { AlertTriangle } from "lucide-react";

export default function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  confirmVariant = "btn-danger",
  busy = false,
  onConfirm,
  onCancel,
}) {
  if (!open) return null;

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
      <div className="modal-card">
        <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", marginBottom: "0.65rem" }}>
          <AlertTriangle size={20} style={{ color: "var(--status-suspicious)", flexShrink: 0 }} />
          <h2 id="confirm-title" style={{ margin: 0, fontSize: "1.05rem" }}>
            {title}
          </h2>
        </div>
        <p style={{ margin: "0 0 1.15rem", color: "var(--text-secondary)", fontSize: "0.88rem" }}>
          {message}
        </p>
        <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.6rem" }}>
          <button type="button" className="btn btn-secondary" disabled={busy} onClick={onCancel}>
            Cancel
          </button>
          <button type="button" className={`btn ${confirmVariant}`} disabled={busy} onClick={onConfirm}>
            {busy ? "Processing..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
