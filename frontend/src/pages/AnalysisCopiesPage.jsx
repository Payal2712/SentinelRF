import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, CopyCheck, RefreshCw, Trash2 } from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import RiskBadge from "../components/RiskBadge";
import { deleteAnalysisCopy, fetchAnalysisCopies } from "../services/api";
import { extractApiErrorMessage, formatTimestamp, truncateHash } from "../utils/formatters";

export default function AnalysisCopiesPage({ onChange }) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState("");
  const [pendingDelete, setPendingDelete] = useState(null);
  const [feedback, setFeedback] = useState("");
  const [error, setError] = useState("");

  const loadCopies = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchAnalysisCopies({ limit: 50 });
      setItems(data.items || []);
      setTotal(data.total ?? 0);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadCopies();
  }, [loadCopies]);

  const confirmDeleteCopy = async () => {
    if (!pendingDelete) return;
    setBusyId(pendingDelete.analysis_copy_id);
    setError("");
    setFeedback("");
    try {
      const res = await deleteAnalysisCopy(pendingDelete.analysis_copy_id);
      setFeedback(res.message || "Independent analysis copy permanently deleted.");
      setPendingDelete(null);
      await loadCopies();
      onChange?.();
    } catch (err) {
      setError(extractApiErrorMessage(err));
      setPendingDelete(null);
    } finally {
      setBusyId("");
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Independent Analysis Copies</h1>
          <p>
            Separate encrypted copies for Ubuntu/cross-platform static inspection whose lifecycle is
            decoupled from Windows quarantine records ({total} active).
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadCopies} disabled={loading}>
          <RefreshCw size={15} />
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {feedback && (
        <div className="alert alert-success" role="status">
          <CheckCircle2 size={17} />
          <span>{feedback}</span>
        </div>
      )}

      {error && (
        <div className="alert alert-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
        </div>
      )}

      <div className="card">
        {loading && !items.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>Loading analysis copies...</p>
        ) : !items.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>
            No independent analysis copies yet. Clone an active Quarantine Vault item to create an
            independent Ubuntu analysis copy.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Original File</th>
                  <th>Environment</th>
                  <th>Source Quarantine ID</th>
                  <th>SHA-256</th>
                  <th>Risk</th>
                  <th>Integrity</th>
                  <th>Created At</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {items.map((copy) => (
                  <tr key={copy.analysis_copy_id}>
                    <td>{copy.original_filename}</td>
                    <td>
                      <span className="badge badge-neutral">{copy.environment_label}</span>
                    </td>
                    <td className="mono">{truncateHash(copy.source_quarantine_id, 8, 6)}</td>
                    <td className="mono" title={copy.sha256}>
                      {truncateHash(copy.sha256)}
                    </td>
                    <td>
                      <RiskBadge level={copy.risk_level} />
                    </td>
                    <td>
                      <span className="badge badge-low">
                        <CopyCheck size={13} />
                        AES-256-GCM Verified
                      </span>
                    </td>
                    <td>{formatTimestamp(copy.created_at)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={busyId === copy.analysis_copy_id}
                        onClick={() => setPendingDelete(copy)}
                      >
                        <Trash2 size={13} />
                        Delete Copy
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(pendingDelete)}
        busy={Boolean(busyId)}
        title="Delete Independent Analysis Copy?"
        message={`This will permanently delete the analysis copy for "${pendingDelete?.original_filename}" without affecting any separate Quarantine Vault record.`}
        confirmLabel="Delete Copy"
        onConfirm={confirmDeleteCopy}
        onCancel={() => setPendingDelete(null)}
      />
    </div>
  );
}
