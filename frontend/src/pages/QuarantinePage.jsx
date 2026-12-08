import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  Download,
  Eye,
  Lock,
  RefreshCw,
  RotateCcw,
  Trash2,
} from "lucide-react";
import ConfirmDialog from "../components/ConfirmDialog";
import RiskBadge from "../components/RiskBadge";
import SafePreviewModal from "../components/SafePreviewModal";
import {
  deleteQuarantinedItem,
  downloadRestoredFile,
  fetchQuarantineList,
  fetchQuarantineSafePreview,
  restoreQuarantinedItem,
} from "../services/api";
import { extractApiErrorMessage, formatTimestamp, truncateHash } from "../utils/formatters";

export default function QuarantinePage({ onVaultChange }) {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [statusFilter, setStatusFilter] = useState("");
  const [sortBy, setSortBy] = useState("quarantined_at");
  const [sortDir, setSortDir] = useState("desc");
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState("");
  const [feedback, setFeedback] = useState("");
  const [error, setError] = useState("");

  const [confirmState, setConfirmState] = useState({ open: false, action: "", item: null });
  const [previewState, setPreviewState] = useState({
    open: false,
    loading: false,
    data: null,
    error: "",
  });

  const loadQuarantine = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchQuarantineList({ status: statusFilter, limit: 100 });
      setItems(data.items || []);
      setTotal(data.total ?? 0);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    loadQuarantine();
  }, [loadQuarantine]);

  const toggleSort = (field) => {
    if (sortBy === field) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(field);
      setSortDir("asc");
    }
  };

  const sortedItems = useMemo(() => {
    return [...items].sort((a, b) => {
      const valA = String(a[sortBy] ?? "");
      const valB = String(b[sortBy] ?? "");
      const cmp = valA.localeCompare(valB);
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [items, sortBy, sortDir]);

  const handleOpenPreview = async (item) => {
    setPreviewState({ open: true, loading: true, data: null, error: "" });
    try {
      const data = await fetchQuarantineSafePreview(item.quarantine_id);
      setPreviewState({ open: true, loading: false, data, error: "" });
    } catch (err) {
      setPreviewState({
        open: true,
        loading: false,
        data: null,
        error: extractApiErrorMessage(err),
      });
    }
  };

  const handleConfirmedAction = async () => {
    const { action, item } = confirmState;
    if (!item) return;

    setBusyId(item.quarantine_id);
    setError("");
    setFeedback("");
    try {
      if (action === "restore") {
        const res = await restoreQuarantinedItem(item.quarantine_id);
        setFeedback(
          `${res.message}${res.record?.restored_path ? ` Reference: ${res.record.restored_path}` : ""}`
        );
      } else if (action === "delete") {
        const res = await deleteQuarantinedItem(item.quarantine_id);
        setFeedback(`${res.message} (${item.original_filename}).`);
      }
      setConfirmState({ open: false, action: "", item: null });
      await loadQuarantine();
      onVaultChange?.();
    } catch (err) {
      setError(extractApiErrorMessage(err));
      setConfirmState({ open: false, action: "", item: null });
    } finally {
      setBusyId("");
    }
  };

  const handleDownloadRestored = async (item) => {
    setBusyId(item.quarantine_id);
    setError("");
    try {
      await downloadRestoredFile(item.quarantine_id, item.original_filename);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setBusyId("");
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Quarantine Vault</h1>
          <p>
            AES-256-GCM encrypted containment with SHA-256 verification ({total} records).
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={loadQuarantine}
          disabled={loading}
        >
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
        <div className="filters-bar" style={{ marginBottom: "0.95rem" }}>
          <select
            className="input-control"
            style={{ width: "auto", minWidth: "180px" }}
            aria-label="Filter by quarantine status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All Statuses</option>
            <option value="QUARANTINED">QUARANTINED</option>
            <option value="RESTORED">RESTORED</option>
          </select>
        </div>

        {loading && !items.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>Loading quarantine vault...</p>
        ) : !sortedItems.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>
            No encrypted files in quarantine matching this filter.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("original_filename")}
                    >
                      File <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>SHA-256</th>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("risk_level")}
                    >
                      Classification <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>Status</th>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("quarantined_at")}
                    >
                      Quarantined At <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {sortedItems.map((item) => {
                  const isBusy = busyId === item.quarantine_id;
                  const isQuarantined = item.status === "QUARANTINED";
                  const isRestored = item.status === "RESTORED";
                  return (
                    <tr key={item.quarantine_id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{item.original_filename}</div>
                        <div className="mono" style={{ fontSize: "0.72rem", color: "var(--text-muted)" }}>
                          <Lock size={11} style={{ verticalAlign: "middle", marginRight: 4 }} />
                          {item.encrypted_filename}
                        </div>
                      </td>
                      <td className="mono" title={item.sha256}>
                        {truncateHash(item.sha256)}
                      </td>
                      <td>
                        <RiskBadge level={item.risk_level} />
                      </td>
                      <td>
                        <span className={`badge ${isQuarantined ? "badge-high" : "badge-low"}`}>
                          {item.status}
                        </span>
                      </td>
                      <td>{formatTimestamp(item.quarantined_at)}</td>
                      <td>
                        <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            disabled={!isQuarantined || isBusy}
                            onClick={() => handleOpenPreview(item)}
                          >
                            <Eye size={13} />
                            Preview
                          </button>
                          <button
                            type="button"
                            className="btn btn-success btn-sm"
                            disabled={!isQuarantined || isBusy}
                            onClick={() =>
                              setConfirmState({ open: true, action: "restore", item })
                            }
                          >
                            <RotateCcw size={13} />
                            Restore
                          </button>
                          {isRestored && (
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={isBusy}
                              onClick={() => handleDownloadRestored(item)}
                            >
                              <Download size={13} />
                              Download
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={isBusy}
                            onClick={() =>
                              setConfirmState({ open: true, action: "delete", item })
                            }
                          >
                            <Trash2 size={13} />
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={confirmState.open}
        busy={Boolean(busyId)}
        title={
          confirmState.action === "delete"
            ? "Permanently Delete Encrypted Quarantine Item?"
            : "Restore Quarantined File?"
        }
        message={
          confirmState.action === "delete"
            ? `This will permanently erase the encrypted copy for "${confirmState.item?.original_filename}".`
            : `This will decrypt "${confirmState.item?.original_filename}", verify its SHA-256 hash, and prepare it for download.`
        }
        confirmLabel={confirmState.action === "delete" ? "Permanent Delete" : "Restore File"}
        confirmVariant={confirmState.action === "delete" ? "btn-danger" : "btn-success"}
        onConfirm={handleConfirmedAction}
        onCancel={() => setConfirmState({ open: false, action: "", item: null })}
      />

      <SafePreviewModal
        open={previewState.open}
        loading={previewState.loading}
        preview={previewState.data}
        error={previewState.error}
        onClose={() => setPreviewState({ open: false, loading: false, data: null, error: "" })}
      />
    </div>
  );
}
