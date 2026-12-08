import React, { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, ArrowUpDown, Eye, RefreshCw, Search } from "lucide-react";
import RiskBadge from "../components/RiskBadge";
import ScanResultCard from "../components/ScanResultCard";
import { fetchScanHistory } from "../services/api";
import {
  extractApiErrorMessage,
  formatBytes,
  formatProbability,
  formatTimestamp,
  truncateHash,
} from "../utils/formatters";

export default function HistoryPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [riskLevel, setRiskLevel] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [sortBy, setSortBy] = useState("scanned_at");
  const [sortDir, setSortDir] = useState("desc");
  const [selectedScan, setSelectedScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchScanHistory({ limit: 100, riskLevel, search });
      setItems(data.items || []);
      setTotal(data.total ?? 0);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [riskLevel, search]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const toggleSort = (field) => {
    if (sortBy === field) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(field);
      setSortDir("asc");
    }
  };

  const visibleItems = useMemo(() => {
    const filtered = sourceFilter
      ? items.filter((item) => item.scan_source === sourceFilter)
      : items;

    return [...filtered].sort((a, b) => {
      const valA = a[sortBy] ?? "";
      const valB = b[sortBy] ?? "";
      let cmp = 0;
      if (typeof valA === "number" && typeof valB === "number") {
        cmp = valA - valB;
      } else {
        cmp = String(valA).localeCompare(String(valB));
      }
      return sortDir === "asc" ? cmp : -cmp;
    });
  }, [items, sourceFilter, sortBy, sortDir]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Scan History</h1>
          <p>Review completed file and URL scan records ({total} total).</p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadHistory} disabled={loading}>
          <RefreshCw size={15} />
          {loading ? "Loading..." : "Refresh"}
        </button>
      </div>

      <div className="card">
        <div className="filters-bar" style={{ marginBottom: "0.95rem" }}>
          <div style={{ position: "relative", flex: "1 1 240px" }}>
            <Search
              size={15}
              style={{
                position: "absolute",
                left: "0.75rem",
                top: "50%",
                transform: "translateY(-50%)",
                color: "var(--text-muted)",
              }}
            />
            <input
              type="text"
              className="input-control"
              style={{ paddingLeft: "2.15rem" }}
              placeholder="Search by filename or SHA-256..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            className="input-control"
            style={{ width: "auto", minWidth: "180px" }}
            aria-label="Filter by risk level"
            value={riskLevel}
            onChange={(e) => setRiskLevel(e.target.value)}
          >
            <option value="">All Risk Levels</option>
            <option value="Clean (no threats detected)">Clean (no threats detected)</option>
            <option value="Suspicious">Suspicious</option>
            <option value="High Risk">High Risk</option>
            <option value="Critical">Critical</option>
            <option value="Unable to Analyze">Unable to Analyze</option>
          </select>
          <select
            className="input-control"
            style={{ width: "auto", minWidth: "160px" }}
            aria-label="Filter by scan source"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
          >
            <option value="">All Sources</option>
            <option value="upload">File Upload</option>
            <option value="url">URL Scanner</option>
            <option value="local_safe_dir">Local Safe Dir</option>
            <option value="windows_agent">Desktop Agent</option>
          </select>
        </div>

        {error && (
          <div className="alert alert-error" role="alert" style={{ marginBottom: "0.95rem" }}>
            <AlertTriangle size={17} />
            <span>{error}</span>
          </div>
        )}

        {loading && !items.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>Loading scan history...</p>
        ) : !visibleItems.length ? (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>
            No scan records match your current filter.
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
                      Filename <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("detected_file_type")}
                    >
                      Type <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("file_size_bytes")}
                    >
                      Size <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>SHA-256</th>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("risk_level")}
                    >
                      Risk <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("ml_probability")}
                    >
                      PE ML <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>Action</th>
                  <th>Source</th>
                  <th>
                    <button
                      type="button"
                      className="th-sort-btn"
                      onClick={() => toggleSort("scanned_at")}
                    >
                      Timestamp <ArrowUpDown size={12} />
                    </button>
                  </th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {visibleItems.map((item) => (
                  <tr key={item.scan_id}>
                    <td>{item.original_filename}</td>
                    <td>{item.detected_file_type || "—"}</td>
                    <td>{formatBytes(item.file_size_bytes)}</td>
                    <td className="mono" title={item.sha256}>
                      {truncateHash(item.sha256)}
                    </td>
                    <td>
                      <RiskBadge level={item.threat_status || item.risk_level} />
                    </td>
                    <td>
                      {item.ml_result?.applicable === false
                        ? "N/A"
                        : formatProbability(item.ml_probability)}
                    </td>
                    <td>{item.action_taken}</td>
                    <td>{item.scan_source}</td>
                    <td>{formatTimestamp(item.scanned_at)}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => setSelectedScan(item)}
                      >
                        <Eye size={13} />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedScan && <ScanResultCard result={selectedScan} />}
    </div>
  );
}
