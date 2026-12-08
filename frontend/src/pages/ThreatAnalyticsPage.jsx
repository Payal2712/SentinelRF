import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, BarChart3, Cpu, RefreshCw } from "lucide-react";
import { fetchDashboardStats } from "../services/api";
import { extractApiErrorMessage, formatProbability } from "../utils/formatters";

export default function ThreatAnalyticsPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadAnalytics = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await fetchDashboardStats(25);
      setStats(data);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  const fileTypes = Object.entries(stats?.file_type_breakdown || {});
  const sources = Object.entries(stats?.scan_source_breakdown || {});
  const evalMeta = stats?.model_evaluation;
  const valMetrics = evalMeta?.validation_metrics;
  const holdout = evalMeta?.holdout_test_metrics;
  const holdoutHigh = evalMeta?.holdout_high_risk_metrics;
  const topFeatures = Object.entries(evalMeta?.top_feature_importances || {}).slice(0, 8);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Threat Analytics</h1>
          <p>
            Observed file-type distributions, scan sources, and EMBER 2018 PE benchmark metrics.
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadAnalytics} disabled={loading}>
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

      {loading && !stats ? (
        <div className="card">Loading threat analytics...</div>
      ) : (
        <>
          <div className="two-col-grid">
            <div className="card">
              <h2 className="section-title">
                <BarChart3 size={17} />
                Scanned File Types (Observed)
              </h2>
              {!fileTypes.length ? (
                <p style={{ margin: 0, color: "var(--text-secondary)" }}>
                  No scanned files yet. File type breakdown will populate from real scan records.
                </p>
              ) : (
                <div className="risk-bars">
                  {fileTypes.map(([type, count]) => {
                    const pct = stats.total_scans
                      ? Math.round((count / stats.total_scans) * 100)
                      : 0;
                    return (
                      <div key={type} className="risk-bar-row">
                        <div className="risk-bar-label">
                          <span>{type}</span>
                          <span style={{ color: "var(--text-secondary)" }}>
                            {count} ({pct}%)
                          </span>
                        </div>
                        <div className="progress-track">
                          <div className="progress-fill" style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="card">
              <h2 className="section-title">Scan Channel Breakdown</h2>
              {!sources.length ? (
                <p style={{ margin: 0, color: "var(--text-secondary)" }}>
                  No scan channel telemetry recorded yet.
                </p>
              ) : (
                <div className="risk-bars">
                  {sources.map(([src, count]) => {
                    const pct = stats.total_scans
                      ? Math.round((count / stats.total_scans) * 100)
                      : 0;
                    return (
                      <div key={src} className="risk-bar-row">
                        <div className="risk-bar-label">
                          <span>{src}</span>
                          <span style={{ color: "var(--text-secondary)" }}>
                            {count} ({pct}%)
                          </span>
                        </div>
                        <div className="progress-track">
                          <div
                            className="progress-fill"
                            style={{ width: `${pct}%`, background: "var(--status-clean)" }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          <div className="card">
            <h2 className="section-title">
              <Cpu size={17} />
              EMBER 2018 PE Classifier Benchmark (Isotonic-Calibrated Random Forest)
            </h2>
            {!holdout ? (
              <p style={{ margin: 0, color: "var(--text-secondary)" }}>
                Model evaluation metadata unavailable.
              </p>
            ) : (
              <>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Evaluation Split</th>
                        <th>Threshold</th>
                        <th>Accuracy</th>
                        <th>Precision</th>
                        <th>Recall</th>
                        <th>F1-Score</th>
                        <th>ROC-AUC</th>
                        <th>FPR</th>
                        <th>FNR</th>
                      </tr>
                    </thead>
                    <tbody>
                      {valMetrics && (
                        <tr>
                          <td>Validation ({evalMeta.dataset?.validation_samples?.toLocaleString()})</td>
                          <td>{valMetrics.threshold}</td>
                          <td>{formatProbability(valMetrics.accuracy)}</td>
                          <td>{formatProbability(valMetrics.precision)}</td>
                          <td>{formatProbability(valMetrics.recall)}</td>
                          <td>{formatProbability(valMetrics.f1_score)}</td>
                          <td>{Number(valMetrics.roc_auc).toFixed(4)}</td>
                          <td>{formatProbability(valMetrics.false_positive_rate)}</td>
                          <td>{formatProbability(valMetrics.false_negative_rate)}</td>
                        </tr>
                      )}
                      <tr>
                        <td>Holdout Test ({evalMeta.dataset?.holdout_test_samples?.toLocaleString()})</td>
                        <td>{holdout.threshold}</td>
                        <td>{formatProbability(holdout.accuracy)}</td>
                        <td>{formatProbability(holdout.precision)}</td>
                        <td>{formatProbability(holdout.recall)}</td>
                        <td>{formatProbability(holdout.f1_score)}</td>
                        <td>{Number(holdout.roc_auc).toFixed(4)}</td>
                        <td>{formatProbability(holdout.false_positive_rate)}</td>
                        <td>{formatProbability(holdout.false_negative_rate)}</td>
                      </tr>
                      {holdoutHigh && (
                        <tr>
                          <td>Holdout High-Risk Cutoff</td>
                          <td>{holdoutHigh.threshold}</td>
                          <td>{formatProbability(holdoutHigh.accuracy)}</td>
                          <td>{formatProbability(holdoutHigh.precision)}</td>
                          <td>{formatProbability(holdoutHigh.recall)}</td>
                          <td>{formatProbability(holdoutHigh.f1_score)}</td>
                          <td>{Number(holdoutHigh.roc_auc).toFixed(4)}</td>
                          <td>{formatProbability(holdoutHigh.false_positive_rate)}</td>
                          <td>{formatProbability(holdoutHigh.false_negative_rate)}</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>

                {topFeatures.length > 0 && (
                  <div style={{ marginTop: "1rem" }}>
                    <div className="feature-chip-label" style={{ marginBottom: "0.45rem" }}>
                      Top Contributing Static PE Features
                    </div>
                    <div className="features-grid" style={{ marginTop: 0 }}>
                      {topFeatures.map(([fname, weight]) => (
                        <div key={fname} className="feature-chip">
                          <div className="feature-chip-label">{fname}</div>
                          <div className="feature-chip-val">{(Number(weight) * 100).toFixed(2)}%</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <p style={{ margin: "0.9rem 0 0", fontSize: "0.78rem", color: "var(--text-secondary)" }}>
                  {evalMeta.evaluation_note}
                </p>
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
}
