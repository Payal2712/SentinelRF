import React, { useCallback, useEffect, useState } from "react";
import { AlertTriangle, LogOut, RefreshCw, UserCheck } from "lucide-react";
import { fetchCurrentUser } from "../services/api";
import { extractApiErrorMessage, formatTimestamp } from "../utils/formatters";

export default function SettingsProfilePage({ user, onLogout }) {
  const [profile, setProfile] = useState(user);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadInfo = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const me = await fetchCurrentUser();
      setProfile(me);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadInfo();
  }, [loadInfo]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
      <div className="page-header">
        <div>
          <h1>Account</h1>
          <p>Manage your active Threat Protection session.</p>
        </div>
        <div style={{ display: "flex", gap: "0.55rem" }}>
          <button type="button" className="btn btn-secondary" onClick={loadInfo} disabled={loading}>
            <RefreshCw size={15} />
            Refresh
          </button>
          <button type="button" className="btn btn-danger" onClick={onLogout}>
            <LogOut size={15} />
            Sign Out
          </button>
        </div>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
        </div>
      )}

      <div className="card" style={{ maxWidth: "560px" }}>
        <h2 className="section-title">
          <UserCheck size={17} />
          User Profile
        </h2>
        {profile ? (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem", fontSize: "0.86rem" }}>
            <div>
              <strong>Username:</strong> {profile.username}
            </div>
            <div>
              <strong>Role:</strong>{" "}
              <span className="badge badge-neutral">{profile.role}</span>
            </div>
            <div>
              <strong>User ID:</strong> <span className="mono">{profile.user_id}</span>
            </div>
            <div>
              <strong>Created:</strong> {formatTimestamp(profile.created_at)}
            </div>
          </div>
        ) : (
          <p style={{ margin: 0, color: "var(--text-secondary)" }}>Profile unavailable.</p>
        )}
      </div>
    </div>
  );
}
