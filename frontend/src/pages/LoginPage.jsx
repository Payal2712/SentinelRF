import React, { useState } from "react";
import { AlertTriangle, Lock, Shield, UserPlus } from "lucide-react";
import { loginUser, registerUser } from "../services/api";
import { extractApiErrorMessage } from "../utils/formatters";

export default function LoginPage({ onAuthenticated }) {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    if (username.trim().length < 3) {
      setError("Username must be at least 3 characters.");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }

    setLoading(true);
    try {
      const data =
        mode === "login"
          ? await loginUser(username.trim(), password)
          : await registerUser(username.trim(), password);
      onAuthenticated(data.user);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: "1.5rem",
      }}
    >
      <div className="card" style={{ width: "100%", maxWidth: "430px" }}>
        <div className="brand" style={{ padding: 0, marginBottom: "1.25rem" }}>
          <div className="brand-icon">
            <Shield size={22} />
          </div>
          <div>
            <div className="brand-title" style={{ fontSize: "1.15rem" }}>
              Threat Protection
            </div>
            <div className="brand-sub">AI-Powered Threat Protection System</div>
          </div>
        </div>

        <div className="filters-bar" style={{ marginBottom: "1rem" }}>
          <button
            type="button"
            className={`btn ${mode === "login" ? "btn-primary" : "btn-secondary"}`}
            style={{ flex: 1 }}
            onClick={() => {
              setMode("login");
              setError("");
            }}
          >
            <Lock size={15} />
            Sign In
          </button>
          <button
            type="button"
            className={`btn ${mode === "register" ? "btn-primary" : "btn-secondary"}`}
            style={{ flex: 1 }}
            onClick={() => {
              setMode("register");
              setError("");
            }}
          >
            <UserPlus size={15} />
            Create Account
          </button>
        </div>

        {error && (
          <div className="alert alert-error" role="alert" style={{ marginBottom: "1rem" }}>
            <AlertTriangle size={17} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
          <div>
            <label htmlFor="auth-username" style={{ display: "block", fontSize: "0.85rem", marginBottom: "0.35rem" }}>
              Username
            </label>
            <input
              id="auth-username"
              type="text"
              className="input-control"
              placeholder="analyst_user"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={loading}
            />
          </div>
          <div>
            <label htmlFor="auth-password" style={{ display: "block", fontSize: "0.85rem", marginBottom: "0.35rem" }}>
              Password (minimum 8 characters)
            </label>
            <input
              id="auth-password"
              type="password"
              className="input-control"
              placeholder="••••••••"
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={loading}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading
              ? "Authenticating..."
              : mode === "login"
                ? "Sign In to Threat Protection"
                : "Register & Sign In"}
          </button>
        </form>

        <p style={{ margin: "1rem 0 0", fontSize: "0.78rem", color: "var(--text-secondary)" }}>
          Sign in to scan files and public URLs, review scan history, and manage your encrypted
          quarantine vault.
        </p>
      </div>
    </div>
  );
}
