import React, { useCallback, useEffect, useState } from "react";
import { Menu } from "lucide-react";
import Navbar from "./components/Navbar";
import DashboardPage from "./pages/DashboardPage";
import FileScannerPage from "./pages/FileScannerPage";
import HistoryPage from "./pages/HistoryPage";
import LoginPage from "./pages/LoginPage";
import QuarantinePage from "./pages/QuarantinePage";
import SettingsProfilePage from "./pages/SettingsProfilePage";
import UrlScannerPage from "./pages/UrlScannerPage";
import {
  clearAuthToken,
  fetchCurrentUser,
  fetchHealth,
  getAuthToken,
  setUnauthorizedHandler,
} from "./services/api";

export default function App() {
  const [activePage, setActivePage] = useState("dashboard");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);

  const handleLogout = useCallback(() => {
    clearAuthToken();
    setUser(null);
    setActivePage("dashboard");
  }, []);

  // Keep background health check active without exposing technical service status in UI
  const pingHealthSilently = useCallback(async () => {
    try {
      await fetchHealth();
    } catch {
      // Handled silently without exposing backend connection telemetry
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      clearAuthToken();
      setUser(null);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    let mounted = true;
    async function bootstrap() {
      await pingHealthSilently();
      if (getAuthToken()) {
        try {
          const me = await fetchCurrentUser();
          if (mounted) setUser(me);
        } catch {
          clearAuthToken();
          if (mounted) setUser(null);
        }
      }
      if (mounted) setAuthChecked(true);
    }
    bootstrap();
    return () => {
      mounted = false;
    };
  }, [pingHealthSilently]);

  if (!authChecked) {
    return (
      <div style={{ minHeight: "100vh", display: "grid", placeItems: "center" }}>
        <div className="card">Loading Threat Protection...</div>
      </div>
    );
  }

  if (!user) {
    return (
      <LoginPage
        onAuthenticated={(loggedInUser) => {
          setUser(loggedInUser);
          pingHealthSilently();
        }}
      />
    );
  }

  return (
    <div className="app-shell">
      <Navbar
        activePage={activePage}
        onNavigate={setActivePage}
        user={user}
        onLogout={handleLogout}
        isOpen={mobileMenuOpen}
        onClose={() => setMobileMenuOpen(false)}
      />

      <div className="main-area">
        <header className="topbar">
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <button
              type="button"
              className="mobile-menu-btn"
              aria-label="Toggle Menu"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
            >
              <Menu size={19} />
            </button>
            <div>
              <strong style={{ fontSize: "0.98rem" }}>Threat Protection</strong>
              <div style={{ fontSize: "0.75rem", color: "var(--text-secondary)" }}>
                AI-Powered Threat Protection System
              </div>
            </div>
          </div>

          <span className="badge badge-neutral">@{user.username}</span>
        </header>

        <main className="page-content">
          {activePage === "dashboard" && <DashboardPage onNavigate={setActivePage} />}
          {activePage === "file-scan" && <FileScannerPage onScanComplete={pingHealthSilently} />}
          {activePage === "url-scan" && <UrlScannerPage onScanComplete={pingHealthSilently} />}
          {activePage === "history" && <HistoryPage />}
          {activePage === "quarantine" && <QuarantinePage onVaultChange={pingHealthSilently} />}
          {activePage === "settings" && (
            <SettingsProfilePage user={user} onLogout={handleLogout} />
          )}
        </main>

        <footer className="app-footer">
          <span>Threat Protection &mdash; AI-Powered Threat Protection System</span>
          <span>Non-Executing Static Analysis &bull; Encrypted Quarantine Vault</span>
        </footer>
      </div>
    </div>
  );
}
