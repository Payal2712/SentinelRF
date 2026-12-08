import React from "react";
import {
  FileSearch,
  Globe,
  History,
  LayoutDashboard,
  Lock,
  LogOut,
  Shield,
  User,
} from "lucide-react";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", Icon: LayoutDashboard },
  { id: "file-scan", label: "File Scanner", Icon: FileSearch },
  { id: "url-scan", label: "URL Scanner", Icon: Globe },
  { id: "history", label: "Scan History", Icon: History },
  { id: "quarantine", label: "Quarantine Vault", Icon: Lock },
  { id: "settings", label: "Account", Icon: User },
];

export default function Navbar({
  activePage,
  onNavigate,
  user,
  onLogout,
  isOpen,
  onClose,
}) {
  return (
    <aside className={`sidebar ${isOpen ? "open" : ""}`} aria-label="Primary Navigation">
      <div className="brand">
        <div className="brand-icon">
          <Shield size={20} />
        </div>
        <div>
          <div className="brand-title">Threat Protection</div>
          <div className="brand-sub">File &amp; URL Security</div>
        </div>
      </div>

      <nav className="nav-list">
        {NAV_ITEMS.map(({ id, label, Icon }) => (
          <button
            key={id}
            type="button"
            className={`nav-btn ${activePage === id ? "active" : ""}`}
            onClick={() => {
              onNavigate(id);
              onClose?.();
            }}
          >
            <Icon size={16} />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      {user && (
        <div className="sidebar-footer">
          <div style={{ fontWeight: 600, color: "var(--text-primary)" }}>{user.username}</div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            style={{ width: "100%" }}
            onClick={onLogout}
          >
            <LogOut size={13} />
            Sign Out
          </button>
        </div>
      )}
    </aside>
  );
}
