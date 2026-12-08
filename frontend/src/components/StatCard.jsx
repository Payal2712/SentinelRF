import React from "react";

export default function StatCard({ label, value, icon: Icon, accentColor }) {
  return (
    <div className="card stat-card">
      <div>
        <div className="stat-label">{label}</div>
        <div className="stat-value" style={accentColor ? { color: accentColor } : undefined}>
          {value}
        </div>
      </div>
      {Icon && (
        <div className="stat-icon" style={accentColor ? { color: accentColor } : undefined}>
          <Icon size={20} />
        </div>
      )}
    </div>
  );
}
