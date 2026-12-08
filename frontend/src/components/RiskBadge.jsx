import React from "react";
import { HelpCircle, ShieldAlert, ShieldCheck, ShieldQuestion, Skull } from "lucide-react";

const RISK_CONFIG = {
  "Clean (no threats detected)": { className: "badge-low", Icon: ShieldCheck, label: "Clean (no threats detected)" },
  Clean: { className: "badge-low", Icon: ShieldCheck, label: "Clean" },
  Low: { className: "badge-low", Icon: ShieldCheck, label: "Clean (Low)" },
  Suspicious: { className: "badge-medium", Icon: ShieldQuestion, label: "Suspicious" },
  Medium: { className: "badge-medium", Icon: ShieldQuestion, label: "Suspicious" },
  "Confirmed Threat": { className: "badge-high", Icon: ShieldAlert, label: "Confirmed Threat" },
  "High Risk": { className: "badge-high", Icon: ShieldAlert, label: "High Risk" },
  High: { className: "badge-high", Icon: ShieldAlert, label: "High Risk" },
  Critical: { className: "badge-critical", Icon: Skull, label: "Critical" },
  "Unable to Analyze": { className: "badge-neutral", Icon: HelpCircle, label: "Unable to Analyze" },
};

export default function RiskBadge({ level }) {
  const cfg = RISK_CONFIG[level] || {
    className: "badge-neutral",
    Icon: ShieldQuestion,
    label: level || "Unknown",
  };
  const Icon = cfg.Icon;
  return (
    <span className={`badge ${cfg.className}`} data-testid="risk-badge">
      <Icon size={13} />
      {cfg.label}
    </span>
  );
}
