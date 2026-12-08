import React from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import RiskBadge from "./RiskBadge";
import ScanResultCard from "./ScanResultCard";
import StatCard from "./StatCard";

describe("UI Components", () => {
  it("renders RiskBadge levels", () => {
    render(<RiskBadge level="High Risk" />);
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("High Risk");
  });

  it("renders StatCard label and value", () => {
    render(<StatCard label="Total Scans" value={42} />);
    expect(screen.getByText("Total Scans")).toBeInTheDocument();
    expect(screen.getByText("42")).toBeInTheDocument();
  });

  it("renders layered ScanResultCard with signature, structural, and ML sections", () => {
    const sampleResult = {
      scan_id: "s-1",
      original_filename: "suspicious_dummy_test.txt",
      file_size_bytes: 4220,
      detected_file_type: "PE",
      detected_mime: "application/vnd.microsoft.portable-executable",
      extension_mismatch: true,
      sha256: "b".repeat(64),
      ml_probability: 0.91,
      risk_level: "Critical",
      verdict: "Critical",
      action_taken: "QUARANTINED",
      scan_source: "upload",
      scanned_at: "2026-12-07T10:00:00Z",
      assessment_summary: "YARA rule matched and extension mismatched.",
      signature_result: {
        matched: true,
        yara_matches: [
          {
            rule: "Synthetic_Malware_Test_Pattern",
            severity: "high",
            description: "Synthetic educational fixture pattern",
          },
        ],
        clamav: { available: false, infected: false },
      },
      structural_result: {
        analyzer: "pe",
        valid_structure: false,
        structural_status: "high_risk",
        findings: ["Executable PE disguised as .txt"],
        warnings: [],
      },
      ml_result: {
        applicable: true,
        probability: 0.91,
        risk_band: "High Risk",
        reason: "Calibrated PE score",
      },
    };

    render(<ScanResultCard result={sampleResult} />);
    expect(screen.getByText("suspicious_dummy_test.txt")).toBeInTheDocument();
    expect(screen.getByText(/91\.0%/)).toBeInTheDocument();
    expect(screen.getByText("b".repeat(64))).toBeInTheDocument();
    expect(screen.getByText("Quarantined (AES-256-GCM)")).toBeInTheDocument();
    expect(screen.getByText(/Extension mismatch detected/i)).toBeInTheDocument();
    expect(
      screen.queryByText(/Not installed on host|Signature Detection \(YARA|MongoDB|Engine Health/i)
    ).not.toBeInTheDocument();
  });

  it("renders all 4 status badges clearly", () => {
    const { rerender } = render(<RiskBadge level="Clean" />);
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("Clean");

    rerender(<RiskBadge level="Suspicious" />);
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("Suspicious");

    rerender(<RiskBadge level="Confirmed Threat" />);
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("Confirmed Threat");

    rerender(<RiskBadge level="Unable to Analyze" />);
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("Unable to Analyze");
  });

  it("renders quarantine confirmation prompt only when PENDING_CONFIRMATION", () => {
    const pendingResult = {
      scan_id: "s-2",
      original_filename: "suspect.pdf",
      file_size_bytes: 1200,
      detected_file_type: "PDF",
      detected_mime: "application/pdf",
      extension_mismatch: false,
      sha256: "c".repeat(64),
      ml_probability: 0.0,
      risk_level: "Suspicious",
      verdict: "Suspicious",
      threat_status: "Suspicious",
      action_taken: "PENDING_CONFIRMATION",
      quarantine_recommended: true,
      reasons: ["PDF /Names /EmbeddedFiles tree contains attached file streams."],
      scan_source: "url",
      source_url: "https://example.org/reports/annual-report",
      scanned_at: "2026-12-07T10:00:00Z",
      assessment_summary: "Embedded files detected.",
      signature_result: { matched: false, yara_matches: [], clamav: { available: false } },
      structural_result: { analyzer: "pdf", valid_structure: true, structural_status: "suspicious", findings: [], warnings: [] },
      ml_result: { applicable: false },
    };

    render(<ScanResultCard result={pendingResult} onConfirmQuarantine={() => {}} />);
    expect(screen.getByTestId("quarantine-confirmation-box")).toBeInTheDocument();
    expect(screen.getByTestId("confirm-quarantine-btn")).toBeInTheDocument();
    expect(screen.getByText(/https:\/\/example\.org\/reports\/annual-report/i)).toBeInTheDocument();
  });
});
