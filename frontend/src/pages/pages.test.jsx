import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import * as api from "../services/api";

vi.mock("../services/api", async () => {
  const actual = await vi.importActual("../services/api");
  return {
    ...actual,
    loginUser: vi.fn(),
    registerUser: vi.fn(),
    fetchCurrentUser: vi.fn(),
    fetchHealth: vi.fn(),
    fetchSystemStatus: vi.fn(),
    fetchDashboardStats: vi.fn(),
    uploadAndScanFile: vi.fn(),
    scanFileUrl: vi.fn(),
    fetchScanHistory: vi.fn(),
    fetchQuarantineList: vi.fn(),
    fetchQuarantineSafePreview: vi.fn(),
    verifyQuarantinedItem: vi.fn(),
    restoreQuarantinedItem: vi.fn(),
    deleteQuarantinedItem: vi.fn(),
    createAnalysisCopy: vi.fn(),
    fetchAnalysisCopies: vi.fn(),
    deleteAnalysisCopy: vi.fn(),
  };
});

describe("Threat Protection 10-Page Navigation & Workflows (Mocked API)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.sessionStorage.clear();
    const mockUser = {
      user_id: "u-1",
      username: "analyst1",
      role: "analyst",
      created_at: "2026-12-07T10:00:00Z",
    };
    api.fetchCurrentUser.mockResolvedValue(mockUser);
    api.loginUser.mockResolvedValue({ access_token: "fake-jwt", user: mockUser });
    api.fetchHealth.mockResolvedValue({
      status: "ok",
      ml_model_loaded: true,
      database_connected: true,
      signature_engines: { yara: { available: true, rule_files: ["eicar.yar"] }, clamav: { available: false } },
    });
    api.fetchSystemStatus.mockResolvedValue({
      app_name: "Threat Protection — AI-Powered Threat Protection System",
      environment: "development",
      debug: false,
      quarantine_storage_mode: "MongoDB GridFS (Persistent)",
      max_upload_bytes: 10485760,
      rate_limit_per_minute: 120,
      database_connected: true,
      ml_model_loaded: true,
      ml_evaluation: {
        model_type: "CalibratedRandomForestClassifier",
        feature_count: 44,
        dataset: { name: "EMBER 2018 v2", validation_samples: 11000, holdout_test_samples: 20000 },
      },
      signature_engines: {
        yara: { available: true, rule_files: ["eicar_and_static_rules.yar"], outdated: false },
        clamav: { available: false, update_instructions: "Install ClamAV and run freshclam." },
      },
    });
    api.fetchDashboardStats.mockResolvedValue({
      total_scans: 2,
      benign_count: 1,
      suspicious_count: 0,
      malicious_count: 1,
      active_quarantined_count: 1,
      risk_distribution: {
        "Clean (no threats detected)": 1,
        Suspicious: 0,
        "High Risk": 1,
        Critical: 0,
      },
      daily_trends: [{ date: "2026-12-07", total: 2, clean: 1, suspicious: 0, high_risk: 1, critical: 0 }],
      file_type_breakdown: { TEXT: 1, PDF: 1 },
      scan_source_breakdown: { upload: 2 },
      recent_security_events: [
        {
          event_type: "SCAN",
          filename: "notes.txt",
          risk_level: "Clean (no threats detected)",
          detail: "CLEARED (upload)",
          timestamp: "2026-12-07T10:00:00Z",
        },
      ],
      recent_scans: [
        {
          scan_id: "s-1",
          original_filename: "notes.txt",
          detected_file_type: "TEXT",
          sha256: "a".repeat(64),
          risk_level: "Clean (no threats detected)",
          ml_probability: 0.0,
          ml_result: { applicable: false },
          action_taken: "CLEARED",
          scanned_at: "2026-12-07T10:00:00Z",
        },
      ],
      model_evaluation: {
        dataset: { validation_samples: 11000, holdout_test_samples: 20000 },
        holdout_test_metrics: {
          threshold: 0.48,
          accuracy: 0.9211,
          precision: 0.9272,
          recall: 0.914,
          f1_score: 0.9205,
          roc_auc: 0.9791,
          false_positive_rate: 0.0718,
          false_negative_rate: 0.086,
        },
        top_feature_importances: { has_signature: 0.14 },
      },
    });
    api.fetchScanHistory.mockResolvedValue({
      items: [
        {
          scan_id: "s-1",
          original_filename: "notes.txt",
          detected_file_type: "TEXT",
          file_size_bytes: 120,
          sha256: "a".repeat(64),
          risk_level: "Clean (no threats detected)",
          ml_probability: 0.0,
          verdict: "Clean",
          action_taken: "CLEARED",
          scan_source: "upload",
          scanned_at: "2026-12-07T10:00:00Z",
        },
      ],
      total: 1,
    });
    api.fetchQuarantineList.mockResolvedValue({
      items: [
        {
          quarantine_id: "q-1",
          scan_id: "s-2",
          original_filename: "suspect.pdf",
          sha256: "c".repeat(64),
          encrypted_filename: "q-1.enc",
          integrity_verified: true,
          risk_level: "High Risk",
          status: "QUARANTINED",
          scan_source: "upload",
          original_file_deleted: false,
          original_file_note: "Retained on user device.",
          quarantined_at: "2026-12-07T10:05:00Z",
        },
      ],
      total: 1,
    });
    api.fetchQuarantineSafePreview.mockResolvedValue({
      quarantine_id: "q-1",
      original_filename: "suspect.pdf",
      detected_file_type: "PDF",
      sha256: "c".repeat(64),
      byte_size: 256,
      preview_mode: "hex_header_only",
      hex_dump_preview: "0000: 25 50 44 46  |%PDF|",
      text_excerpt: null,
      safety_notice: "Decrypted in memory strictly for read-only inspection.",
    });
    api.restoreQuarantinedItem.mockResolvedValue({
      message: "File decrypted, verified via SHA-256, and restored safely.",
      record: { quarantine_id: "q-1", status: "RESTORED", restored_path: "restored/q-1_suspect.pdf" },
    });
    api.fetchAnalysisCopies.mockResolvedValue({ items: [], total: 0 });
  });

  it("navigates across streamlined pages, verifies quarantine modals, and hides technical connection telemetry", async () => {
    render(<App />);

    await waitFor(() =>
      expect(screen.getByRole("button", { name: /Sign In to Threat Protection/i })).toBeInTheDocument()
    );
    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: "analyst1" } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: "StrongPass123" } });
    fireEvent.click(screen.getByRole("button", { name: /Sign In to Threat Protection/i }));

    // 1. Dashboard (clean, zero SentinelRF or technical DB/engine connection indicators)
    await waitFor(() => expect(screen.getByText("Threat Protection Dashboard")).toBeInTheDocument());
    expect(screen.queryByText(/SentinelRF/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/MongoDB|ClamAV|YARA Rules|System Online|Check Backend/i)).not.toBeInTheDocument();

    // 2. File Scanner
    fireEvent.click(screen.getByRole("button", { name: /^File Scanner$/i }));
    expect(screen.getByRole("heading", { name: "File Scanner" })).toBeInTheDocument();

    // 3. URL Scanner
    fireEvent.click(screen.getByRole("button", { name: /^URL Scanner$/i }));
    expect(screen.getByRole("heading", { name: "URL Scanner" })).toBeInTheDocument();

    // 4. Scan History
    fireEvent.click(screen.getByRole("button", { name: /^Scan History$/i }));
    await waitFor(() => expect(screen.getByText("notes.txt")).toBeInTheDocument());

    // 5. Quarantine Vault (Preview + Confirm Dialog for Restore)
    fireEvent.click(screen.getByRole("button", { name: /^Quarantine Vault$/i }));
    await waitFor(() => expect(screen.getByText("suspect.pdf")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Preview/i }));
    await waitFor(() => expect(screen.getByText("Safe Read-Only Preview")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Close/i }));

    fireEvent.click(screen.getByRole("button", { name: /Restore/i }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Restore File/i }));
    await waitFor(() => expect(api.restoreQuarantinedItem).toHaveBeenCalledWith("q-1"));

    // 6. Account
    fireEvent.click(screen.getByRole("button", { name: /^Account$/i }));
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Account" })).toBeInTheDocument()
    );
    expect(screen.queryByText(/MongoDB GridFS|Environment Mode|Debug Mode/i)).not.toBeInTheDocument();
  }, 15000);
});
