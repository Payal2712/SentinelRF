import { describe, expect, it, vi } from "vitest";
import {
  apiClient,
  deleteQuarantinedItem,
  fetchDashboardStats,
  fetchHealth,
  fetchQuarantineList,
  fetchScanHistory,
  restoreQuarantinedItem,
  scanFileUrl,
  uploadAndScanFile,
} from "./api";
import {
  extractApiErrorMessage,
  formatBytes,
  formatProbability,
  isAllowedUploadFile,
  truncateHash,
} from "../utils/formatters";

describe("formatters", () => {
  it("validates supported upload extensions", () => {
    for (const ext of ["pdf", "doc", "docx", "txt", "jpg", "jpeg", "png", "zip", "exe"]) {
      expect(isAllowedUploadFile(`sample.${ext}`)).toBe(true);
      expect(isAllowedUploadFile(`SAMPLE.${ext.toUpperCase()}`)).toBe(true);
    }
    expect(isAllowedUploadFile("script.bat")).toBe(false);
    expect(isAllowedUploadFile("noext")).toBe(false);
  });

  it("formats bytes, probability, hash, and API errors", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatProbability(0.842)).toBe("84.2%");
    expect(truncateHash("a".repeat(64))).toBe("aaaaaaaaaaaa...aaaaaaaa");
    expect(extractApiErrorMessage({ response: { data: { detail: "Too large" } } })).toBe(
      "Too large"
    );
  });
});

describe("API service wrappers", () => {
  it("calls expected FastAPI endpoints", async () => {
    const getSpy = vi.spyOn(apiClient, "get").mockResolvedValue({ data: { ok: true } });
    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValue({ data: { ok: true } });
    const delSpy = vi.spyOn(apiClient, "delete").mockResolvedValue({ data: { ok: true } });

    await fetchHealth();
    expect(getSpy).toHaveBeenCalledWith("/health");

    await fetchDashboardStats(5);
    expect(getSpy).toHaveBeenCalledWith("/dashboard/stats", { params: { recent_limit: 5 } });

    await fetchScanHistory({ limit: 20, riskLevel: "High", search: "report" });
    expect(getSpy).toHaveBeenCalledWith("/history", {
      params: { limit: 20, skip: 0, risk_level: "High", search: "report" },
    });

    await fetchQuarantineList({ status: "QUARANTINED" });
    expect(getSpy).toHaveBeenCalledWith("/quarantine", {
      params: { limit: 50, skip: 0, status: "QUARANTINED" },
    });

    await scanFileUrl("https://example.com/file.pdf");
    expect(postSpy).toHaveBeenCalledWith("/scan/url", { url: "https://example.com/file.pdf" });

    const file = new File(["hello"], "notes.txt", { type: "text/plain" });
    await uploadAndScanFile(file);
    expect(postSpy).toHaveBeenCalledWith(
      "/scan/upload",
      expect.any(FormData),
      expect.objectContaining({
        headers: { "Content-Type": "multipart/form-data" },
        onUploadProgress: expect.any(Function),
      })
    );

    await restoreQuarantinedItem("qid-1");
    expect(postSpy).toHaveBeenCalledWith("/quarantine/qid-1/restore");

    await deleteQuarantinedItem("qid-1");
    expect(delSpy).toHaveBeenCalledWith("/quarantine/qid-1");

    vi.restoreAllMocks();
  });
});
