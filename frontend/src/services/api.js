import axios from "axios";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "/api";
const TOKEN_STORAGE_KEY = "threat_protection_jwt";

let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

export function getAuthToken() {
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function setAuthToken(token) {
  try {
    if (token) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted environments
  }
}

export function clearAuthToken() {
  setAuthToken("");
}

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000,
});

apiClient.interceptors.request.use((config) => {
  const token = getAuthToken();
  if (token) {
    config.headers = config.headers || {};
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error?.response?.status === 401 && unauthorizedHandler) {
      unauthorizedHandler();
    }
    return Promise.reject(error);
  }
);

export async function loginUser(username, password) {
  const { data } = await apiClient.post("/auth/login", { username, password });
  setAuthToken(data.access_token);
  return data;
}

export async function registerUser(username, password) {
  const { data } = await apiClient.post("/auth/register", { username, password });
  setAuthToken(data.access_token);
  return data;
}

export async function fetchCurrentUser() {
  const { data } = await apiClient.get("/auth/me");
  return data;
}

export async function fetchHealth() {
  const { data } = await apiClient.get("/health");
  return data;
}

export async function fetchSystemStatus() {
  const { data } = await apiClient.get("/system/status");
  return data;
}

export async function fetchDashboardStats(recentLimit = 8) {
  const { data } = await apiClient.get("/dashboard/stats", {
    params: { recent_limit: recentLimit },
  });
  return data;
}

export async function uploadAndScanFile(file, onUploadProgress, options = {}) {
  const formData = new FormData();
  formData.append("file", file);
  if (options.autoQuarantine) {
    formData.append("auto_quarantine", "true");
  }
  if (options.confirmScanId) {
    formData.append("confirm_scan_id", options.confirmScanId);
  }

  const { data } = await apiClient.post("/scan/upload", formData, {
    headers: { "Content-Type": "multipart/form-data" },
    onUploadProgress: (event) => {
      if (!onUploadProgress || !event.total) return;
      const pct = Math.min(100, Math.round((event.loaded * 100) / event.total));
      onUploadProgress(pct);
    },
  });
  return data;
}

export async function scanFileUrl(url, options = {}) {
  const payload = { url };
  if (options.autoQuarantine) {
    payload.auto_quarantine = true;
  }
  if (options.confirmScanId) {
    payload.confirm_scan_id = options.confirmScanId;
  }
  if (options.pdfOnly === false) {
    payload.pdf_only = false;
  }
  const { data } = await apiClient.post("/scan/url", payload);
  return data;
}

export async function fetchScanHistory({ limit = 50, skip = 0, riskLevel = "", search = "" } = {}) {
  const params = { limit, skip };
  if (riskLevel) params.risk_level = riskLevel;
  if (search.trim()) params.search = search.trim();

  const { data } = await apiClient.get("/history", { params });
  return data;
}

export async function fetchQuarantineList({ status = "", limit = 50, skip = 0 } = {}) {
  const params = { limit, skip };
  if (status) params.status = status;

  const { data } = await apiClient.get("/quarantine", { params });
  return data;
}

export async function verifyQuarantinedItem(quarantineId) {
  const { data } = await apiClient.post(`/quarantine/${quarantineId}/verify`);
  return data;
}

export async function fetchQuarantineSafePreview(quarantineId) {
  const { data } = await apiClient.get(`/quarantine/${quarantineId}/safe-preview`);
  return data;
}

export async function restoreQuarantinedItem(quarantineId) {
  const { data } = await apiClient.post(`/quarantine/${quarantineId}/restore`);
  return data;
}

export async function downloadRestoredFile(quarantineId, fallbackFilename = "restored_file") {
  const response = await apiClient.get(`/quarantine/${quarantineId}/download-restored`, {
    responseType: "blob",
  });
  const blobUrl = window.URL.createObjectURL(response.data);
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = fallbackFilename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(blobUrl);
}

export async function deleteQuarantinedItem(quarantineId) {
  const { data } = await apiClient.delete(`/quarantine/${quarantineId}`);
  return data;
}

export async function createAnalysisCopy(sourceQuarantineId, environmentLabel = "ubuntu-analysis", notes = "") {
  const { data } = await apiClient.post("/analysis-copies", {
    source_quarantine_id: sourceQuarantineId,
    environment_label: environmentLabel,
    notes,
  });
  return data;
}

export async function fetchAnalysisCopies({ limit = 50, skip = 0 } = {}) {
  const { data } = await apiClient.get("/analysis-copies", { params: { limit, skip } });
  return data;
}

export async function deleteAnalysisCopy(analysisCopyId) {
  const { data } = await apiClient.delete(`/analysis-copies/${analysisCopyId}`);
  return data;
}
