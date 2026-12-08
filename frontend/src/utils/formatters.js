/**
 * Formatting and validation helpers for the cybersecurity dashboard UI.
 */

export const ALLOWED_UPLOAD_EXTENSIONS = [
  ".pdf",
  ".doc",
  ".docx",
  ".txt",
  ".jpg",
  ".jpeg",
  ".png",
  ".zip",
  ".exe",
];

export const ALLOWED_UPLOAD_ACCEPT = ALLOWED_UPLOAD_EXTENSIONS.join(",");

export function isAllowedUploadFile(filename = "") {
  const lower = filename.toLowerCase();
  return ALLOWED_UPLOAD_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) {
    return "0 B";
  }
  const num = Number(bytes);
  if (num < 1024) return `${num} B`;
  const units = ["KB", "MB", "GB"];
  let value = num / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(1)} ${units[idx]}`;
}

export function formatProbability(prob) {
  if (prob === null || prob === undefined || Number.isNaN(Number(prob))) {
    return "0.0%";
  }
  return `${(Number(prob) * 100).toFixed(1)}%`;
}

export function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString();
}

export function truncateHash(hash, head = 12, tail = 8) {
  if (!hash || hash.length <= head + tail + 3) return hash || "—";
  return `${hash.slice(0, head)}...${hash.slice(-tail)}`;
}

export function extractApiErrorMessage(error) {
  if (error?.response?.data?.detail) {
    return String(error.response.data.detail);
  }
  if (error?.message) {
    return error.message;
  }
  return "An unexpected network or server error occurred.";
}
