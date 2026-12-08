"""Orchestration service for layered static file scanning and SSRF-safe URL downloading."""

from __future__ import annotations

import gc
import ipaddress
import re
import socket
import uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, BinaryIO, Callable, Dict, List
from urllib.parse import unquote, urljoin, urlsplit

import httpx

from backend.app.core.config import Settings, detect_host_os
from backend.app.core.security import (
    UnsafePathError,
    compute_sha256_bytes,
    compute_sha256_file,
    resolve_safe_path,
    sanitize_filename,
)
from backend.app.db.repository import ScanRepositoryProtocol
from backend.app.services.analyzers.file_type_detector import looks_like_html
from backend.app.services.ml_service import MLInferenceService
from backend.app.services.quarantine_service import QuarantineService
from backend.app.services.risk_engine import LayeredDetectionPipeline
from backend.app.services.signature_engine import SignatureEngine

STREAM_CHUNK_BYTES = 65536
MAX_URL_REDIRECTS = 5
MAX_HTML_INSPECT_BYTES = 1_048_576
_CONTENT_DISP_FILENAME_RE = re.compile(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?', re.I)
_META_REFRESH_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s>]+)", re.I)
_PASSWORD_INPUT_RE = re.compile(r"<input[^>]+type\s*=\s*['\"]?password", re.I)
_LOGIN_TITLE_RE = re.compile(
    r"<title[^>]*>[^<]*(sign\s*in|log\s*in|login|captcha|verify\s+you\s+are\s+human|"
    r"access\s+denied|paywall|subscribe|authentication\s+required)",
    re.I,
)

_HTML_LOGIN_PREVIEW_MARKERS: tuple[bytes, ...] = (
    b"<title>sign in",
    b"accounts.google.com",
    b'type="password"',
    b"type='password'",
    b"drive-viewer",
    b"g-recaptcha",
    b"h-captcha",
    b"cf-turnstile",
    b"verify you are human",
    b"please log in",
    b"sign in to continue",
)

_PDF_LINK_TEXT_RE = re.compile(r"\b(pdf|download\s+pdf|view\s+pdf|full\s+text\s+pdf)\b", re.I)
_PDF_QUERY_CUE_RE = re.compile(r"(format|output|export|type|download)=pdf\b|/pdf/", re.I)


class PayloadTooLargeError(ValueError):
    """Raised when an uploaded or local file exceeds MAX_UPLOAD_BYTES."""


class EmptyFileError(ValueError):
    """Raised when a 0-byte file is submitted for scanning."""


class InvalidScanUrlError(ValueError):
    """Raised when a URL fails scheme, webpage/Drive-folder rejection, or SSRF safety validation."""


class UrlDownloadError(RuntimeError):
    """Raised when downloading a remote file for static inspection fails."""


class _PdfHtmlLinkExtractor(HTMLParser):
    """Safe, non-executing HTML parser that collects explicit PDF download candidates only."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.candidates: List[str] = []
        self._seen: set[str] = set()
        self._in_anchor = False
        self._current_anchor_attrs: Dict[str, str] = {}
        self._current_anchor_text: List[str] = []

    def _add_candidate(self, raw_ref: str) -> None:
        ref = raw_ref.strip()
        if not ref or ref.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return
        resolved = urljoin(self.base_url, ref)
        parsed = urlsplit(resolved)
        if parsed.scheme.lower() not in {"http", "https"}:
            return
        clean_url = resolved.split("#", 1)[0]
        if clean_url not in self._seen:
            self._seen.add(clean_url)
            self.candidates.append(clean_url)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_l == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                match = _META_REFRESH_URL_RE.search(attr_map.get("content", ""))
                if match:
                    ref_url = match.group(1)
                    if ".pdf" in ref_url.lower() or _PDF_QUERY_CUE_RE.search(ref_url):
                        self._add_candidate(ref_url)
        elif tag_l == "link":
            if attr_map.get("type", "").lower() == "application/pdf" and attr_map.get("href"):
                self._add_candidate(attr_map["href"])
        elif tag_l == "embed":
            src = attr_map.get("src", "")
            typ = attr_map.get("type", "").lower()
            if src and (typ == "application/pdf" or urlsplit(src).path.lower().endswith(".pdf")):
                self._add_candidate(src)
        elif tag_l == "object":
            data_attr = attr_map.get("data", "")
            typ = attr_map.get("type", "").lower()
            if data_attr and (typ == "application/pdf" or urlsplit(data_attr).path.lower().endswith(".pdf")):
                self._add_candidate(data_attr)
        elif tag_l == "iframe":
            src = attr_map.get("src", "")
            if src and (urlsplit(src).path.lower().endswith(".pdf") or _PDF_QUERY_CUE_RE.search(src)):
                self._add_candidate(src)
        elif tag_l == "a" and "href" in attr_map:
            self._in_anchor = True
            self._current_anchor_attrs = attr_map
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._in_anchor:
            self._current_anchor_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_anchor:
            href = self._current_anchor_attrs.get("href", "").strip()
            typ = self._current_anchor_attrs.get("type", "").lower()
            has_download_attr = "download" in self._current_anchor_attrs
            download_val = self._current_anchor_attrs.get("download", "").lower()
            text = " ".join(self._current_anchor_text).strip()

            href_path = urlsplit(href).path.lower()
            is_pdf_candidate = (
                href_path.endswith(".pdf")
                or typ == "application/pdf"
                or bool(_PDF_QUERY_CUE_RE.search(href))
                or (has_download_attr and (".pdf" in download_val or _PDF_LINK_TEXT_RE.search(text)))
                or bool(_PDF_LINK_TEXT_RE.search(text) and ("download" in href.lower() or "file" in href.lower()))
            )
            if href and is_pdf_candidate:
                self._add_candidate(href)
            self._in_anchor = False
            self._current_anchor_attrs = {}
            self._current_anchor_text = []


def _extract_single_pdf_url_from_html(html_bytes: bytes, page_url: str) -> str:
    """Inspect static public HTML safely and resolve at most one unambiguous direct PDF URL."""
    head_lower = html_bytes[:16384].lower()
    head_text = html_bytes[:32768].decode("utf-8", errors="ignore")

    if (
        any(marker in head_lower for marker in _HTML_LOGIN_PREVIEW_MARKERS)
        or _PASSWORD_INPUT_RE.search(head_text)
        or _LOGIN_TITLE_RE.search(head_text)
    ):
        raise InvalidScanUrlError(
            "URL returned a login, CAPTCHA, paywall, or restricted preview page, which cannot be bypassed."
        )

    parser = _PdfHtmlLinkExtractor(base_url=page_url)
    parser.feed(html_bytes[:MAX_HTML_INSPECT_BYTES].decode("utf-8", errors="ignore"))
    parser.close()

    if not parser.candidates:
        raise InvalidScanUrlError(
            "URL returned an HTML webpage without a clear public direct PDF download link."
        )
    if len(parser.candidates) > 1:
        raise InvalidScanUrlError(
            f"HTML page contains {len(parser.candidates)} candidate PDF links; provide the exact direct file link instead."
        )
    return _validate_public_http_url(parser.candidates[0])


def _validate_public_http_url(raw_url: str) -> str:
    """Validate HTTP/HTTPS URL, reject Drive folders/previews, and block internal IPs (SSRF)."""
    url = raw_url.strip()
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise InvalidScanUrlError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise InvalidScanUrlError("URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise InvalidScanUrlError("URLs containing embedded credentials are not allowed.")

    host = parsed.hostname.lower().rstrip(".")
    path_lower = parsed.path.lower()

    if host in {"drive.google.com", "docs.google.com"}:
        if "/drive/folders" in path_lower or "/folderview" in path_lower:
            raise InvalidScanUrlError(
                "Google Drive folder URLs are rejected. Provide a direct downloadable file URL."
            )
        if "/file/d/" in path_lower and path_lower.endswith("/view"):
            raise InvalidScanUrlError(
                "Google Drive /view links return an HTML preview page, not a direct file download."
            )

    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise InvalidScanUrlError("Local or internal hostnames are blocked for security.")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UrlDownloadError(f"Could not resolve hostname '{host}'.") from exc

    if not addr_info:
        raise UrlDownloadError(f"No network addresses resolved for '{host}'.")

    for _, _, _, _, sockaddr in addr_info:
        ip = ipaddress.ip_address(sockaddr[0])
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or not ip.is_global
        ):
            raise InvalidScanUrlError("Private, loopback, or reserved IP addresses are blocked.")

    return url


def _extract_download_filename(
    url: str,
    content_disposition: str | None,
    data_prefix: bytes = b"",
) -> str:
    """Determine a safe filename from Content-Disposition or URL path, supporting extensionless PDFs."""
    is_pdf_magic = data_prefix[:1024].lstrip().startswith(b"%PDF-")

    if content_disposition:
        match = _CONTENT_DISP_FILENAME_RE.search(content_disposition)
        if match:
            try:
                candidate = sanitize_filename(unquote(match.group(1)))
                if is_pdf_magic and not Path(candidate).suffix:
                    return f"{candidate}.pdf"
                return candidate
            except UnsafePathError:
                pass

    path_name = Path(unquote(urlsplit(url).path)).name
    if path_name:
        try:
            candidate = sanitize_filename(path_name)
            if is_pdf_magic and not Path(candidate).suffix:
                return f"{candidate}.pdf"
            return candidate
        except UnsafePathError:
            pass

    return "downloaded_document.pdf" if is_pdf_magic else "url_download.bin"


class ScanService:
    """Coordinates hashing, layered static analysis, quarantine, and MongoDB logging."""

    def __init__(
        self,
        settings: Settings,
        repo: ScanRepositoryProtocol,
        ml_service: MLInferenceService,
        quarantine_service: QuarantineService,
        signature_engine: SignatureEngine | None = None,
        http_client_factory: Callable[[], httpx.Client] | None = None,
    ) -> None:
        self._settings = settings
        self._repo = repo
        self._ml = ml_service
        self._quarantine = quarantine_service
        self._signatures = signature_engine or SignatureEngine()
        self._pipeline = LayeredDetectionPipeline(
            ml_service=self._ml,
            signature_engine=self._signatures,
        )
        self._http_client_factory = http_client_factory or (
            lambda: httpx.Client(timeout=15.0, follow_redirects=False)
        )

    def _finalize_scan_record(
        self,
        original_filename: str,
        file_size: int,
        sha256: str,
        analysis: Dict[str, Any],
        scan_source: str,
        owner_id: str = "system",
        http_content_type: str | None = None,
        source_bytes: bytes | None = None,
        source_path: Path | None = None,
        auto_quarantine: bool = False,
        confirm_scan_id: str | None = None,
        source_url: str | None = None,
        url_resolution_note: str | None = None,
    ) -> Dict[str, Any]:
        """Persist scan record and quarantine ONLY when explicitly confirmed by user."""
        if http_content_type:
            declared_mime = http_content_type.split(";")[0].strip().lower()
            detected_mime = analysis["detected_mime"].lower()
            if (
                declared_mime
                and declared_mime not in {"application/octet-stream", "binary/octet-stream"}
                and detected_mime != "application/octet-stream"
                and declared_mime != detected_mime
                and not (declared_mime == "text/plain" and detected_mime == "text/plain")
            ):
                warnings = analysis["structural_result"].setdefault("warnings", [])
                warnings.append(
                    f"HTTP Content-Type '{declared_mime}' differs from detected signature '{detected_mime}'."
                )

        if scan_source == "upload":
            orig_note = (
                "Browser security does not allow a website to delete files from your local "
                "Downloads or Desktop folders. All server-side temporary copies were cleaned up."
            )
        elif scan_source == "windows_agent":
            orig_note = (
                "Scanned via Windows Local Protection Agent; original file deletion requires "
                "explicit confirmation and verified quarantine storage."
            )
        elif scan_source == "url":
            orig_note = "Scanned from remote URL in memory; no local user file existed."
        else:
            orig_note = "Read-only local directory inspection; original file left untouched."

        existing_scan = None
        if confirm_scan_id:
            candidate_scan = self._repo.get_scan(confirm_scan_id)
            if candidate_scan and candidate_scan.get("owner_id") == owner_id:
                existing_scan = candidate_scan

        scan_id = existing_scan["scan_id"] if existing_scan else str(uuid.uuid4())
        quarantine_id: str | None = None
        quarantine_recommended = bool(analysis["should_quarantine"])

        if analysis["threat_status"] == "Unable to Analyze":
            action_taken = "UNABLE_TO_ANALYZE"
        elif not quarantine_recommended:
            action_taken = "CLEARED"
        elif auto_quarantine:
            if source_bytes is not None:
                q_record = self._quarantine.quarantine_bytes(
                    plaintext=source_bytes,
                    scan_id=scan_id,
                    original_filename=original_filename,
                    sha256=sha256,
                    risk_level=analysis["risk_level"],
                    owner_id=owner_id,
                    scan_source=scan_source,
                    detected_file_type=analysis["detected_file_type"],
                    original_file_note=orig_note,
                )
            elif source_path is not None:
                q_record = self._quarantine.quarantine_file(
                    source_path=source_path,
                    scan_id=scan_id,
                    original_filename=original_filename,
                    sha256=sha256,
                    risk_level=analysis["risk_level"],
                    owner_id=owner_id,
                    scan_source=scan_source,
                    detected_file_type=analysis["detected_file_type"],
                    original_file_note=orig_note,
                )
            else:
                raise RuntimeError("Missing source bytes or path for quarantine.")
            quarantine_id = q_record["quarantine_id"]
            action_taken = "QUARANTINED"
            if existing_scan is not None:
                updated = self._repo.update_scan_quarantine(scan_id, quarantine_id)
                if updated is not None:
                    return updated
        else:
            action_taken = "PENDING_CONFIRMATION"

        scan_record = {
            "scan_id": scan_id,
            "owner_id": owner_id,
            "original_filename": original_filename,
            "file_extension": Path(original_filename).suffix.lower() or "none",
            "file_size_bytes": file_size,
            "sha256": sha256,
            "detected_file_type": analysis["detected_file_type"],
            "detected_mime": analysis["detected_mime"],
            "extension_mismatch": analysis["extension_mismatch"],
            "ml_probability": analysis["ml_probability"],
            "risk_level": analysis["risk_level"],
            "verdict": analysis["verdict"],
            "threat_status": analysis["threat_status"],
            "action_taken": action_taken,
            "quarantine_recommended": quarantine_recommended,
            "quarantine_id": quarantine_id,
            "source_url": source_url,
            "url_resolution_note": url_resolution_note,
            "original_file_deleted": False,
            "original_file_note": orig_note,
            "signature_result": analysis["signature_result"],
            "structural_result": analysis["structural_result"],
            "ml_result": analysis["ml_result"],
            "reasons": analysis["reasons"],
            "assessment_summary": analysis["assessment_summary"],
            "features_summary": {
                "detected_type": analysis["detected_file_type"],
                "structural_status": analysis["structural_result"].get("structural_status"),
                "yara_hits": len(analysis["signature_result"].get("yara_matches", [])),
                "ml_applicable": analysis["ml_result"].get("applicable", False),
            },
            "source_os": "cloud-managed" if self._settings.is_production else detect_host_os(),
            "scan_source": scan_source,
            "prototype_notice": analysis["prototype_notice"],
            "scanned_at": datetime.now(timezone.utc),
        }
        return self._repo.insert_scan(scan_record)

    def _run_static_scan_bytes(
        self,
        data: bytes,
        original_filename: str,
        scan_source: str,
        owner_id: str = "system",
        http_content_type: str | None = None,
        auto_quarantine: bool = False,
        confirm_scan_id: str | None = None,
        source_url: str | None = None,
        url_resolution_note: str | None = None,
    ) -> Dict[str, Any]:
        """Analyze bounded bytes in memory so plaintext suspicious content never touches disk."""
        file_size = len(data)
        if file_size == 0:
            raise EmptyFileError("Cannot scan an empty (0-byte) file.")
        if file_size > self._settings.max_upload_bytes:
            raise PayloadTooLargeError(
                f"File exceeds maximum allowed size of {self._settings.max_upload_bytes} bytes."
            )

        sha256 = compute_sha256_bytes(data)
        analysis = self._pipeline.analyze_bytes(
            data=data,
            display_filename=original_filename,
            file_path=None,
        )
        return self._finalize_scan_record(
            original_filename=original_filename,
            file_size=file_size,
            sha256=sha256,
            analysis=analysis,
            scan_source=scan_source,
            owner_id=owner_id,
            http_content_type=http_content_type,
            source_bytes=data,
            auto_quarantine=auto_quarantine,
            confirm_scan_id=confirm_scan_id,
            source_url=source_url,
            url_resolution_note=url_resolution_note,
        )

    def _run_static_scan_pipeline(
        self,
        file_path: Path,
        original_filename: str,
        scan_source: str,
        owner_id: str = "system",
        auto_quarantine: bool = False,
    ) -> Dict[str, Any]:
        """Analyze an existing local file purely statically (never executed) and persist results."""
        file_size = file_path.stat().st_size
        if file_size == 0:
            raise EmptyFileError("Cannot scan an empty (0-byte) file.")
        if file_size > self._settings.max_upload_bytes:
            raise PayloadTooLargeError(
                f"File exceeds maximum allowed size of {self._settings.max_upload_bytes} bytes."
            )

        sha256 = compute_sha256_file(file_path)
        analysis = self._pipeline.analyze(
            file_path=file_path,
            display_filename=original_filename,
            max_bytes=self._settings.max_upload_bytes,
        )
        return self._finalize_scan_record(
            original_filename=original_filename,
            file_size=file_size,
            sha256=sha256,
            analysis=analysis,
            scan_source=scan_source,
            owner_id=owner_id,
            source_path=file_path,
            auto_quarantine=auto_quarantine,
        )

    def scan_uploaded_stream(
        self,
        raw_filename: str,
        stream: BinaryIO,
        owner_id: str = "system",
        scan_source: str = "upload",
        auto_quarantine: bool = False,
        confirm_scan_id: str | None = None,
    ) -> Dict[str, Any]:
        """Read uploaded stream in memory with strict MAX_UPLOAD_BYTES cap and scan safely."""
        safe_filename = sanitize_filename(raw_filename)
        chunks: list[bytes] = []
        total_read = 0
        while chunk := stream.read(STREAM_CHUNK_BYTES):
            total_read += len(chunk)
            if total_read > self._settings.max_upload_bytes:
                raise PayloadTooLargeError(
                    f"Uploaded file exceeds maximum allowed size of "
                    f"{self._settings.max_upload_bytes} bytes."
                )
            chunks.append(chunk)

        source = scan_source if scan_source in {"upload", "windows_agent"} else "upload"
        data = b"".join(chunks)
        del chunks
        data_size = len(data)
        try:
            return self._run_static_scan_bytes(
                data=data,
                original_filename=safe_filename,
                scan_source=source,
                owner_id=owner_id,
                auto_quarantine=auto_quarantine,
                confirm_scan_id=confirm_scan_id,
            )
        finally:
            del data
            if data_size >= 1_048_576:
                gc.collect()

    def scan_local_safe_file(
        self,
        relative_path: str,
        owner_id: str = "system",
        auto_quarantine: bool = False,
    ) -> Dict[str, Any]:
        """Safely scan a regular file inside ALLOWED_SCAN_DIR (e.g., on Ubuntu Linux)."""
        target_path = resolve_safe_path(self._settings.allowed_scan_dir, relative_path)
        if not target_path.is_file():
            raise FileNotFoundError(f"File not found in allowed scan directory: {relative_path}")

        safe_filename = sanitize_filename(target_path.name)
        return self._run_static_scan_pipeline(
            file_path=target_path,
            original_filename=safe_filename,
            scan_source="local_safe_dir",
            owner_id=owner_id,
            auto_quarantine=auto_quarantine,
        )

    def _fetch_validated_url(
        self,
        client: httpx.Client,
        start_url: str,
        allow_html_resolution: bool,
    ) -> tuple[bytes, str, str | None, str, str | None]:
        """Fetch public HTTP/HTTPS target with per-redirect SSRF validation and bounded reads."""
        current_url = _validate_public_http_url(start_url)

        for _ in range(MAX_URL_REDIRECTS + 1):
            with client.stream("GET", current_url) as response:
                if response.is_redirect and response.headers.get("location"):
                    next_url = urljoin(current_url, response.headers["location"])
                    current_url = _validate_public_http_url(next_url)
                    continue

                if response.status_code >= 400:
                    raise UrlDownloadError(f"Remote server returned HTTP {response.status_code}.")

                http_content_type = response.headers.get("content-type", "")
                ct_lower = http_content_type.lower()
                content_disp = response.headers.get("content-disposition")

                chunks: list[bytes] = []
                total_read = 0
                max_limit = (
                    MAX_HTML_INSPECT_BYTES
                    if ("text/html" in ct_lower or "application/xhtml+xml" in ct_lower)
                    and allow_html_resolution
                    else self._settings.max_upload_bytes
                )

                for chunk in response.iter_bytes(chunk_size=STREAM_CHUNK_BYTES):
                    if not chunk:
                        continue
                    total_read += len(chunk)
                    if total_read > max_limit:
                        raise PayloadTooLargeError(
                            f"Remote file exceeds maximum allowed size of "
                            f"{self._settings.max_upload_bytes} bytes."
                        )
                    chunks.append(chunk)

                data = b"".join(chunks)
                del chunks
                if not data:
                    raise EmptyFileError("Downloaded URL returned an empty (0-byte) response.")

                is_html_resp = (
                    "text/html" in ct_lower
                    or "application/xhtml+xml" in ct_lower
                    or looks_like_html(data[:8192])
                )
                if is_html_resp:
                    # Reject HTML disguised as PDF when server claimed application/pdf or .pdf filename
                    declared_pdf = (
                        "application/pdf" in ct_lower
                        or urlsplit(current_url).path.lower().endswith(".pdf")
                        or (content_disp and ".pdf" in content_disp.lower())
                    )
                    if declared_pdf or not allow_html_resolution:
                        raise InvalidScanUrlError(
                            "Downloaded content is an HTML webpage or preview/login page disguised as a file, not a valid PDF."
                        )
                    resolved_pdf_url = _extract_single_pdf_url_from_html(data, current_url)
                    resolved_data, resolved_ct, resolved_cd, final_url, _ = (
                        self._fetch_validated_url(
                            client=client,
                            start_url=resolved_pdf_url,
                            allow_html_resolution=False,
                        )
                    )
                    note = f"Resolved single public PDF link from landing page ({current_url})."
                    return resolved_data, resolved_ct, resolved_cd, final_url, note

                return data, http_content_type, content_disp, current_url, None

        raise UrlDownloadError("Too many redirects while fetching file URL.")

    def scan_url_download(
        self,
        raw_url: str,
        owner_id: str = "system",
        auto_quarantine: bool = False,
        confirm_scan_id: str | None = None,
        pdf_only: bool = True,
    ) -> Dict[str, Any]:
        """Safely download a public PDF URL (or single-link HTML PDF page) and scan statically."""
        validated_url = _validate_public_http_url(raw_url)
        try:
            with self._http_client_factory() as client:
                data, http_content_type, content_disp, final_url, resolution_note = (
                    self._fetch_validated_url(
                        client=client,
                        start_url=validated_url,
                        allow_html_resolution=True,
                    )
                )
        except httpx.HTTPError as exc:
            raise UrlDownloadError(f"Failed to download URL: {exc}") from exc

        head_lower = data[:8192].lower()
        if looks_like_html(data[:8192]) or any(m in head_lower for m in _HTML_LOGIN_PREVIEW_MARKERS):
            raise InvalidScanUrlError(
                "Downloaded content is an HTML webpage or preview/login page, not a valid PDF."
            )

        if pdf_only and not data[:1024].lstrip().startswith(b"%PDF-"):
            raise InvalidScanUrlError(
                "Downloaded file is not a valid PDF (missing %PDF- signature); non-PDF files are rejected."
            )

        downloaded_filename = _extract_download_filename(
            final_url, content_disp, data_prefix=data[:1024]
        )

        data_size = len(data)
        try:
            return self._run_static_scan_bytes(
                data=data,
                original_filename=downloaded_filename,
                scan_source="url",
                owner_id=owner_id,
                http_content_type=http_content_type,
                auto_quarantine=auto_quarantine,
                confirm_scan_id=confirm_scan_id,
                source_url=final_url,
                url_resolution_note=resolution_note,
            )
        finally:
            del data
            if data_size >= 1_048_576:
                gc.collect()
