"""MongoDB repository and in-memory fallback repository with auth, GridFS, and analysis copies."""

from __future__ import annotations

import logging
import re
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Protocol, Tuple
from urllib.parse import urlsplit

import certifi
import gridfs
from pymongo import DESCENDING, MongoClient
from pymongo.errors import DuplicateKeyError, PyMongoError

_DB_LOGGER = logging.getLogger("uvicorn.error")
_URI_CRED_RE = re.compile(r"(mongodb(?:\+srv)?://)([^/@\s]+)@", re.IGNORECASE)


def _sanitize_mongo_uri(uri: str) -> str:
    """Return only scheme and host without credentials or query parameters for safe logging."""
    cleaned = (uri or "").strip()
    if not cleaned:
        return "<empty>"
    try:
        parsed = urlsplit(cleaned)
        host = parsed.hostname or "<unknown-host>"
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme or 'mongodb'}://{host}{port_part}"
    except Exception:
        return "<unparseable-uri>"


def _scrub_mongo_error(exc: Exception) -> str:
    """Format driver exception safely without exposing any embedded credentials."""
    msg = _URI_CRED_RE.sub(r"\1<redacted>@", str(exc))
    return f"{type(exc).__name__}: {msg}"


class DatabaseUnavailableError(RuntimeError):
    """Raised when MongoDB cannot be reached or fails an operation."""


class DuplicateUserError(ValueError):
    """Raised when attempting to register a username that already exists."""


class ScanRepositoryProtocol(Protocol):
    """Repository contract shared by MongoRepository and InMemoryRepository."""

    supports_blob_storage: bool

    def ping(self) -> bool: ...
    def create_user(self, record: Dict[str, Any]) -> Dict[str, Any]: ...
    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]: ...
    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]: ...
    def insert_scan(self, record: Dict[str, Any]) -> Dict[str, Any]: ...
    def list_scans(
        self,
        limit: int = 50,
        skip: int = 0,
        risk_level: Optional[str] = None,
        search: Optional[str] = None,
        owner_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]: ...
    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]: ...
    def update_scan_local_deletion(
        self, scan_id: str, deleted: bool, note: str
    ) -> Optional[Dict[str, Any]]: ...
    def update_scan_quarantine(
        self, scan_id: str, quarantine_id: str
    ) -> Optional[Dict[str, Any]]: ...
    def clear_scan_quarantine_ref(self, quarantine_id: str) -> None: ...
    def insert_quarantine(self, record: Dict[str, Any]) -> Dict[str, Any]: ...
    def list_quarantine(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        skip: int = 0,
        owner_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]: ...
    def get_quarantine(self, quarantine_id: str) -> Optional[Dict[str, Any]]: ...
    def update_quarantine_status(
        self,
        quarantine_id: str,
        status: str,
        restored_path: Optional[str] = None,
        integrity_verified: Optional[bool] = None,
    ) -> Optional[Dict[str, Any]]: ...
    def delete_quarantine_record(self, quarantine_id: str) -> bool: ...
    def save_quarantine_blob(self, quarantine_id: str, encrypted_bytes: bytes) -> None: ...
    def read_quarantine_blob(self, quarantine_id: str) -> bytes: ...
    def delete_quarantine_blob(self, quarantine_id: str) -> None: ...
    def insert_analysis_copy(self, record: Dict[str, Any]) -> Dict[str, Any]: ...
    def list_analysis_copies(
        self, limit: int = 50, skip: int = 0, owner_id: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], int]: ...
    def get_analysis_copy(self, analysis_copy_id: str) -> Optional[Dict[str, Any]]: ...
    def delete_analysis_copy(self, analysis_copy_id: str) -> bool: ...
    def save_analysis_blob(self, analysis_copy_id: str, encrypted_bytes: bytes) -> None: ...
    def read_analysis_blob(self, analysis_copy_id: str) -> bytes: ...
    def delete_analysis_blob(self, analysis_copy_id: str) -> None: ...
    def get_dashboard_stats(
        self, recent_limit: int = 10, owner_id: Optional[str] = None
    ) -> Dict[str, Any]: ...


def _strip_mongo_id(doc: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if doc is None:
        return None
    cleaned = dict(doc)
    cleaned.pop("_id", None)
    return cleaned


def _risk_query_clause(risk_level: str) -> Any:
    if risk_level == "Clean (no threats detected)":
        return {"$in": ["Clean (no threats detected)", "Low"]}
    if risk_level == "Suspicious":
        return {"$in": ["Suspicious", "Medium"]}
    if risk_level == "High Risk":
        return {"$in": ["High Risk", "High"]}
    return risk_level


def _build_analytics_from_records(
    all_scans: List[Dict[str, Any]],
    all_quarantine: List[Dict[str, Any]],
    all_analysis: List[Dict[str, Any]],
    recent_limit: int,
) -> Dict[str, Any]:
    """Compute real, unfabricated analytics, daily trends, and security events from DB records."""
    clean_count = sum(
        1
        for item in all_scans
        if item.get("risk_level") in {"Clean (no threats detected)", "Low"}
    )
    suspicious_count = sum(
        1 for item in all_scans if item.get("risk_level") in {"Suspicious", "Medium"}
    )
    high_risk_count = sum(
        1 for item in all_scans if item.get("risk_level") in {"High Risk", "High"}
    )
    critical_count = sum(1 for item in all_scans if item.get("risk_level") == "Critical")
    unable_count = sum(1 for item in all_scans if item.get("risk_level") == "Unable to Analyze")

    daily_map: Dict[str, Dict[str, Any]] = {}
    file_type_breakdown: Dict[str, int] = {}
    scan_source_breakdown: Dict[str, int] = {}

    for item in all_scans:
        dt = item.get("scanned_at")
        day_key = dt.strftime("%Y-%m-%d") if isinstance(dt, datetime) else str(dt)[:10]
        bucket = daily_map.setdefault(
            day_key,
            {"date": day_key, "total": 0, "clean": 0, "suspicious": 0, "high_risk": 0, "critical": 0},
        )
        bucket["total"] += 1
        rl = item.get("risk_level")
        if rl in {"Clean (no threats detected)", "Low"}:
            bucket["clean"] += 1
        elif rl in {"Suspicious", "Medium"}:
            bucket["suspicious"] += 1
        elif rl in {"High Risk", "High"}:
            bucket["high_risk"] += 1
        elif rl == "Critical":
            bucket["critical"] += 1

        ftype = str(item.get("detected_file_type") or "UNKNOWN")
        file_type_breakdown[ftype] = file_type_breakdown.get(ftype, 0) + 1

        src = str(item.get("scan_source") or "upload")
        scan_source_breakdown[src] = scan_source_breakdown.get(src, 0) + 1

    daily_trends = [daily_map[k] for k in sorted(daily_map.keys())][-14:]

    events: List[Dict[str, Any]] = []
    for s in sorted(all_scans, key=lambda x: x["scanned_at"], reverse=True)[:15]:
        events.append(
            {
                "event_type": "SCAN",
                "filename": s.get("original_filename", ""),
                "risk_level": s.get("risk_level", "Unknown"),
                "detail": f"{s.get('action_taken', 'CLEARED')} ({s.get('scan_source', 'upload')})",
                "timestamp": s.get("scanned_at"),
            }
        )
    for q in sorted(all_quarantine, key=lambda x: x["updated_at"], reverse=True)[:10]:
        events.append(
            {
                "event_type": f"QUARANTINE_{q.get('status', 'QUARANTINED')}",
                "filename": q.get("original_filename", ""),
                "risk_level": q.get("risk_level", "Unknown"),
                "detail": f"AES-256-GCM {q.get('status', 'QUARANTINED')}",
                "timestamp": q.get("updated_at"),
            }
        )
    events.sort(key=lambda e: e["timestamp"], reverse=True)

    recent_scans = sorted(all_scans, key=lambda x: x["scanned_at"], reverse=True)[:recent_limit]
    risk_dist = {
        "Clean (no threats detected)": clean_count,
        "Suspicious": suspicious_count,
        "High Risk": high_risk_count,
        "Critical": critical_count,
    }
    if unable_count > 0:
        risk_dist["Unable to Analyze"] = unable_count

    return {
        "total_scans": len(all_scans),
        "benign_count": sum(1 for item in all_scans if item.get("verdict") in {"Clean", "Benign"}),
        "suspicious_count": suspicious_count,
        "malicious_count": high_risk_count + critical_count,
        "unable_to_analyze_count": unable_count,
        "active_quarantined_count": sum(
            1 for item in all_quarantine if item.get("status") == "QUARANTINED"
        ),
        "active_analysis_copies_count": len(all_analysis),
        "risk_distribution": risk_dist,
        "daily_trends": daily_trends,
        "file_type_breakdown": file_type_breakdown,
        "scan_source_breakdown": scan_source_breakdown,
        "recent_security_events": events[:12],
        "recent_scans": deepcopy(recent_scans),
    }


class MongoRepository:
    """MongoDB persistence layer for users, scans, quarantine vault, analysis copies, and GridFS."""

    supports_blob_storage: bool = True

    def __init__(
        self,
        uri: str,
        db_name: str,
        server_selection_timeout_ms: int = 15000,
    ) -> None:
        cleaned_uri = (uri or "").strip()
        cleaned_db = (db_name or "threat_protection").strip() or "threat_protection"
        self._sanitized_target = _sanitize_mongo_uri(cleaned_uri)
        self._db_name = cleaned_db
        self._init_error: str | None = None
        self._indexes_ensured = False

        uri_lower = cleaned_uri.lower()
        client_kwargs: Dict[str, Any] = {
            "serverSelectionTimeoutMS": server_selection_timeout_ms,
            "connectTimeoutMS": server_selection_timeout_ms,
            "socketTimeoutMS": max(server_selection_timeout_ms, 20000),
            "tz_aware": True,
        }
        if uri_lower.startswith("mongodb+srv://") or "tls=true" in uri_lower or "ssl=true" in uri_lower:
            client_kwargs["tlsCAFile"] = certifi.where()

        try:
            self._client: Optional[MongoClient] = MongoClient(cleaned_uri, **client_kwargs)
            self._db = self._client[cleaned_db]
            self._users = self._db["users"]
            self._scans = self._db["scan_history"]
            self._quarantine = self._db["quarantine_vault"]
            self._analysis_copies = self._db["analysis_copies"]
            self._fs = gridfs.GridFSBucket(self._db, bucket_name="quarantine_blobs")
            self._analysis_fs = gridfs.GridFSBucket(self._db, bucket_name="analysis_blobs")
            _DB_LOGGER.info(
                "MongoDB client initialized for %s (db=%s, timeout_ms=%d)",
                self._sanitized_target,
                cleaned_db,
                server_selection_timeout_ms,
            )
        except Exception as exc:
            self._client = None
            self._db = None
            self._init_error = _scrub_mongo_error(exc)
            _DB_LOGGER.error(
                "MongoDB client initialization failed for %s (db=%s): %s",
                self._sanitized_target,
                cleaned_db,
                self._init_error,
            )

    def ensure_indexes(self) -> None:
        """Create indexes safely when MongoDB is reachable."""
        if self._client is None:
            raise DatabaseUnavailableError(
                f"MongoDB client not initialized: {self._init_error or 'invalid configuration'}"
            )
        if self._indexes_ensured:
            return
        try:
            self._users.create_index("user_id", unique=True)
            self._users.create_index("username", unique=True)

            self._scans.create_index("scan_id", unique=True)
            self._scans.create_index([("scanned_at", DESCENDING)])
            self._scans.create_index("sha256")
            self._scans.create_index("risk_level")
            self._scans.create_index("owner_id")

            self._quarantine.create_index("quarantine_id", unique=True)
            self._quarantine.create_index("status")
            self._quarantine.create_index("owner_id")
            self._quarantine.create_index([("quarantined_at", DESCENDING)])

            self._analysis_copies.create_index("analysis_copy_id", unique=True)
            self._analysis_copies.create_index("owner_id")
            self._analysis_copies.create_index([("created_at", DESCENDING)])
            self._indexes_ensured = True
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"Failed to initialize MongoDB indexes: {exc}") from exc

    def ping(self) -> bool:
        if self._client is None:
            _DB_LOGGER.warning(
                "MongoDB ping skipped; client unavailable for %s (%s)",
                self._sanitized_target,
                self._init_error,
            )
            return False
        try:
            self._client.admin.command("ping")
        except PyMongoError as exc:
            _DB_LOGGER.warning(
                "MongoDB ping failed for %s (db=%s): %s",
                self._sanitized_target,
                self._db_name,
                _scrub_mongo_error(exc),
            )
            return False

        try:
            self.ensure_indexes()
        except (PyMongoError, DatabaseUnavailableError) as exc:
            _DB_LOGGER.warning(
                "MongoDB connected to %s (db=%s), but index setup warned: %s",
                self._sanitized_target,
                self._db_name,
                _scrub_mongo_error(exc),
            )
        return True

    def close(self) -> None:
        if self._client is not None:
            self._client.close()

    # ---- Users ----
    def create_user(self, record: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.ensure_indexes()
            doc = deepcopy(record)
            self._users.insert_one(doc)
            return _strip_mongo_id(doc) or {}
        except DuplicateKeyError as exc:
            raise DuplicateUserError("Username already exists.") from exc
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB create_user failed: {exc}") from exc

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        try:
            self.ensure_indexes()
            return self._users.find_one({"username": username.lower()}, {"_id": 0})
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB get_user_by_username failed: {exc}") from exc

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        try:
            self.ensure_indexes()
            return self._users.find_one({"user_id": user_id}, {"_id": 0})
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB get_user_by_id failed: {exc}") from exc

    # ---- GridFS Blobs (Quarantine + Independent Analysis) ----
    def _save_gridfs_blob(
        self, bucket: gridfs.GridFSBucket, filename: str, data: bytes, metadata: Dict[str, Any]
    ) -> None:
        try:
            for existing in bucket.find({"filename": filename}):
                bucket.delete(existing._id)
            bucket.upload_from_stream(filename, data, metadata=metadata)
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB GridFS save failed: {exc}") from exc

    def _read_gridfs_blob(self, bucket: gridfs.GridFSBucket, filename: str) -> bytes:
        try:
            cursor = bucket.find({"filename": filename}).sort("uploadDate", DESCENDING).limit(1)
            grid_out = next(cursor, None)
            if grid_out is None:
                raise FileNotFoundError(f"Encrypted blob missing in database: {filename}")
            return grid_out.read()
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB GridFS read failed: {exc}") from exc

    def _delete_gridfs_blob(self, bucket: gridfs.GridFSBucket, filename: str) -> None:
        try:
            for grid_out in bucket.find({"filename": filename}):
                bucket.delete(grid_out._id)
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB GridFS delete failed: {exc}") from exc

    def save_quarantine_blob(self, quarantine_id: str, encrypted_bytes: bytes) -> None:
        self._save_gridfs_blob(
            self._fs,
            f"{quarantine_id}.enc",
            encrypted_bytes,
            {"quarantine_id": quarantine_id, "algorithm": "AES-256-GCM"},
        )

    def read_quarantine_blob(self, quarantine_id: str) -> bytes:
        return self._read_gridfs_blob(self._fs, f"{quarantine_id}.enc")

    def delete_quarantine_blob(self, quarantine_id: str) -> None:
        self._delete_gridfs_blob(self._fs, f"{quarantine_id}.enc")

    def save_analysis_blob(self, analysis_copy_id: str, encrypted_bytes: bytes) -> None:
        self._save_gridfs_blob(
            self._analysis_fs,
            f"{analysis_copy_id}.enc",
            encrypted_bytes,
            {"analysis_copy_id": analysis_copy_id, "algorithm": "AES-256-GCM"},
        )

    def read_analysis_blob(self, analysis_copy_id: str) -> bytes:
        return self._read_gridfs_blob(self._analysis_fs, f"{analysis_copy_id}.enc")

    def delete_analysis_blob(self, analysis_copy_id: str) -> None:
        self._delete_gridfs_blob(self._analysis_fs, f"{analysis_copy_id}.enc")

    # ---- Scan History ----
    def insert_scan(self, record: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.ensure_indexes()
            doc = deepcopy(record)
            self._scans.insert_one(doc)
            return _strip_mongo_id(doc) or {}
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB insert_scan failed: {exc}") from exc

    def list_scans(
        self,
        limit: int = 50,
        skip: int = 0,
        risk_level: Optional[str] = None,
        search: Optional[str] = None,
        owner_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        query: Dict[str, Any] = {}
        if owner_id:
            query["owner_id"] = owner_id
        if risk_level:
            query["risk_level"] = _risk_query_clause(risk_level)
        if search:
            safe_pattern = re.escape(search.strip())
            query["$or"] = [
                {"original_filename": {"$regex": safe_pattern, "$options": "i"}},
                {"sha256": {"$regex": safe_pattern, "$options": "i"}},
            ]

        try:
            self.ensure_indexes()
            total = self._scans.count_documents(query)
            cursor = (
                self._scans.find(query, {"_id": 0})
                .sort("scanned_at", DESCENDING)
                .skip(skip)
                .limit(limit)
            )
            return list(cursor), total
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB list_scans failed: {exc}") from exc

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        try:
            self.ensure_indexes()
            return self._scans.find_one({"scan_id": scan_id}, {"_id": 0})
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB get_scan failed: {exc}") from exc

    def update_scan_local_deletion(
        self, scan_id: str, deleted: bool, note: str
    ) -> Optional[Dict[str, Any]]:
        try:
            self.ensure_indexes()
            self._scans.update_one(
                {"scan_id": scan_id},
                {"$set": {"original_file_deleted": deleted, "original_file_note": note}},
            )
            self._quarantine.update_many(
                {"scan_id": scan_id},
                {"$set": {"original_file_deleted": deleted, "original_file_note": note}},
            )
            return self.get_scan(scan_id)
        except PyMongoError as exc:
            raise DatabaseUnavailableError(
                f"MongoDB update_scan_local_deletion failed: {exc}"
            ) from exc

    def update_scan_quarantine(
        self, scan_id: str, quarantine_id: str
    ) -> Optional[Dict[str, Any]]:
        try:
            self.ensure_indexes()
            self._scans.update_one(
                {"scan_id": scan_id},
                {"$set": {"quarantine_id": quarantine_id, "action_taken": "QUARANTINED"}},
            )
            return self.get_scan(scan_id)
        except PyMongoError as exc:
            raise DatabaseUnavailableError(
                f"MongoDB update_scan_quarantine failed: {exc}"
            ) from exc

    def clear_scan_quarantine_ref(self, quarantine_id: str) -> None:
        try:
            self.ensure_indexes()
            self._scans.update_many(
                {"quarantine_id": quarantine_id},
                {"$set": {"quarantine_id": None, "action_taken": "QUARANTINE_DELETED"}},
            )
        except PyMongoError as exc:
            raise DatabaseUnavailableError(
                f"MongoDB clear_scan_quarantine_ref failed: {exc}"
            ) from exc

    # ---- Quarantine Vault ----
    def insert_quarantine(self, record: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.ensure_indexes()
            doc = deepcopy(record)
            self._quarantine.insert_one(doc)
            return _strip_mongo_id(doc) or {}
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB insert_quarantine failed: {exc}") from exc

    def list_quarantine(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        skip: int = 0,
        owner_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        query: Dict[str, Any] = {}
        if owner_id:
            query["owner_id"] = owner_id
        if status:
            query["status"] = status

        try:
            self.ensure_indexes()
            total = self._quarantine.count_documents(query)
            cursor = (
                self._quarantine.find(query, {"_id": 0})
                .sort("quarantined_at", DESCENDING)
                .skip(skip)
                .limit(limit)
            )
            return list(cursor), total
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB list_quarantine failed: {exc}") from exc

    def get_quarantine(self, quarantine_id: str) -> Optional[Dict[str, Any]]:
        try:
            self.ensure_indexes()
            return self._quarantine.find_one({"quarantine_id": quarantine_id}, {"_id": 0})
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB get_quarantine failed: {exc}") from exc

    def update_quarantine_status(
        self,
        quarantine_id: str,
        status: str,
        restored_path: Optional[str] = None,
        integrity_verified: Optional[bool] = None,
    ) -> Optional[Dict[str, Any]]:
        update_fields: Dict[str, Any] = {
            "status": status,
            "updated_at": datetime.now(timezone.utc),
        }
        if restored_path is not None:
            update_fields["restored_path"] = restored_path
        if integrity_verified is not None:
            update_fields["integrity_verified"] = integrity_verified

        try:
            self.ensure_indexes()
            self._quarantine.update_one(
                {"quarantine_id": quarantine_id},
                {"$set": update_fields},
            )
            return self.get_quarantine(quarantine_id)
        except PyMongoError as exc:
            raise DatabaseUnavailableError(
                f"MongoDB update_quarantine_status failed: {exc}"
            ) from exc

    def delete_quarantine_record(self, quarantine_id: str) -> bool:
        try:
            self.ensure_indexes()
            res = self._quarantine.delete_one({"quarantine_id": quarantine_id})
            return res.deleted_count > 0
        except PyMongoError as exc:
            raise DatabaseUnavailableError(
                f"MongoDB delete_quarantine_record failed: {exc}"
            ) from exc

    # ---- Independent Analysis Copies ----
    def insert_analysis_copy(self, record: Dict[str, Any]) -> Dict[str, Any]:
        try:
            self.ensure_indexes()
            doc = deepcopy(record)
            self._analysis_copies.insert_one(doc)
            return _strip_mongo_id(doc) or {}
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB insert_analysis_copy failed: {exc}") from exc

    def list_analysis_copies(
        self, limit: int = 50, skip: int = 0, owner_id: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], int]:
        query: Dict[str, Any] = {"owner_id": owner_id} if owner_id else {}
        try:
            self.ensure_indexes()
            total = self._analysis_copies.count_documents(query)
            cursor = (
                self._analysis_copies.find(query, {"_id": 0})
                .sort("created_at", DESCENDING)
                .skip(skip)
                .limit(limit)
            )
            return list(cursor), total
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB list_analysis_copies failed: {exc}") from exc

    def get_analysis_copy(self, analysis_copy_id: str) -> Optional[Dict[str, Any]]:
        try:
            self.ensure_indexes()
            return self._analysis_copies.find_one(
                {"analysis_copy_id": analysis_copy_id}, {"_id": 0}
            )
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB get_analysis_copy failed: {exc}") from exc

    def delete_analysis_copy(self, analysis_copy_id: str) -> bool:
        try:
            self.ensure_indexes()
            res = self._analysis_copies.delete_one({"analysis_copy_id": analysis_copy_id})
            return res.deleted_count > 0
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB delete_analysis_copy failed: {exc}") from exc

    # ---- Dashboard ----
    def get_dashboard_stats(
        self, recent_limit: int = 10, owner_id: Optional[str] = None
    ) -> Dict[str, Any]:
        scope: Dict[str, Any] = {"owner_id": owner_id} if owner_id else {}
        try:
            self.ensure_indexes()
            all_scans = list(self._scans.find(scope, {"_id": 0}))
            all_quarantine = list(self._quarantine.find(scope, {"_id": 0}))
            all_analysis = list(self._analysis_copies.find(scope, {"_id": 0}))
            return _build_analytics_from_records(
                all_scans=all_scans,
                all_quarantine=all_quarantine,
                all_analysis=all_analysis,
                recent_limit=recent_limit,
            )
        except PyMongoError as exc:
            raise DatabaseUnavailableError(f"MongoDB get_dashboard_stats failed: {exc}") from exc


class InMemoryRepository:
    """In-memory repository matching MongoRepository for fast offline unit tests."""

    supports_blob_storage: bool = False

    def __init__(self) -> None:
        self._users: List[Dict[str, Any]] = []
        self._scans: List[Dict[str, Any]] = []
        self._quarantine: List[Dict[str, Any]] = []
        self._analysis_copies: List[Dict[str, Any]] = []
        self._blobs: Dict[str, bytes] = {}
        self._analysis_blobs: Dict[str, bytes] = {}

    def ping(self) -> bool:
        return True

    def create_user(self, record: Dict[str, Any]) -> Dict[str, Any]:
        username = record["username"].lower()
        if any(u["username"].lower() == username for u in self._users):
            raise DuplicateUserError("Username already exists.")
        doc = deepcopy(record)
        doc["username"] = username
        self._users.append(doc)
        return deepcopy(doc)

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        target = username.lower()
        for user in self._users:
            if user["username"].lower() == target:
                return deepcopy(user)
        return None

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        for user in self._users:
            if user["user_id"] == user_id:
                return deepcopy(user)
        return None

    def save_quarantine_blob(self, quarantine_id: str, encrypted_bytes: bytes) -> None:
        self._blobs[quarantine_id] = encrypted_bytes

    def read_quarantine_blob(self, quarantine_id: str) -> bytes:
        if quarantine_id not in self._blobs:
            raise FileNotFoundError(
                f"Encrypted quarantine blob missing in memory: {quarantine_id}.enc"
            )
        return self._blobs[quarantine_id]

    def delete_quarantine_blob(self, quarantine_id: str) -> None:
        self._blobs.pop(quarantine_id, None)

    def save_analysis_blob(self, analysis_copy_id: str, encrypted_bytes: bytes) -> None:
        self._analysis_blobs[analysis_copy_id] = encrypted_bytes

    def read_analysis_blob(self, analysis_copy_id: str) -> bytes:
        if analysis_copy_id not in self._analysis_blobs:
            raise FileNotFoundError(
                f"Encrypted analysis blob missing in memory: {analysis_copy_id}.enc"
            )
        return self._analysis_blobs[analysis_copy_id]

    def delete_analysis_blob(self, analysis_copy_id: str) -> None:
        self._analysis_blobs.pop(analysis_copy_id, None)

    def insert_scan(self, record: Dict[str, Any]) -> Dict[str, Any]:
        doc = deepcopy(record)
        self._scans.append(doc)
        return deepcopy(doc)

    def list_scans(
        self,
        limit: int = 50,
        skip: int = 0,
        risk_level: Optional[str] = None,
        search: Optional[str] = None,
        owner_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        filtered = self._scans
        if owner_id:
            filtered = [item for item in filtered if item.get("owner_id") == owner_id]
        if risk_level:
            alias_map = {
                "Clean (no threats detected)": {"Clean (no threats detected)", "Low"},
                "Suspicious": {"Suspicious", "Medium"},
                "High Risk": {"High Risk", "High"},
            }
            accepted = alias_map.get(risk_level, {risk_level})
            filtered = [item for item in filtered if item.get("risk_level") in accepted]
        if search:
            needle = search.strip().lower()
            filtered = [
                item
                for item in filtered
                if needle in item.get("original_filename", "").lower()
                or needle in item.get("sha256", "").lower()
            ]
        ordered = sorted(filtered, key=lambda x: x["scanned_at"], reverse=True)
        return deepcopy(ordered[skip : skip + limit]), len(ordered)

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        for item in self._scans:
            if item.get("scan_id") == scan_id:
                return deepcopy(item)
        return None

    def update_scan_local_deletion(
        self, scan_id: str, deleted: bool, note: str
    ) -> Optional[Dict[str, Any]]:
        for q in self._quarantine:
            if q.get("scan_id") == scan_id:
                q["original_file_deleted"] = deleted
                q["original_file_note"] = note
        for item in self._scans:
            if item.get("scan_id") == scan_id:
                item["original_file_deleted"] = deleted
                item["original_file_note"] = note
                return deepcopy(item)
        return None

    def clear_scan_quarantine_ref(self, quarantine_id: str) -> None:
        for item in self._scans:
            if item.get("quarantine_id") == quarantine_id:
                item["quarantine_id"] = None
                item["action_taken"] = "QUARANTINE_DELETED"

    def update_scan_quarantine(
        self, scan_id: str, quarantine_id: str
    ) -> Optional[Dict[str, Any]]:
        for item in self._scans:
            if item.get("scan_id") == scan_id:
                item["quarantine_id"] = quarantine_id
                item["action_taken"] = "QUARANTINED"
                return deepcopy(item)
        return None

    def insert_quarantine(self, record: Dict[str, Any]) -> Dict[str, Any]:
        doc = deepcopy(record)
        self._quarantine.append(doc)
        return deepcopy(doc)

    def list_quarantine(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        skip: int = 0,
        owner_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        filtered = self._quarantine
        if owner_id:
            filtered = [item for item in filtered if item.get("owner_id") == owner_id]
        if status:
            filtered = [item for item in filtered if item.get("status") == status]
        ordered = sorted(filtered, key=lambda x: x["quarantined_at"], reverse=True)
        return deepcopy(ordered[skip : skip + limit]), len(ordered)

    def get_quarantine(self, quarantine_id: str) -> Optional[Dict[str, Any]]:
        for item in self._quarantine:
            if item.get("quarantine_id") == quarantine_id:
                return deepcopy(item)
        return None

    def update_quarantine_status(
        self,
        quarantine_id: str,
        status: str,
        restored_path: Optional[str] = None,
        integrity_verified: Optional[bool] = None,
    ) -> Optional[Dict[str, Any]]:
        for item in self._quarantine:
            if item.get("quarantine_id") == quarantine_id:
                item["status"] = status
                item["updated_at"] = datetime.now(timezone.utc)
                if restored_path is not None:
                    item["restored_path"] = restored_path
                if integrity_verified is not None:
                    item["integrity_verified"] = integrity_verified
                return deepcopy(item)
        return None

    def delete_quarantine_record(self, quarantine_id: str) -> bool:
        before = len(self._quarantine)
        self._quarantine = [
            item for item in self._quarantine if item.get("quarantine_id") != quarantine_id
        ]
        return len(self._quarantine) < before

    def insert_analysis_copy(self, record: Dict[str, Any]) -> Dict[str, Any]:
        doc = deepcopy(record)
        self._analysis_copies.append(doc)
        return deepcopy(doc)

    def list_analysis_copies(
        self, limit: int = 50, skip: int = 0, owner_id: Optional[str] = None
    ) -> Tuple[List[Dict[str, Any]], int]:
        filtered = self._analysis_copies
        if owner_id:
            filtered = [item for item in filtered if item.get("owner_id") == owner_id]
        ordered = sorted(filtered, key=lambda x: x["created_at"], reverse=True)
        return deepcopy(ordered[skip : skip + limit]), len(ordered)

    def get_analysis_copy(self, analysis_copy_id: str) -> Optional[Dict[str, Any]]:
        for item in self._analysis_copies:
            if item.get("analysis_copy_id") == analysis_copy_id:
                return deepcopy(item)
        return None

    def delete_analysis_copy(self, analysis_copy_id: str) -> bool:
        before = len(self._analysis_copies)
        self._analysis_copies = [
            item
            for item in self._analysis_copies
            if item.get("analysis_copy_id") != analysis_copy_id
        ]
        return len(self._analysis_copies) < before

    def get_dashboard_stats(
        self, recent_limit: int = 10, owner_id: Optional[str] = None
    ) -> Dict[str, Any]:
        scans = (
            [item for item in self._scans if item.get("owner_id") == owner_id]
            if owner_id
            else self._scans
        )
        quarantine = (
            [item for item in self._quarantine if item.get("owner_id") == owner_id]
            if owner_id
            else self._quarantine
        )
        analysis = (
            [item for item in self._analysis_copies if item.get("owner_id") == owner_id]
            if owner_id
            else self._analysis_copies
        )
        return _build_analytics_from_records(
            all_scans=scans,
            all_quarantine=quarantine,
            all_analysis=analysis,
            recent_limit=recent_limit,
        )
