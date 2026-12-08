"""Thread-safe lazy ML inference service for PE binaries using EMBER 2018 Random Forest."""

from __future__ import annotations

import json
import threading
import warnings
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PE_MODEL_PATH = PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib"
DEFAULT_PE_METADATA_PATH = PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json"

DEFAULT_PE_FEATURE_COLUMNS: List[str] = [
    "file_size_bytes",
    "overall_entropy",
    "printable_ascii_ratio",
    "null_byte_ratio",
    "high_byte_ratio",
    "high_entropy_window_ratio",
    "low_entropy_window_ratio",
    "num_strings",
    "avg_string_length",
    "string_entropy",
    "mz_string_count",
    "path_string_count",
    "url_string_count",
    "registry_string_count",
    "vsize",
    "vsize_to_size_ratio",
    "has_debug",
    "num_exports",
    "num_imports",
    "num_imported_dlls",
    "has_relocations",
    "has_resources",
    "has_signature",
    "has_tls",
    "coff_timestamp",
    "is_64bit",
    "is_dll",
    "sizeof_code",
    "sizeof_headers",
    "major_linker_version",
    "num_coff_characteristics",
    "num_dll_characteristics",
    "num_sections",
    "max_section_entropy",
    "min_section_entropy",
    "mean_section_entropy",
    "num_executable_sections",
    "num_writable_executable_sections",
    "num_zero_raw_size_sections",
    "max_section_vsize_ratio",
    "has_standard_text_section",
    "nonstandard_section_count",
    "suspicious_api_count",
    "has_dynamic_loading_apis",
]


class MLModelUnavailableError(RuntimeError):
    """Raised when the trained EMBER PE Random Forest model cannot be loaded."""


class MLInferenceService:
    """Thread-safe, lazy-loading singleton wrapper for the calibrated EMBER 2018 PE model."""

    def __init__(
        self,
        model_path: Path = DEFAULT_PE_MODEL_PATH,
        metadata_path: Path = DEFAULT_PE_METADATA_PATH,
    ) -> None:
        self._model_path = model_path
        self._metadata_path = metadata_path
        self._model = None
        self._metadata: Dict[str, Any] = {}
        self._feature_columns: List[str] = list(DEFAULT_PE_FEATURE_COLUMNS)
        self._load_error: str | None = None
        self._load_count: int = 0
        self._load_lock = threading.Lock()
        # Load only tiny (~4 KB) JSON evaluation metadata at startup; keep heavy ML libs unloaded.
        self._load_metadata_only()

    def _load_metadata_only(self) -> None:
        try:
            if self._metadata_path.is_file():
                self._metadata = json.loads(self._metadata_path.read_text(encoding="utf-8"))
                self._feature_columns = list(
                    self._metadata.get("feature_columns", DEFAULT_PE_FEATURE_COLUMNS)
                )
        except Exception:
            self._metadata = {}
            self._feature_columns = list(DEFAULT_PE_FEATURE_COLUMNS)

    def _ensure_model_loaded(self) -> Any:
        """Load the joblib Random Forest artifact at most once, thread-safely."""
        if self._model is not None:
            return self._model

        with self._load_lock:
            if self._model is not None:
                return self._model

            try:
                if not self._model_path.is_file():
                    raise FileNotFoundError(f"PE model artifact not found: {self._model_path}")

                # Lazy import keeps joblib/scikit-learn/numpy out of RAM until a PE scan happens.
                import joblib

                loaded_model = joblib.load(self._model_path)
                if not hasattr(loaded_model, "predict_proba"):
                    raise ValueError("Loaded ML artifact does not implement predict_proba().")

                if not self._metadata:
                    self._load_metadata_only()

                self._model = loaded_model
                self._load_error = None
                self._load_count += 1
                return self._model
            except Exception as exc:
                self._model = None
                self._load_error = str(exc)
                raise MLModelUnavailableError(
                    f"EMBER PE Random Forest model failed to load: {exc}"
                ) from exc

    def load(self) -> None:
        """Explicitly trigger model loading (kept for backward compatibility)."""
        try:
            self._ensure_model_loaded()
        except MLModelUnavailableError:
            pass

    @property
    def is_loaded(self) -> bool:
        """True only once the Random Forest model has been loaded into RAM."""
        return self._model is not None

    @property
    def is_ready(self) -> bool:
        """True if model is loaded or its artifact is present without a prior load failure."""
        return self._model is not None or (
            self._load_error is None and self._model_path.is_file()
        )

    @property
    def load_count(self) -> int:
        return self._load_count

    @property
    def metadata(self) -> Dict[str, Any]:
        return self._metadata

    @property
    def thresholds(self) -> Dict[str, float]:
        defaults = {
            "suspicious_threshold": 0.48,
            "high_risk_threshold": 0.82,
            "critical_threshold": 0.94,
        }
        return self._metadata.get("tuned_thresholds", defaults)

    @property
    def prototype_notice(self) -> str:
        return self._metadata.get(
            "evaluation_note",
            "Static Random Forest triage trained on EMBER 2018 PE features; "
            "offline benchmark metrics do not guarantee 100% live detection.",
        )

    def analyze_pe_bytes(self, data: bytes) -> Dict[str, Any]:
        """Extract PE features lazily via pefile and score valid PE files using the RF model."""
        # Lazy import avoids pulling pefile into RAM when scanning non-PE documents.
        from ml.scripts.pe_feature_extractor import extract_pe_features_from_bytes

        features, pe_structure = extract_pe_features_from_bytes(data)

        if not pe_structure.get("valid_pe"):
            return {
                "applicable": False,
                "model_name": "EMBER-2018 Calibrated RandomForest (PE)",
                "probability": None,
                "risk_band": "Suspicious",
                "reason": "Malformed PE header; structural warnings reported instead of ML score.",
                "thresholds": self.thresholds,
                "pe_structure": pe_structure,
                "features": features,
            }

        # Lazy-load single model instance; raises MLModelUnavailableError -> HTTP 503 if unavailable.
        model = self._ensure_model_loaded()

        # Lazy import numpy only for valid PE scoring (avoids ~50 MB pandas overhead at runtime).
        import numpy as np

        vector = np.asarray(
            [[float(features.get(col, 0.0)) for col in self._feature_columns]],
            dtype=np.float64,
        )
        with warnings.catch_warnings():
            warnings.filterwarnings(
                "ignore",
                message="X does not have valid feature names.*",
                category=UserWarning,
            )
            prob = float(model.predict_proba(vector)[0][1])

        t = self.thresholds
        if prob >= t.get("critical_threshold", 0.88):
            band = "High Risk"
        elif prob >= t.get("high_risk_threshold", 0.75):
            band = "High Risk"
        elif prob >= t.get("suspicious_threshold", 0.45):
            band = "Suspicious"
        else:
            band = "Clean"

        return {
            "applicable": True,
            "model_name": self._metadata.get("model_type", "CalibratedRandomForestClassifier"),
            "probability": round(prob, 4),
            "risk_band": band,
            "reason": (
                "Calibrated static PE probability from EMBER 2018 Random Forest "
                "(ML score alone does not confirm malware)."
            ),
            "thresholds": t,
            "pe_structure": pe_structure,
            "features": features,
        }
