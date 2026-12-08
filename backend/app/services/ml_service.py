"""ML inference service for PE binaries using the calibrated EMBER 2018 Random Forest model."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import joblib
import pandas as pd

from ml.scripts.pe_feature_extractor import (
    PE_FEATURE_COLUMNS,
    extract_pe_features_from_bytes,
)

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PE_MODEL_PATH = PROJECT_ROOT / "ml" / "models" / "ember_pe_rf_model.joblib"
DEFAULT_PE_METADATA_PATH = PROJECT_ROOT / "ml" / "models" / "ember_pe_metadata.json"


class MLModelUnavailableError(RuntimeError):
    """Raised when the trained EMBER PE Random Forest model cannot be loaded."""


class MLInferenceService:
    """Loads the calibrated EMBER 2018 PE Random Forest model and exposes metrics."""

    def __init__(
        self,
        model_path: Path = DEFAULT_PE_MODEL_PATH,
        metadata_path: Path = DEFAULT_PE_METADATA_PATH,
    ) -> None:
        self._model_path = model_path
        self._metadata_path = metadata_path
        self._model = None
        self._metadata: Dict[str, Any] = {}
        self._feature_columns = list(PE_FEATURE_COLUMNS)
        self._load_error: str | None = None
        self.load()

    def load(self) -> None:
        """Load calibrated EMBER PE model and evaluation metadata."""
        try:
            if not self._model_path.is_file():
                raise FileNotFoundError(f"PE model artifact not found: {self._model_path}")
            self._model = joblib.load(self._model_path)
            if self._metadata_path.is_file():
                self._metadata = json.loads(self._metadata_path.read_text(encoding="utf-8"))
                self._feature_columns = self._metadata.get(
                    "feature_columns", list(PE_FEATURE_COLUMNS)
                )
            self._load_error = None
        except Exception as exc:
            self._model = None
            self._load_error = str(exc)

    @property
    def is_loaded(self) -> bool:
        return self._model is not None

    @property
    def metadata(self) -> Dict[str, Any]:
        return self._metadata

    @property
    def thresholds(self) -> Dict[str, float]:
        defaults = {
            "suspicious_threshold": 0.45,
            "high_risk_threshold": 0.75,
            "critical_threshold": 0.88,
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
        """Extract PE features with pefile and return calibrated ML probability + PE structure."""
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

        if self._model is None:
            raise MLModelUnavailableError(
                f"EMBER PE Random Forest model is not loaded: {self._load_error or 'unknown error'}"
            )

        row = {col: float(features.get(col, 0.0)) for col in self._feature_columns}
        frame = pd.DataFrame([row], columns=self._feature_columns)
        prob = float(self._model.predict_proba(frame)[0][1])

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
