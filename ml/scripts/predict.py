"""Inference helper for the educational Random Forest malware risk classifier."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Tuple

import joblib
import pandas as pd

from ml.scripts.feature_extractor import FEATURE_COLUMNS, extract_features_from_file
from ml.scripts.train_model import (
    DEFAULT_METADATA_PATH,
    DEFAULT_MODEL_PATH,
    PROTOTYPE_DISCLAIMER,
)


def map_probability_to_risk(probability: float) -> Tuple[str, str, bool]:
    """Map ML probability in [0, 1] to (risk_level, verdict, should_quarantine)."""
    if probability < 0.30:
        return "Low", "Benign", False
    if probability < 0.60:
        return "Medium", "Suspicious", True
    if probability < 0.85:
        return "High", "Malicious", True
    return "Critical", "Malicious", True


class MalwareRiskPredictor:
    """Loads a trained Random Forest model and predicts static file risk safely."""

    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        metadata_path: Path = DEFAULT_METADATA_PATH,
    ) -> None:
        if not model_path.is_file():
            raise FileNotFoundError(
                f"Trained model not found at {model_path}. Run train_model.py first."
            )

        self.model = joblib.load(model_path)
        self.feature_columns = list(FEATURE_COLUMNS)
        self.disclaimer = PROTOTYPE_DISCLAIMER

        if metadata_path.is_file():
            meta = json.loads(metadata_path.read_text(encoding="utf-8"))
            self.feature_columns = meta.get("feature_columns", self.feature_columns)
            self.disclaimer = meta.get("prototype_disclaimer", self.disclaimer)

    def predict_from_features(self, features: Dict[str, float]) -> Dict[str, Any]:
        """Predict risk level and verdict from an extracted static feature dictionary."""
        row = {col: float(features[col]) for col in self.feature_columns}
        frame = pd.DataFrame([row], columns=self.feature_columns)
        probability = float(self.model.predict_proba(frame)[0][1])
        risk_level, verdict, should_quarantine = map_probability_to_risk(probability)

        return {
            "ml_probability": round(probability, 4),
            "risk_level": risk_level,
            "verdict": verdict,
            "should_quarantine": should_quarantine,
            "features": features,
            "prototype_notice": self.disclaimer,
        }

    def predict_file(self, file_path: str | Path) -> Dict[str, Any]:
        """Safely extract static features from a file (read-only) and predict risk."""
        features = extract_features_from_file(file_path)
        return self.predict_from_features(features)
