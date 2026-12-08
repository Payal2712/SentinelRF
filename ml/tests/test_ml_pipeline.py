"""Unit tests for Phase 2 (Static Feature Extractor, Synthetic Dataset, and Random Forest)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ml.scripts.feature_extractor import (
    FEATURE_COLUMNS,
    compute_shannon_entropy,
    extract_features_from_bytes,
    extract_features_from_file,
)
from ml.scripts.generate_dataset import generate_synthetic_dataset, load_tabular_dataset
from ml.scripts.predict import MalwareRiskPredictor, map_probability_to_risk
from ml.scripts.train_model import train_and_evaluate


def test_entropy_and_empty_bytes() -> None:
    assert compute_shannon_entropy(b"") == 0.0
    assert compute_shannon_entropy(b"AAAAAA") == 0.0
    assert compute_shannon_entropy(bytes(range(256))) == pytest.approx(8.0, abs=1e-4)

    empty_features = extract_features_from_bytes(b"", filename="empty.txt")
    assert empty_features["file_size_bytes"] == 0
    assert empty_features["shannon_entropy"] == 0.0


def test_header_mismatch_and_indicator_detection(tmp_path: Path) -> None:
    benign_file = tmp_path / "notes.txt"
    benign_file.write_text("Hello college project! This is a normal document.\n", encoding="utf-8")
    benign_feats = extract_features_from_file(benign_file)
    assert benign_feats["header_mismatch"] == 0
    assert benign_feats["suspicious_string_count"] == 0
    assert benign_feats["printable_ascii_ratio"] > 0.95

    # Harmless test file simulating an executable header disguised as .txt (never executed)
    disguised_file = tmp_path / "disguised.txt"
    disguised_file.write_bytes(b"MZ" + os.urandom(1024) + b"powershell base64 eval(")
    disguised_feats = extract_features_from_file(disguised_file)
    assert disguised_feats["header_mismatch"] == 1
    assert disguised_feats["suspicious_string_count"] >= 3
    assert set(disguised_feats.keys()) == set(FEATURE_COLUMNS)


def test_synthetic_dataset_and_csv_loader(tmp_path: Path) -> None:
    csv_path = tmp_path / "synthetic.csv"
    df = generate_synthetic_dataset(n_samples=200, seed=7, output_path=csv_path)
    assert len(df) == 200
    assert list(df.columns) == [*FEATURE_COLUMNS, "label"]
    assert df["label"].value_counts().to_dict() == {0: 100, 1: 100}

    X, y = load_tabular_dataset(csv_path)
    assert len(X) == 200
    assert list(X.columns) == FEATURE_COLUMNS
    assert set(y.unique()) == {0, 1}

    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("file_size_bytes,label\n100,0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required columns"):
        load_tabular_dataset(bad_csv)


def test_train_evaluate_and_predict(tmp_path: Path) -> None:
    csv_path = tmp_path / "dataset.csv"
    model_path = tmp_path / "rf.joblib"
    meta_path = tmp_path / "meta.json"
    processed_dir = tmp_path / "processed"

    generate_synthetic_dataset(n_samples=400, seed=42, output_path=csv_path)
    metadata = train_and_evaluate(
        dataset_path=csv_path,
        model_path=model_path,
        metadata_path=meta_path,
        processed_dir=processed_dir,
    )

    assert model_path.is_file()
    assert meta_path.is_file()
    assert (processed_dir / "train.csv").is_file()
    assert (processed_dir / "test.csv").is_file()
    assert metadata["metrics"]["accuracy"] >= 0.90
    assert metadata["metrics"]["roc_auc"] >= 0.95
    assert "educational prototype" in metadata["prototype_disclaimer"].lower()

    predictor = MalwareRiskPredictor(model_path=model_path, metadata_path=meta_path)

    benign_sample = tmp_path / "readme.txt"
    benign_sample.write_text("Simple safe text file for testing.\n" * 20, encoding="utf-8")
    benign_result = predictor.predict_file(benign_sample)
    assert benign_result["risk_level"] == "Low"
    assert benign_result["verdict"] == "Benign"
    assert benign_result["should_quarantine"] is False

    suspicious_sample = tmp_path / "packed_test.txt"
    suspicious_sample.write_bytes(b"MZ" + os.urandom(4096) + b"eval( base64 powershell chmod +x")
    suspicious_result = predictor.predict_file(suspicious_sample)
    assert suspicious_result["risk_level"] in {"Medium", "High", "Critical"}
    assert suspicious_result["should_quarantine"] is True


def test_risk_thresholds() -> None:
    assert map_probability_to_risk(0.10) == ("Low", "Benign", False)
    assert map_probability_to_risk(0.45) == ("Medium", "Suspicious", True)
    assert map_probability_to_risk(0.75) == ("High", "Malicious", True)
    assert map_probability_to_risk(0.92) == ("Critical", "Malicious", True)
