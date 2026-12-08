"""Train, calibrate, and evaluate a Random Forest PE classifier on real EMBER 2018 data.

Key Engineering Guarantees:
1. Uses real labeled EMBER 2018 JSONL pre-extracted features (never executes binaries).
2. Deduplicates by SHA-256 and enforces zero sample overlap between train, calibration,
   validation, and the independent temporal holdout test set (test_features.jsonl).
3. Calibrates Random Forest probabilities via isotonic regression on a held-out
   calibration split (FrozenEstimator + CalibratedClassifierCV).
4. Tunes risk thresholds on the validation split (never on the test set).
5. Reports honest metrics: accuracy, precision, recall, F1, ROC-AUC, Brier score,
   confusion matrix, False Positive Rate (FPR), and False Negative Rate (FNR).
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.frozen import FrozenEstimator
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from ml.scripts.pe_feature_extractor import (
    PE_FEATURE_COLUMNS,
    extract_pe_features_from_ember_record,
)

ML_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EMBER_DIR = Path(r"D:\ember-data\ember2018")
DEFAULT_PE_MODEL_PATH = ML_ROOT / "models" / "ember_pe_rf_model.joblib"
DEFAULT_PE_METADATA_PATH = ML_ROOT / "models" / "ember_pe_metadata.json"
DEFAULT_PE_PROCESSED_DIR = ML_ROOT / "datasets" / "processed" / "ember_pe"


def _load_balanced_ember_shards(
    jsonl_paths: List[Path],
    target_total: int,
    exclude_sha256: set[str] | None = None,
) -> Tuple[pd.DataFrame, pd.Series, set[str]]:
    """Stream balanced labeled (0/1) rows evenly across EMBER JSONL shards."""
    per_shard_target = max(1, target_total // len(jsonl_paths))
    half_target = per_shard_target // 2
    seen_hashes: set[str] = set(exclude_sha256 or set())

    rows: List[Dict[str, float]] = []
    labels: List[int] = []
    collected_hashes: set[str] = set()

    for shard_path in jsonl_paths:
        if not shard_path.is_file():
            raise FileNotFoundError(f"EMBER shard not found: {shard_path}")

        benign_count = 0
        malicious_count = 0

        with shard_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if benign_count >= half_target and malicious_count >= (per_shard_target - half_target):
                    break
                rec = json.loads(line)
                label = rec.get("label", -1)
                if label not in (0, 1):
                    continue
                if label == 0 and benign_count >= half_target:
                    continue
                if label == 1 and malicious_count >= (per_shard_target - half_target):
                    continue

                sha = str(rec.get("sha256", "")).lower()
                if sha and sha in seen_hashes:
                    continue

                feats = extract_pe_features_from_ember_record(rec)
                rows.append(feats)
                labels.append(int(label))
                if sha:
                    seen_hashes.add(sha)
                    collected_hashes.add(sha)

                if label == 0:
                    benign_count += 1
                else:
                    malicious_count += 1

    X = pd.DataFrame(rows, columns=PE_FEATURE_COLUMNS).astype(np.float32)
    y = pd.Series(labels, name="label", dtype=np.int32)
    return X, y, collected_hashes


def _compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> Dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / max(fp + tn, 1))
    fnr = float(fn / max(fn + tp, 1))
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "brier_score": round(float(brier_score_loss(y_true, y_prob)), 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def _tune_thresholds_on_validation(y_val: np.ndarray, p_val: np.ndarray) -> Dict[str, float]:
    """Tune suspicious and high-risk thresholds using validation data only."""
    best_f1 = -1.0
    best_suspicious_thresh = 0.45
    strict_high_thresh = 0.75

    # 1. Pick suspicious threshold maximizing F1 while keeping validation FPR <= 0.05
    for thresh in np.linspace(0.25, 0.75, 51):
        metrics = _compute_metrics(y_val, p_val, float(thresh))
        if metrics["false_positive_rate"] <= 0.05 and metrics["f1_score"] > best_f1:
            best_f1 = metrics["f1_score"]
            best_suspicious_thresh = float(thresh)

    # Fallback if no threshold met FPR <= 0.05
    if best_f1 < 0:
        for thresh in np.linspace(0.30, 0.80, 51):
            metrics = _compute_metrics(y_val, p_val, float(thresh))
            if metrics["f1_score"] > best_f1:
                best_f1 = metrics["f1_score"]
                best_suspicious_thresh = float(thresh)

    # 2. Pick high-risk threshold targeting strict validation FPR <= 0.01
    for thresh in np.linspace(max(best_suspicious_thresh + 0.05, 0.50), 0.95, 46):
        metrics = _compute_metrics(y_val, p_val, float(thresh))
        if metrics["false_positive_rate"] <= 0.01:
            strict_high_thresh = float(thresh)
            break

    critical_thresh = min(0.95, round(max(strict_high_thresh + 0.12, 0.88), 2))
    return {
        "suspicious_threshold": round(best_suspicious_thresh, 2),
        "high_risk_threshold": round(strict_high_thresh, 2),
        "critical_threshold": round(critical_thresh, 2),
    }


def train_ember_pe_pipeline(
    ember_dir: Path = DEFAULT_EMBER_DIR,
    train_samples: int = 60000,
    test_samples: int = 20000,
    model_path: Path = DEFAULT_PE_MODEL_PATH,
    metadata_path: Path = DEFAULT_PE_METADATA_PATH,
    processed_dir: Path = DEFAULT_PE_PROCESSED_DIR,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Train, calibrate, tune, and evaluate the PE Random Forest model on EMBER 2018."""
    train_shards = sorted(ember_dir.glob("train_features_*.jsonl"))
    test_shard = ember_dir / "test_features.jsonl"
    if not train_shards or not test_shard.is_file():
        raise FileNotFoundError(f"EMBER 2018 JSONL shards not found in: {ember_dir}")

    print(f"Loading up to {train_samples} balanced PE records from {len(train_shards)} training shards...")
    X_all_train, y_all_train, train_hashes = _load_balanced_ember_shards(
        train_shards, target_total=train_samples
    )

    print(f"Loading up to {test_samples} independent holdout PE records from {test_shard.name}...")
    X_test, y_test, test_hashes = _load_balanced_ember_shards(
        [test_shard], target_total=test_samples, exclude_sha256=train_hashes
    )

    # Guarantee zero hash overlap between training shards and holdout test shard
    assert train_hashes.isdisjoint(test_hashes), "Data leakage detected between train and holdout test!"

    # Stratified split: 65% fit, 15% calibration, 20% validation threshold tuning
    X_fit_cal, X_val, y_fit_cal, y_val = train_test_split(
        X_all_train,
        y_all_train,
        test_size=0.20,
        stratify=y_all_train,
        random_state=random_state,
    )
    X_fit, X_cal, y_fit, y_cal = train_test_split(
        X_fit_cal,
        y_fit_cal,
        test_size=0.1875,  # 0.1875 * 0.80 = 0.15 of total
        stratify=y_fit_cal,
        random_state=random_state,
    )

    print(
        f"Split sizes -> fit: {len(X_fit)}, calibration: {len(X_cal)}, "
        f"validation: {len(X_val)}, independent holdout test: {len(X_test)}"
    )

    base_rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=22,
        min_samples_split=4,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=random_state,
        n_jobs=-1,
    )
    base_rf.fit(X_fit, y_fit)

    print("Calibrating Random Forest probabilities using isotonic regression on held-out calibration split...")
    calibrated_model = CalibratedClassifierCV(
        estimator=FrozenEstimator(base_rf),
        method="isotonic",
    )
    calibrated_model.fit(X_cal, y_cal)

    p_val = calibrated_model.predict_proba(X_val)[:, 1]
    thresholds = _tune_thresholds_on_validation(y_val.to_numpy(), p_val)
    val_metrics = _compute_metrics(
        y_val.to_numpy(), p_val, thresholds["suspicious_threshold"]
    )

    # Unbiased evaluation on independent temporal holdout test set (test_features.jsonl)
    p_test = calibrated_model.predict_proba(X_test)[:, 1]
    holdout_metrics_suspicious = _compute_metrics(
        y_test.to_numpy(), p_test, thresholds["suspicious_threshold"]
    )
    holdout_metrics_high = _compute_metrics(
        y_test.to_numpy(), p_test, thresholds["high_risk_threshold"]
    )

    feature_importances = {
        name: round(float(imp), 4)
        for name, imp in sorted(
            zip(PE_FEATURE_COLUMNS, base_rf.feature_importances_),
            key=lambda item: item[1],
            reverse=True,
        )[:15]
    }

    processed_dir.mkdir(parents=True, exist_ok=True)
    X_val.assign(label=y_val.values).to_csv(processed_dir / "ember_val_sample.csv", index=False)
    X_test.assign(label=y_test.values).to_csv(processed_dir / "ember_holdout_test_sample.csv", index=False)

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(calibrated_model, model_path, compress=3)

    metadata: Dict[str, Any] = {
        "model_type": "CalibratedRandomForestClassifier (Isotonic)",
        "applicable_file_types": ["PE (.exe, .dll, .sys)"],
        "dataset": {
            "name": "EMBER 2018 v2 (Pre-extracted PE Static Features)",
            "train_fit_samples": int(len(X_fit)),
            "calibration_samples": int(len(X_cal)),
            "validation_samples": int(len(X_val)),
            "holdout_test_samples": int(len(X_test)),
            "holdout_benign_count": int((y_test == 0).sum()),
            "holdout_malicious_count": int((y_test == 1).sum()),
            "zero_sha256_overlap_verified": True,
        },
        "feature_count": len(PE_FEATURE_COLUMNS),
        "feature_columns": list(PE_FEATURE_COLUMNS),
        "tuned_thresholds": thresholds,
        "validation_metrics": val_metrics,
        "holdout_test_metrics": holdout_metrics_suspicious,
        "holdout_high_risk_metrics": holdout_metrics_high,
        "top_feature_importances": feature_importances,
        "evaluation_note": (
            "Benchmark metrics reflect offline evaluation on EMBER 2018 temporal holdout PE features "
            "and do not guarantee 100% live detection of novel or non-PE threats."
        ),
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train and calibrate EMBER 2018 PE Random Forest classifier."
    )
    parser.add_argument("--ember-dir", type=Path, default=DEFAULT_EMBER_DIR)
    parser.add_argument("--train-samples", type=int, default=60000)
    parser.add_argument("--test-samples", type=int, default=20000)
    args = parser.parse_args()

    meta = train_ember_pe_pipeline(
        ember_dir=args.ember_dir,
        train_samples=args.train_samples,
        test_samples=args.test_samples,
    )
    print("\nTuned Thresholds:", json.dumps(meta["tuned_thresholds"], indent=2))
    print("\nValidation Metrics:", json.dumps(meta["validation_metrics"], indent=2))
    print("\nIndependent Holdout Test Metrics:", json.dumps(meta["holdout_test_metrics"], indent=2))
    print("\nHoldout High-Risk Threshold Metrics:", json.dumps(meta["holdout_high_risk_metrics"], indent=2))


if __name__ == "__main__":
    main()
