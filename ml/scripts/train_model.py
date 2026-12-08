"""Train and evaluate the Random Forest classifier on static tabular features.

Educational Prototype Notice:
This model is an educational prototype for demonstrating AI-assisted static file
triage. It is NOT a production-grade antivirus engine.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from ml.scripts.feature_extractor import FEATURE_COLUMNS
from ml.scripts.generate_dataset import (
    DEFAULT_OUTPUT_PATH as DEFAULT_DATASET_PATH,
    generate_synthetic_dataset,
    load_tabular_dataset,
)

ML_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PROCESSED_DIR = ML_ROOT / "datasets" / "processed"
DEFAULT_MODEL_PATH = ML_ROOT / "models" / "random_forest_model.joblib"
DEFAULT_METADATA_PATH = ML_ROOT / "models" / "model_metadata.json"

PROTOTYPE_DISCLAIMER = (
    "Educational prototype only (Random Forest trained on static tabular features). "
    "Not a production-grade antivirus engine."
)


def train_and_evaluate(
    dataset_path: Path = DEFAULT_DATASET_PATH,
    model_path: Path = DEFAULT_MODEL_PATH,
    metadata_path: Path = DEFAULT_METADATA_PATH,
    processed_dir: Path = DEFAULT_PROCESSED_DIR,
    test_size: float = 0.2,
    random_state: int = 42,
    auto_generate_if_missing: bool = True,
) -> Dict[str, Any]:
    """Train RandomForestClassifier, evaluate on test split, and persist artifacts."""
    if not dataset_path.is_file():
        if not auto_generate_if_missing:
            raise FileNotFoundError(f"Dataset not found: {dataset_path}")
        generate_synthetic_dataset(output_path=dataset_path, seed=random_state)

    X, y = load_tabular_dataset(dataset_path, feature_columns=FEATURE_COLUMNS, label_column="label")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    # Save processed splits for transparency and reproducible evaluation.
    processed_dir.mkdir(parents=True, exist_ok=True)
    train_df = X_train.copy()
    train_df["label"] = y_train.values
    test_df = X_test.copy()
    test_df["label"] = y_test.values
    train_df.to_csv(processed_dir / "train.csv", index=False)
    test_df.to_csv(processed_dir / "test.csv", index=False)

    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=12,
        min_samples_split=4,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
    }

    feature_importances = {
        name: round(float(importance), 4)
        for name, importance in sorted(
            zip(FEATURE_COLUMNS, model.feature_importances_),
            key=lambda item: item[1],
            reverse=True,
        )
    }

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)

    metadata: Dict[str, Any] = {
        "model_type": "RandomForestClassifier",
        "prototype_disclaimer": PROTOTYPE_DISCLAIMER,
        "dataset_source": str(dataset_path.name),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "feature_columns": list(FEATURE_COLUMNS),
        "metrics": metrics,
        "feature_importances": feature_importances,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train the educational Random Forest malware detection prototype."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=DEFAULT_DATASET_PATH,
        help="Path to tabular feature CSV (defaults to synthetic_features.csv).",
    )
    parser.add_argument("--model-out", type=Path, default=DEFAULT_MODEL_PATH)
    parser.add_argument("--meta-out", type=Path, default=DEFAULT_METADATA_PATH)
    args = parser.parse_args()

    metadata = train_and_evaluate(
        dataset_path=args.dataset,
        model_path=args.model_out,
        metadata_path=args.meta_out,
    )
    print("Training complete:", json.dumps(metadata["metrics"], indent=2))
    print("Feature importances:", json.dumps(metadata["feature_importances"], indent=2))


if __name__ == "__main__":
    main()
