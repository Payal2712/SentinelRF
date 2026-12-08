"""Generate a safe, reproducible synthetic static-feature dataset.

Also provides a flexible tabular CSV loader so public feature datasets
(numeric CSVs without live malware binaries) can be plugged in later.

Educational Prototype Notice:
This dataset simulates static file metrics for academic demonstration only.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

import numpy as np
import pandas as pd

from ml.scripts.feature_extractor import FEATURE_COLUMNS

DEFAULT_OUTPUT_PATH = (
    Path(__file__).resolve().parents[1] / "datasets" / "raw" / "synthetic_features.csv"
)


def _generate_benign_samples(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """Create synthetic feature rows resembling benign documents, scripts, and archives."""
    half = count // 2
    other = count - half

    # Subgroup A: Plain text, source code, JSON, Markdown, logs
    text_rows = {
        "file_size_bytes": rng.integers(256, 250_000, size=half),
        "shannon_entropy": np.clip(rng.normal(4.35, 0.55, size=half), 1.5, 5.8),
        "printable_ascii_ratio": np.clip(rng.normal(0.95, 0.04, size=half), 0.78, 1.0),
        "null_byte_ratio": np.clip(rng.exponential(0.002, size=half), 0.0, 0.02),
        "high_byte_ratio": np.clip(rng.exponential(0.015, size=half), 0.0, 0.12),
        "unique_byte_count": rng.integers(38, 110, size=half),
        "header_mismatch": np.zeros(half, dtype=int),
        "suspicious_string_count": rng.choice([0, 0, 0, 0, 1], size=half),
        "label": np.zeros(half, dtype=int),
    }

    # Subgroup B: Normal structured binaries/images/PDFs (higher entropy, low/no mismatch)
    media_rows = {
        "file_size_bytes": rng.integers(5_000, 3_500_000, size=other),
        "shannon_entropy": np.clip(rng.normal(6.35, 0.65, size=other), 4.2, 7.55),
        "printable_ascii_ratio": np.clip(rng.normal(0.38, 0.14, size=other), 0.10, 0.72),
        "null_byte_ratio": np.clip(rng.beta(1.5, 25.0, size=other), 0.0, 0.20),
        "high_byte_ratio": np.clip(rng.normal(0.42, 0.12, size=other), 0.10, 0.72),
        "unique_byte_count": rng.integers(140, 256, size=other),
        "header_mismatch": np.zeros(other, dtype=int),
        "suspicious_string_count": rng.choice([0, 0, 0, 1, 2], size=other),
        "label": np.zeros(other, dtype=int),
    }

    return pd.concat([pd.DataFrame(text_rows), pd.DataFrame(media_rows)], ignore_index=True)


def _generate_suspicious_samples(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """Create synthetic feature rows resembling packed, disguised, or obfuscated files."""
    half = count // 2
    other = count - half

    # Subgroup A: High-entropy packed/encrypted payloads or disguised headers
    packed_rows = {
        "file_size_bytes": rng.integers(1_024, 1_500_000, size=half),
        "shannon_entropy": np.clip(rng.normal(7.65, 0.25, size=half), 6.85, 7.99),
        "printable_ascii_ratio": np.clip(rng.normal(0.18, 0.08, size=half), 0.02, 0.42),
        "null_byte_ratio": np.clip(rng.exponential(0.015, size=half), 0.0, 0.12),
        "high_byte_ratio": np.clip(rng.normal(0.56, 0.09, size=half), 0.35, 0.85),
        "unique_byte_count": rng.integers(235, 257, size=half),
        "header_mismatch": rng.choice([0, 1], size=half, p=[0.45, 0.55]),
        "suspicious_string_count": rng.integers(1, 8, size=half),
        "label": np.ones(half, dtype=int),
    }

    # Subgroup B: Obfuscated scripts / droppers (printable text with multiple static indicators)
    script_rows = {
        "file_size_bytes": rng.integers(300, 120_000, size=other),
        "shannon_entropy": np.clip(rng.normal(6.10, 0.55, size=other), 4.9, 7.5),
        "printable_ascii_ratio": np.clip(rng.normal(0.76, 0.14, size=other), 0.35, 0.99),
        "null_byte_ratio": np.clip(rng.exponential(0.008, size=other), 0.0, 0.08),
        "high_byte_ratio": np.clip(rng.normal(0.16, 0.10, size=other), 0.0, 0.48),
        "unique_byte_count": rng.integers(75, 230, size=other),
        "header_mismatch": rng.choice([0, 1], size=other, p=[0.60, 0.40]),
        "suspicious_string_count": rng.integers(3, 14, size=other),
        "label": np.ones(other, dtype=int),
    }

    return pd.concat([pd.DataFrame(packed_rows), pd.DataFrame(script_rows)], ignore_index=True)


def generate_synthetic_dataset(
    n_samples: int = 2000,
    seed: int = 42,
    output_path: Path | None = None,
) -> pd.DataFrame:
    """Generate a balanced synthetic dataset and optionally save it to CSV."""
    if n_samples < 20:
        raise ValueError("n_samples must be at least 20.")

    rng = np.random.default_rng(seed)
    benign_count = n_samples // 2
    suspicious_count = n_samples - benign_count

    df = pd.concat(
        [
            _generate_benign_samples(rng, benign_count),
            _generate_suspicious_samples(rng, suspicious_count),
        ],
        ignore_index=True,
    )

    # Shuffle rows deterministically and round float ratios cleanly.
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    for col in ("shannon_entropy", "printable_ascii_ratio", "null_byte_ratio", "high_byte_ratio"):
        df[col] = df[col].round(6)

    ordered_cols = [*FEATURE_COLUMNS, "label"]
    df = df[ordered_cols]

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(output_path, index=False)

    return df


def load_tabular_dataset(
    csv_path: str | Path,
    feature_columns: Sequence[str] = FEATURE_COLUMNS,
    label_column: str = "label",
) -> tuple[pd.DataFrame, pd.Series]:
    """Load and validate any tabular CSV dataset (synthetic or future public CSV).

    Raises:
        FileNotFoundError: If csv_path does not exist.
        ValueError: If required columns or valid binary labels are missing.
    """
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset CSV not found: {path}")

    df = pd.read_csv(path)
    required = list(feature_columns) + [label_column]
    missing = [col for col in required if col not in df.columns]
    if missing:
        raise ValueError(f"Dataset is missing required columns: {missing}")

    clean_df = df[required].dropna()
    if clean_df.empty:
        raise ValueError("Dataset has no valid rows after dropping missing values.")

    unique_labels = set(clean_df[label_column].astype(int).unique())
    if not unique_labels.issubset({0, 1}):
        raise ValueError(f"Label column must contain only 0 and 1, found: {unique_labels}")

    X = clean_df[list(feature_columns)].astype(float)
    y = clean_df[label_column].astype(int)
    return X, y


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a safe synthetic static-feature dataset for educational ML training."
    )
    parser.add_argument("--samples", type=int, default=2000, help="Total synthetic rows to generate.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility.")
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Destination CSV path.",
    )
    args = parser.parse_args()

    df = generate_synthetic_dataset(
        n_samples=args.samples,
        seed=args.seed,
        output_path=args.output,
    )
    print(f"Generated {len(df)} synthetic rows -> {args.output}")
    print("Label distribution:", df["label"].value_counts().to_dict())


if __name__ == "__main__":
    main()
