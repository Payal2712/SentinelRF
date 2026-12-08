# Machine Learning Module (Phase 2)

> [!IMPORTANT]
> **Educational Prototype Disclaimer:**
> This Random Forest model is an **educational prototype** built for a college major project. It is **not** a production-grade antivirus engine and should not be relied upon to protect real systems against real-world malware. All training and testing use harmless synthetic data and safe static byte analysis—never real malware samples.

---

## How Phase 2 Works (In Simple Language)

1. **Static Feature Extraction (`scripts/feature_extractor.py`):**
   Reads a file purely as raw bytes (`"rb"`) without ever executing it, and calculates 8 numerical measurements (file size, byte randomness/entropy, printable text ratio, null/high byte ratios, unique byte count, extension-vs-header mismatch, and static keyword count).
2. **Safe Dataset Generation (`scripts/generate_dataset.py`):**
   Creates a safe synthetic CSV dataset (`datasets/raw/synthetic_features.csv`) representing realistic benign and suspicious static file profiles. It also includes a flexible `load_tabular_dataset()` helper so you can plug in public tabular feature CSVs later.
3. **Random Forest Training (`scripts/train_model.py`):**
   Splits the dataset into training (80%) and testing (20%) sets, trains a `RandomForestClassifier`, evaluates accuracy/precision/recall/F1/ROC-AUC, and saves:
   - `models/random_forest_model.joblib`
   - `models/model_metadata.json`
4. **Prediction & Risk Mapping (`scripts/predict.py`):**
   Loads the saved model and converts a file's static features into a probability score, risk level (`Low`, `Medium`, `High`, `Critical`), and verdict (`Benign`, `Suspicious`, `Malicious`).

---

## Commands (Once Python & Dependencies Are Installed)

```bash
# 1. Install ML dependencies
pip install -r ml/requirements.txt

# 2. Generate safe synthetic dataset
python -m ml.scripts.generate_dataset

# 3. Train and evaluate the Random Forest model
python -m ml.scripts.train_model

# (Optional) Train on a future public tabular feature CSV:
# python -m ml.scripts.train_model --dataset ml/datasets/raw/your_public_features.csv

# 4. Run unit tests
pytest ml/tests/test_ml_pipeline.py -v
```
