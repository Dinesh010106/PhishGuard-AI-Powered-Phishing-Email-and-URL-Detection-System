
import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

from detector.url_features import extract_features

# File paths
BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "dataset" / "urls.csv"
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.pkl"

# Load dataset
print("Loading dataset...")

df = pd.read_csv(DATASET_PATH)

# Validate columns
if not {"url", "label"}.issubset(df.columns):
    raise ValueError("Dataset must contain url and label columns.")

df = df.dropna(subset=["url", "label"]).copy()
df["label"] = pd.to_numeric(df["label"], errors="raise").astype(int)

if not set(df["label"].unique()).issubset({0, 1}):
    raise ValueError("Labels must be 0 (legitimate) or 1 (phishing).")

if df["label"].nunique() != 2:
    raise ValueError("Dataset must contain both classes: 0 and 1.")

# Extract features
print("Extracting URL features...")

features = df["url"].apply(extract_features)
X = pd.DataFrame(features.tolist())
y = df["label"]

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Train model
print("Training Random Forest model...")

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

model.fit(X_train, y_train)

# Evaluate model
predictions = model.predict(X_test)

print("\n===== MODEL EVALUATION =====")
print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["Legitimate", "Phishing"],
    zero_division=0
))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save model and feature order
MODEL_DIR.mkdir(exist_ok=True)

joblib.dump(
    {
        "model": model,
        "feature_names": list(X.columns)
    },
    MODEL_PATH
)

print("\nModel saved successfully:", MODEL_PATH)
