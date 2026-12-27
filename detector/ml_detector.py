
import joblib
import pandas as pd

from pathlib import Path
from detector.url_features import extract_features

BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "phishing_model.pkl"

saved_data = joblib.load(MODEL_PATH)

model = saved_data["model"]
feature_names = saved_data["feature_names"]


def predict_url(url):
    features = extract_features(url)

    input_data = pd.DataFrame(
        [[features[name] for name in feature_names]],
        columns=feature_names
    )

    prediction = int(model.predict(input_data)[0])
    probabilities = model.predict_proba(input_data)[0]

    phishing_probability = float(
        probabilities[list(model.classes_).index(1)]
    )

    return {
        "prediction": (
            "Potential Phishing" if prediction == 1
            else "Model predicts Legitimate"
        ),
        "risk_score": round(phishing_probability * 100, 2),
        "risk_level": (
            "High" if phishing_probability >= 0.70
            else "Medium" if phishing_probability >= 0.40
            else "Low"
        )
    }
