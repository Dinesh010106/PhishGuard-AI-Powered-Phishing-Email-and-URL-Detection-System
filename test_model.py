
import joblib
import pandas as pd

from pathlib import Path
from detector.url_features import extract_features

# Load saved model
BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "phishing_model.pkl"

saved_data = joblib.load(MODEL_PATH)

model = saved_data["model"]
feature_names = saved_data["feature_names"]

print("\n================================")
print("       PHISHGUARD ML TEST")
print("================================")

while True:
    url = input("\nEnter URL (or type exit): ").strip()

    if url.lower() == "exit":
        print("Exiting PhishGuard ML Test.")
        break

    if not url:
        print("Please enter a URL.")
        continue

    try:
        features = extract_features(url)

        # Keep the same feature order used during training
        input_data = pd.DataFrame(
            [[features[name] for name in feature_names]],
            columns=feature_names
        )

        prediction = int(model.predict(input_data)[0])
        probabilities = model.predict_proba(input_data)[0]

        phishing_probability = probabilities[
            list(model.classes_).index(1)
        ]

        print("\n---------- RESULT ----------")

        if prediction == 1:
            print("Prediction: Potential Phishing")
        else:
            print("Prediction: Model predicts Legitimate")

        print(
            "Phishing probability:",
            f"{phishing_probability * 100:.2f}%"
        )

        print("----------------------------")

    except Exception as error:
        print("Prediction error:", error)
