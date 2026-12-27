
from flask import Flask, render_template, request, jsonify

from detector.url_detector import analyze_url
from detector.ml_detector import predict_url
from detector.legitimacy_checker import analyze_website_url
from detector.email_detector import analyze_email
from database.db import (
    initialize_database,
    save_scan,
    get_recent_scans,
    get_statistics,
    get_analytics
)

app = Flask(__name__)

initialize_database()


@app.route("/")
def dashboard():
    return render_template("index.html")


# Combined URL and ML analysis
@app.route("/api/analyze", methods=["POST"])
def analyze():

    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    if not isinstance(url, str) or not url.strip():
        return jsonify({
            "success": False,
            "message": "Please enter a URL."
        }), 400

    url = url.strip()

    # Step 1: Validate URL
    validation = analyze_url(url)

    if validation["status"] == "Invalid URL":
        return jsonify({
            "success": False,
            "message": validation["reasons"][0]
        }), 400

    # Step 2: Website legitimacy analysis
    legitimacy_result = analyze_website_url(url)

    if legitimacy_result["assessment"] == "Unable to Verify":
        return jsonify({
            "success": False,
            "message": "Unable to verify this URL."
        }), 400

    # Step 3: ML prediction
    try:
        ml_result = predict_url(url)

    except Exception:
        app.logger.exception("ML prediction failed")
        return jsonify({
            "success": False,
            "message": "Unable to analyze URL using the ML model."
        }), 500

    # Step 4: Combine rule-based and ML results
    final_result = {
        "url": url,

        # Rule-based assessment
        "status": legitimacy_result["assessment"],
        "assessment": legitimacy_result["assessment"],
        "risk_score": legitimacy_result["risk_score"],

        "risk_level": (
            "High" if legitimacy_result["risk_score"] >= 60
            else "Medium" if legitimacy_result["risk_score"] >= 25
            else "Low"
        ),

        "reasons": legitimacy_result["reasons"],
        "features": legitimacy_result["features"],

        # Machine Learning assessment
        "ml_prediction": ml_result["prediction"],
        "ml_risk_score": ml_result["risk_score"],
        "ml_risk_level": ml_result["risk_level"]
    }

    # Step 5: Save scan history
    try:
        save_scan(final_result)

    except Exception:
        app.logger.exception("Failed to save scan history")
        return jsonify({
            "success": False,
            "message": "Analysis completed, but saving scan history failed."
        }), 500

    return jsonify({
        "success": True,
        "result": final_result
    })


# Scan history
@app.route("/api/history")
def history():

    return jsonify({
        "success": True,
        "history": get_recent_scans()
    })


# Dashboard statistics
@app.route("/api/statistics")
def statistics():

    return jsonify({
        "success": True,
        "statistics": get_statistics()
    })


# Dashboard analytics
@app.route("/api/analytics")
def analytics():

    return jsonify({
        "success": True,
        "analytics": get_analytics()
    })


# Standalone ML analysis
@app.route("/api/ml-analyze", methods=["POST"])
def ml_analyze():

    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    if not isinstance(url, str) or not url.strip():
        return jsonify({
            "success": False,
            "message": "Please enter a URL."
        }), 400

    url = url.strip()

    validation = analyze_url(url)

    if validation["status"] == "Invalid URL":
        return jsonify({
            "success": False,
            "message": validation["reasons"][0]
        }), 400

    try:
        result = predict_url(url)

        return jsonify({
            "success": True,
            "result": result
        })

    except Exception:
        app.logger.exception("ML prediction failed")

        return jsonify({
            "success": False,
            "message": "Unable to analyze URL using the ML model."
        }), 500
# Email phishing analysis
@app.route("/api/analyze-email", methods=["POST"])
def analyze_email_route():

    data = request.get_json(silent=True) or {}

    sender = data.get("sender", "")
    subject = data.get("subject", "")
    body = data.get("body", "")

    # Validate input types
    if not all(isinstance(value, str) for value in [sender, subject, body]):
        return jsonify({
            "success": False,
            "message": "Invalid email data."
        }), 400

    # Require all three fields
    if not sender.strip() or not subject.strip() or not body.strip():
        return jsonify({
            "success": False,
            "message": "Please enter sender, subject and email content."
        }), 400

    # Analyze email
    try:
        result = analyze_email(sender, subject, body)

        return jsonify({
            "success": True,
            "result": result
        })

    except Exception:
        app.logger.exception("Email analysis failed")

        return jsonify({
            "success": False,
            "message": "Unable to analyze this email."
        }), 500

if __name__ == "__main__":
    app.run(debug=True)
