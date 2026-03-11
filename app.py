from flask import Flask, request, render_template
import joblib
import pandas as pd
import re
from urllib.parse import urlparse

app = Flask(__name__)

model = joblib.load("phishing_model.joblib")

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "bank",
    "confirm", "password", "signin", "payment", "suspended",
    "billing", "security", "alert", "gift", "winner", "free"
]


def extract_features(url):
    url = str(url).lower()

    parsed = urlparse(url)
    hostname = parsed.netloc
    path = parsed.path

    features = {}

    features["url_length"] = len(url)
    features["hostname_length"] = len(hostname)
    features["path_length"] = len(path)
    features["num_dots"] = url.count(".")
    features["num_hyphens"] = url.count("-")
    features["num_underscores"] = url.count("_")
    features["num_slashes"] = url.count("/")
    features["num_questionmarks"] = url.count("?")
    features["num_equals"] = url.count("=")
    features["num_at"] = url.count("@")
    features["num_digits"] = sum(c.isdigit() for c in url)
    features["uses_https"] = 1 if url.startswith("https") else 0
    features["has_ip_address"] = 1 if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", url) else 0
    features["contains_suspicious_word"] = 1 if any(word in url for word in SUSPICIOUS_WORDS) else 0

    for word in SUSPICIOUS_WORDS:
        features[f"word_{word}"] = 1 if word in url else 0

    return features


def explain_url(url):
    url_lower = url.lower()
    reasons = []

    if len(url) > 60:
        reasons.append("URL is unusually long")

    if url.count("-") >= 2:
        reasons.append("URL contains multiple hyphens")

    if "@" in url:
        reasons.append("URL contains @ symbol")

    if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", url):
        reasons.append("URL uses an IP address")

    if not url_lower.startswith("https"):
        reasons.append("URL does not use HTTPS")

    found_words = [word for word in SUSPICIOUS_WORDS if word in url_lower]
    if found_words:
        reasons.append("Suspicious keywords found: " + ", ".join(found_words))

    if url.count(".") >= 4:
        reasons.append("URL has many dots / subdomains")

    if sum(c.isdigit() for c in url) >= 5:
        reasons.append("URL contains many numbers")

    if not reasons:
        reasons.append("No strong suspicious signs detected")

    return reasons


@app.route("/", methods=["GET", "POST"])
def home():
    result = None

    if request.method == "POST":
        entered_url = request.form["url"].strip()

        feature_dict = extract_features(entered_url)
        feature_df = pd.DataFrame([feature_dict])

        prediction = model.predict(feature_df)[0]
        probabilities = model.predict_proba(feature_df)[0]

        phishing_probability = round(float(probabilities[1]) * 100, 2)
        legitimate_probability = round(float(probabilities[0]) * 100, 2)

        if phishing_probability >= 75:
            risk_level = "High"
        elif phishing_probability >= 40:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        result = {
            "url": entered_url,
            "prediction": "Phishing" if prediction == 1 else "Legitimate",
            "phishing_probability": phishing_probability,
            "legitimate_probability": legitimate_probability,
            "risk_level": risk_level,
            "reasons": explain_url(entered_url)
        }

    return render_template("index.html", result=result)


if __name__ == "__main__":
    app.run(debug=True)