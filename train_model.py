import pandas as pd
import re
import joblib
from urllib.parse import urlparse
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score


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


def main():
    data = pd.read_csv("data/urls.csv")

    data["label"] = data["label"].str.lower().str.strip()
    data["target"] = data["label"].map({"legitimate": 0, "phishing": 1})

    feature_rows = data["url"].apply(extract_features)
    X = pd.DataFrame(feature_rows.tolist())
    y = data["target"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42
    )

    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)

    print(f"Accuracy: {acc:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["legitimate", "phishing"]))

    joblib.dump(model, "phishing_model.joblib")

    print("\nAdvanced model trained and saved successfully.")


if __name__ == "__main__":
    main()