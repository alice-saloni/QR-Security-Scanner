"""
ML Model Module

Provides training, saving, loading, and prediction for a malicious URL
classifier using scikit-learn (RandomForest). Features are extracted from
URL structure: length, entropy, number of dots, special character counts,
TLD risk, path depth, etc.
"""

import math
import os
import pickle
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

MODEL_PATH = os.getenv("ML_MODEL_PATH", os.path.join(os.path.dirname(__file__), "..", "models", "url_classifier.pkl"))

# Cached model instance
_model: Optional[RandomForestClassifier] = None

SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "buzz", "icu"}


def extract_features(url: str) -> List[float]:
    """Extract numerical features from a URL for ML prediction.

    Features:
        0: url_length
        1: hostname_length
        2: path_length
        3: num_dots
        4: num_hyphens
        5: num_at_signs
        6: num_digits_in_host
        7: num_params
        8: has_https (1/0)
        9: path_depth
       10: entropy
       11: suspicious_tld (1/0)
       12: has_ip_address (1/0)
       13: num_special_chars

    Args:
        url: The URL string.

    Returns:
        List of float feature values.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    url_length = float(len(url))
    hostname_length = float(len(hostname))
    path_length = float(len(path))
    num_dots = float(hostname.count("."))
    num_hyphens = float(url.count("-"))
    num_at_signs = float(url.count("@"))
    num_digits_in_host = float(sum(c.isdigit() for c in hostname))
    num_params = float(query.count("&") + (1 if query else 0))
    has_https = 1.0 if parsed.scheme == "https" else 0.0
    path_depth = float(path.strip("/").count("/") + 1 if path.strip("/") else 0)

    # Shannon entropy
    if url:
        freq: Dict[str, int] = {}
        for ch in url:
            freq[ch] = freq.get(ch, 0) + 1
        length = len(url)
        entropy = -sum((c / length) * math.log2(c / length) for c in freq.values())
    else:
        entropy = 0.0

    tld = hostname.split(".")[-1] if "." in hostname else ""
    suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0

    has_ip = 1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname) else 0.0

    special_chars = float(sum(1 for c in url if c in "!@#$%^&*()+=[]{}|\\;:'\",<>?"))

    return [
        url_length, hostname_length, path_length, num_dots, num_hyphens,
        num_at_signs, num_digits_in_host, num_params, has_https, path_depth,
        entropy, suspicious_tld, has_ip, special_chars,
    ]


FEATURE_NAMES = [
    "url_length", "hostname_length", "path_length", "num_dots", "num_hyphens",
    "num_at_signs", "num_digits_in_host", "num_params", "has_https", "path_depth",
    "entropy", "suspicious_tld", "has_ip_address", "num_special_chars",
]


def train_model(urls: List[str], labels: List[int], save: bool = True) -> Dict[str, Any]:
    """Train a RandomForest classifier on URL features.

    Args:
        urls: List of URL strings.
        labels: List of labels (0 = benign, 1 = malicious).
        save: Whether to save the model to disk.

    Returns:
        Dict with accuracy, classification_report, and model path.
    """
    X = np.array([extract_features(u) for u in urls])
    y = np.array(labels)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    model = RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42)
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, output_dict=True)

    result = {
        "accuracy": round(acc, 4),
        "classification_report": report,
        "model_path": None,
    }

    if save:
        os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
        with open(MODEL_PATH, "wb") as f:
            pickle.dump(model, f)
        result["model_path"] = MODEL_PATH

    global _model
    _model = model

    return result


def load_model() -> Optional[RandomForestClassifier]:
    """Load the trained model from disk.

    Returns:
        The loaded model, or None if not found.
    """
    global _model
    if _model is not None:
        return _model

    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            _model = pickle.load(f)
        return _model

    return None


def predict_url(url: str) -> Dict[str, Any]:
    """Predict whether a URL is malicious using the trained model.

    Args:
        url: URL to classify.

    Returns:
        Dict with prediction (0/1), probability, and label.
    """
    model = load_model()
    if model is None:
        return {"prediction": None, "probability": None, "label": "model_not_available"}

    features = np.array([extract_features(url)])
    prediction = int(model.predict(features)[0])
    probabilities = model.predict_proba(features)[0]
    malicious_prob = float(probabilities[1]) if len(probabilities) > 1 else 0.0

    return {
        "prediction": prediction,
        "probability": round(malicious_prob, 4),
        "label": "malicious" if prediction == 1 else "benign",
    }
