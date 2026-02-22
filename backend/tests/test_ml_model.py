"""Tests for the ML model module."""

from app.api.ml_model import extract_features, train_model, predict_url, FEATURE_NAMES


def test_extract_features_length():
    features = extract_features("https://www.google.com")
    assert len(features) == len(FEATURE_NAMES)


def test_extract_features_https():
    features = extract_features("https://example.com")
    # has_https is feature index 8
    assert features[8] == 1.0


def test_extract_features_http():
    features = extract_features("http://example.com")
    assert features[8] == 0.0


def test_extract_features_ip():
    features = extract_features("http://192.168.1.1/path")
    # has_ip_address is index 12
    assert features[12] == 1.0


def test_extract_features_suspicious_tld():
    features = extract_features("http://evil.tk/phish")
    # suspicious_tld is index 11
    assert features[11] == 1.0


def test_train_and_predict():
    urls = [
        "https://www.google.com",
        "https://www.github.com",
        "https://docs.python.org/3",
        "https://www.amazon.com",
        "https://www.microsoft.com",
        "http://evil-phishing.tk/login",
        "http://192.168.1.1/shell.php",
        "http://fake-paypal.ml/verify",
        "http://malware-download.ga/install",
        "http://scam-site.xyz/claim",
    ]
    labels = [0, 0, 0, 0, 0, 1, 1, 1, 1, 1]

    result = train_model(urls, labels, save=False)
    assert "accuracy" in result
    assert result["accuracy"] >= 0.0

    prediction = predict_url("https://www.google.com")
    assert prediction["prediction"] is not None
    assert prediction["label"] in ("benign", "malicious")


def test_predict_without_model():
    import app.api.ml_model as ml_mod
    # Temporarily clear cached model
    original = ml_mod._model
    ml_mod._model = None
    original_path = ml_mod.MODEL_PATH
    ml_mod.MODEL_PATH = "/nonexistent/path/model.pkl"

    result = predict_url("https://example.com")
    assert result["label"] == "model_not_available"

    # Restore
    ml_mod._model = original
    ml_mod.MODEL_PATH = original_path
