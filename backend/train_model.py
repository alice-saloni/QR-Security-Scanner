"""
ML Model Training Script

Trains a RandomForest classifier for malicious URL detection using
the dataset CSVs. Run this script to produce the saved model file.

Usage:
    cd backend
    python train_model.py
"""

import csv
import os
import sys

# Add parent directory to path so we can import app modules
sys.path.insert(0, os.path.dirname(__file__))

from app.api.ml_model import train_model, extract_features, FEATURE_NAMES


def load_urls_from_csv(filepath: str) -> list:
    """Load URLs and labels from a CSV file."""
    urls = []
    labels = []
    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            urls.append(row["url"])
            labels.append(int(row["label"]))
    return urls, labels


def main():
    dataset_dir = os.path.join(os.path.dirname(__file__), "..", "dataset")

    benign_file = os.path.join(dataset_dir, "benign_urls.csv")
    malicious_file = os.path.join(dataset_dir, "malicious_urls.csv")

    if not os.path.exists(benign_file):
        print(f"Error: {benign_file} not found")
        sys.exit(1)
    if not os.path.exists(malicious_file):
        print(f"Error: {malicious_file} not found")
        sys.exit(1)

    print("Loading datasets...")
    benign_urls, benign_labels = load_urls_from_csv(benign_file)
    malicious_urls, malicious_labels = load_urls_from_csv(malicious_file)

    all_urls = benign_urls + malicious_urls
    all_labels = benign_labels + malicious_labels

    print(f"  Benign URLs: {len(benign_urls)}")
    print(f"  Malicious URLs: {len(malicious_urls)}")
    print(f"  Total: {len(all_urls)}")
    print()

    print("Training model...")
    result = train_model(all_urls, all_labels, save=True)

    print(f"  Accuracy: {result['accuracy']:.4f}")
    print(f"  Model saved to: {result['model_path']}")
    print()

    # Print classification report
    report = result["classification_report"]
    print("Classification Report:")
    print(f"  {'Class':<12} {'Precision':>10} {'Recall':>10} {'F1-Score':>10} {'Support':>10}")
    print(f"  {'-'*52}")
    for label in ["0", "1"]:
        if label in report:
            r = report[label]
            name = "benign" if label == "0" else "malicious"
            print(f"  {name:<12} {r['precision']:>10.4f} {r['recall']:>10.4f} {r['f1-score']:>10.4f} {r['support']:>10.0f}")
    print()
    print("Training complete!")


if __name__ == "__main__":
    main()
