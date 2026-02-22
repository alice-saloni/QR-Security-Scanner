# QR Code Security Analysis System

A cybersecurity project that scans QR codes, analyses their hidden content, detects malicious behavior, and generates a security rating to determine how safe the QR code is to use.

---

## Overview

QR codes can hide unsafe URLs, phishing pages, or malicious downloads. Since users cannot verify the content visually, attackers often misuse QR codes ("Quishing"). This project solves that problem by creating a system that:

- Decodes QR content from images, webcam, or pasted text
- Analyses URLs, files, text, and WiFi credentials
- Detects security issues using heuristics, rules, and reputation checks
- Identifies potential malware indicators via ML classification
- Generates a clear, human-readable security report
- Provides a Security Rating (0-100) showing how safe the QR code is

---

## Key Features

- QR code scanning (webcam, file upload, or text paste)
- URL reputation checks (domain age, redirects, blocklist)
- Malware indication detection
- Content-type classification (URL, Wi-Fi, email, phone, text, file link)
- Heuristic-based threat analysis (suspicious TLDs, entropy, phishing keywords)
- ML-based malicious URL classification (RandomForest)
- Security Score (0-100) with verdict
- Detailed risk report with component breakdown
- Scan history with SQLite persistence
- User-friendly React frontend

---

## Project Structure

```
qr-security/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── scan.py            # Main QR analysis endpoints
│   │   │   ├── report.py          # Report storage & retrieval
│   │   │   └── ml_model.py        # ML training, loading, prediction
│   │   ├── core/
│   │   │   ├── decoder.py         # QR decoding (pyzbar)
│   │   │   ├── url_analyzer.py    # URL deep analysis
│   │   │   ├── heuristics.py      # Threat detection heuristics
│   │   │   ├── reputation.py      # Blocklist lookups
│   │   │   ├── content_parser.py  # Payload classification
│   │   │   └── scoring_engine.py  # Security score computation
│   │   ├── models/                # Saved ML models (.pkl)
│   │   └── main.py                # FastAPI app entry point
│   ├── tests/                     # pytest test suite
│   ├── train_model.py             # ML training script
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── WebcamScanner.js   # Live webcam QR scanning
│   │   │   ├── FileUploader.js    # Image file upload + decode
│   │   │   └── SecurityReport.js  # Score & report display
│   │   ├── pages/
│   │   │   ├── ScanPage.js        # Main scan interface
│   │   │   └── ReportsPage.js     # Scan history list
│   │   ├── services/
│   │   │   └── api.js             # Backend API client
│   │   └── utils/
│   │       └── qrDecode.js        # Client-side jsQR wrapper
│   ├── public/
│   ├── package.json
│   └── Dockerfile
├── dataset/
│   ├── benign_urls.csv            # 50 benign URL samples
│   ├── malicious_urls.csv         # 50 malicious URL samples
│   └── features.csv               # Extracted feature examples
├── docs/
│   ├── architecture.txt           # ASCII architecture diagram
│   ├── flowchart.txt              # ASCII analysis flowchart
│   └── report_samples/
│       ├── sample_safe.json       # Example SAFE report
│       └── sample_dangerous.json  # Example DANGEROUS report
├── docker-compose.yml
├── .gitignore
└── README.md
```

---

## Installation

### Prerequisites

- Python 3.10+
- Node.js 18+
- `libzbar0` system library (for pyzbar QR decoding)

On Ubuntu/Debian:
```bash
sudo apt-get install libzbar0
```

On macOS:
```bash
brew install zbar
```

On Windows: pyzbar bundles the required DLLs automatically.

### Backend Setup

```bash
cd backend
python -m venv venv
source venv/bin/activate        # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### Train the ML Model

```bash
cd backend
python train_model.py
```

This reads `dataset/benign_urls.csv` and `dataset/malicious_urls.csv`, trains a RandomForest classifier, and saves the model to `backend/app/models/url_classifier.pkl`.

### Start the Backend

```bash
cd backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

The API will be available at `http://localhost:8000`. Interactive docs at `http://localhost:8000/docs`.

### Frontend Setup

```bash
cd frontend
npm install
npm start
```

The frontend will be available at `http://localhost:3000`.

### Docker (Alternative)

```bash
docker-compose up --build
```

This starts both the backend (port 8000) and frontend (port 3000).

---

## Usage

### Web Interface

1. Open `http://localhost:3000` in your browser
2. Choose an input method:
   - **Paste Text**: Type or paste a URL/QR payload directly
   - **Upload Image**: Upload a PNG/JPEG image containing a QR code
   - **Webcam**: Point your camera at a QR code for live scanning
3. View the security report with score, verdict, and detailed breakdown

### Scan History

Navigate to the **Reports** tab to see all past scan results stored in the database.

---

## API Documentation

### Health Check

```bash
curl http://localhost:8000/
```

Response:
```json
{"status": "ok", "service": "QR Security Scanner API", "version": "1.0.0"}
```

### Scan Text Payload

```bash
curl -X POST http://localhost:8000/api/scan/text \
  -F "payload=https://www.google.com"
```

### Scan QR Image

```bash
curl -X POST http://localhost:8000/api/scan/image \
  -F "file=@qr_code.png"
```

### List Reports

```bash
curl http://localhost:8000/api/reports?limit=10&offset=0
```

### Get Single Report

```bash
curl http://localhost:8000/api/reports/1
```

### Example Response (Scan Text)

```json
{
  "payload": "https://www.google.com",
  "content_type": "url",
  "metadata": {"url": "https://www.google.com"},
  "url_analysis": {
    "hostname": "www.google.com",
    "scheme": "https",
    "ssl": {"is_valid": true, "days_remaining": 180},
    "whois": {"domain_age_days": 9950}
  },
  "reputation": {
    "reputation_score": 0,
    "is_malicious": false
  },
  "heuristics": {
    "suspicious_tld": false,
    "heuristic_score": 0
  },
  "ml_prediction": {
    "prediction": 0,
    "probability": 0.02,
    "label": "benign"
  },
  "score": {
    "final_score": 0.4,
    "verdict": "SAFE",
    "breakdown": {
      "reputation_score": 0.0,
      "heuristic_score": 0.0,
      "url_analysis_score": 0.0,
      "ml_score": 2.0
    }
  }
}
```

---

## ML Training

### Feature Extraction

The ML classifier uses 14 features extracted from URL structure:

| Feature | Description |
|---------|-------------|
| `url_length` | Total URL length |
| `hostname_length` | Hostname character count |
| `path_length` | URL path character count |
| `num_dots` | Dots in hostname |
| `num_hyphens` | Hyphens in URL |
| `num_at_signs` | @ symbols in URL |
| `num_digits_in_host` | Digit count in hostname |
| `num_params` | Query parameter count |
| `has_https` | 1 if HTTPS, 0 if HTTP |
| `path_depth` | Slash-separated path depth |
| `entropy` | Shannon entropy of URL |
| `suspicious_tld` | 1 if TLD is commonly abused |
| `has_ip_address` | 1 if hostname is an IP |
| `num_special_chars` | Special character count |

### Training Script

```bash
cd backend
python train_model.py
```

Output:
```
Loading datasets...
  Benign URLs: 50
  Malicious URLs: 50
  Total: 100

Training model...
  Accuracy: 0.9500
  Model saved to: app/models/url_classifier.pkl
```

### Custom Datasets

Add more URLs to `dataset/benign_urls.csv` and `dataset/malicious_urls.csv` (CSV format: `url,label` where label is 0=benign, 1=malicious), then re-run training.

---

## Scoring Logic

The final Security Score (0-100) is a weighted combination of four components:

| Component | Weight | Source |
|-----------|--------|--------|
| Reputation | 30% | Blocklist lookups (Google Safe Browsing, VirusTotal, local) |
| Heuristics | 30% | Pattern-based threat detection |
| URL Analysis | 20% | SSL validity, redirects, domain age, HTTPS |
| ML Prediction | 20% | RandomForest classifier probability |

### Verdicts

| Score Range | Verdict |
|-------------|---------|
| 0-30 | SAFE |
| 31-60 | CAUTION |
| 61-85 | SUSPICIOUS |
| 86-100 | DANGEROUS |

---

## Environment Variables (Optional)

| Variable | Description |
|----------|-------------|
| `GOOGLE_SAFE_BROWSING_API_KEY` | Enable Google Safe Browsing lookups |
| `VIRUSTOTAL_API_KEY` | Enable VirusTotal URL scanning |
| `QR_SCANNER_DB` | SQLite database path (default: `qr_scanner.db`) |
| `ML_MODEL_PATH` | Path to trained ML model file |
| `REACT_APP_API_URL` | Backend URL for frontend (default: `http://localhost:8000`) |

---

## Running Tests

```bash
cd backend
pytest tests/ -v
```

---

## System Architecture

See [docs/architecture.txt](docs/architecture.txt) for the full ASCII architecture diagram.

```
Frontend (React) --> FastAPI Backend --> SQLite DB
                         |
         +---------------+---------------+
         |               |               |
     QR Decoder    URL Analyzer    ML Classifier
         |               |               |
    Content Parser  Reputation    Heuristics
         |               |               |
         +--------> Scoring Engine <------+
                         |
                   Security Report
```

---

## Future Enhancements

- Real-time scanning mobile app (React Native)
- Advanced sandbox execution for suspicious URLs
- Browser extension for inline QR scanning
- Offline QR safety model (TensorFlow Lite)
- Blockchain-based QR authenticity verification
- Integration with more threat intelligence feeds
- PDF report generation
- Multi-language support

Quick Start

# Backend
cd backend && pip install -r requirements.txt
python train_model.py
uvicorn app.main:app --reload

# Frontend (separate terminal)
cd frontend && npm install && npm start