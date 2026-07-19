# URL Shield: Malicious URL Detection System 🛡️

Welcome to URL Shield!  
This repository contains the complete end-to-end code for a **real-time malicious URL detection system** powered by **LightGBM**, deployed via a **FastAPI REST API**, and accessible through a **Chrome browser extension**.  
The project detects phishing, malware, defacement, and spam URLs using 25 engineered lexical and structural features — with no reliance on external threat databases at inference time.

#### Created by Sankepalli Sudheer Reddy — Final Year Capstone Project

---

## Table of Contents

- [Repository Structure](#repository-structure)
- [System Architecture](#system-architecture)
- [Installation and Setup](#installation-and-setup)
- [Usage](#usage)
  - [Training the Model](#training-the-model)
  - [Running the API Server](#running-the-api-server)
  - [Loading the Chrome Extension](#loading-the-chrome-extension)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [API Endpoints](#api-endpoints)
- [Dataset](#dataset)
- [Model Performance](#model-performance)
- [Contributing](#contributing)
- [Acknowledgements](#acknowledgements)

---

## Repository Structure

```
url-shield/
│
├── notebook/
│   └── malicious_url_detection_v2.ipynb   # Full training pipeline (Colab-ready)
│
├── api/
│   ├── main.py                            # FastAPI server (4 endpoints)
│   ├── requirements.txt                   # Python dependencies
│   ├── Dockerfile                         # Docker container config
│   ├── malicious_url_model_v2.pkl         # Trained LightGBM model (add after training)
│   └── feature_schema.json               # Feature list + optimal threshold (add after training)
│
├── extension/
│   ├── manifest.json                      # Chrome Extension Manifest V3
│   ├── background.js                      # Service worker — intercepts navigations
│   ├── popup.html                         # Extension popup UI
│   ├── popup.js                           # Popup logic — calls API, renders result
│   └── icons/
│       ├── icon16.png                     # Extension icon (16x16)
│       ├── icon48.png                     # Extension icon (48x48)
│       └── icon128.png                    # Extension icon (128x128)
│
├── .gitignore
└── README.md
```

---

## System Architecture

```
Raw URL String
      │
      ▼
┌─────────────────────┐
│   Feature Extraction │  ← 25 lexical + structural features
│  (urlparse, tldextract) │    (length, entropy, hyphens, subdomains...)
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│   LightGBM Model    │  ← Trained on 651k URLs (malicious_phish.csv)
│   (.pkl file)       │    Threshold-tuned for optimal F1
└─────────┬───────────┘
          │
      ┌───┴───┐
      ▼       ▼
   Benign  Malicious
      │       │
      └───┬───┘
          ▼
┌─────────────────────┐
│   FastAPI Server    │  ← REST API on port 8000
│   /predict          │    Returns label + probability + confidence
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  Chrome Extension   │  ← Checks every URL on navigation
│  (Manifest V3)      │    Shows badge alert for threats
└─────────────────────┘
```

---

## Installation and Setup

### Prerequisites

Before you begin, ensure you have the following installed:

- **Python 3.10+**
- **pip** (Python package manager)
- **Git**
- **Google Chrome** (for the extension)
- **Docker** (optional — for containerised deployment)

### Step 1 — Clone the Repository

```bash
git clone https://github.com/your-username/url-shield.git
cd url-shield
```

### Step 2 — Train the Model (Google Colab)

1. Open [Google Colab](https://colab.research.google.com)
2. Upload `notebook/malicious_url_detection_v2.ipynb`
3. Download the dataset from [Kaggle — Malicious and Benign URLs](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) and upload it to Colab
4. Run all cells — training takes ~10–15 minutes on a free T4 GPU
5. Download the two output files from the Colab file panel:
   - `malicious_url_model_v2.pkl`
   - `feature_schema.json`
6. Place both files inside the `api/` folder

### Step 3 — Set Up the API Server

```bash
cd api

# Create and activate virtual environment
python -m venv venv

# On Windows:
venv\Scripts\activate

# On Mac/Linux:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Step 4 — (Optional) Run with Docker

```bash
cd api
docker build -t url-shield .
docker run -p 8000:8000 url-shield
```

---

## Usage

### Training the Model

Open `notebook/malicious_url_detection_v2.ipynb` in Google Colab and run all cells in order:

| Cell | What it does |
|------|-------------|
| 1 | Installs all dependencies |
| 2 | Defines the 25-feature `extract_features()` function |
| 3 | Loads dataset, maps labels, extracts features for all 651k URLs |
| 4 | Splits data 80/20 with stratification |
| 5 | Trains and compares LightGBM, XGBoost, Random Forest |
| 6 | Tunes classification threshold via precision-recall curve |
| 7 | Generates SHAP explainability plots |
| 8 | Runs 5-fold cross-validation |
| 9 | Exports `.pkl` model + `feature_schema.json` |
| 10 | Tests the `predict_url()` function end-to-end |

### Running the API Server

```bash
cd api
uvicorn main:app --reload --port 8000
```

The server will start at `http://localhost:8000`.  
Visit `http://localhost:8000/docs` for the interactive Swagger UI.

**Quick test via curl:**

```bash
curl -X POST http://localhost:8000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypal-secure-login.verify-account.xyz/confirm"}'
```

Expected response:

```json
{
  "url": "http://paypal-secure-login.verify-account.xyz/confirm",
  "label": "malicious",
  "probability": 0.9134,
  "confidence": "high",
  "threshold": 0.38
}
```

### Loading the Chrome Extension

1. Make sure the FastAPI server is running on port 8000
2. Open Chrome and navigate to `chrome://extensions`
3. Toggle **Developer mode** on (top-right corner)
4. Click **Load unpacked**
5. Select the `extension/` folder from this repository
6. The URL Shield icon will appear in your Chrome toolbar
7. Navigate to any website — a red **!** badge appears on detected threats
8. Click the extension icon to see the full threat report

---

## Features

- **25 engineered features** — lexical, structural, and entropy-based; no external APIs needed at inference time
- **Multi-model comparison** — LightGBM vs XGBoost vs Random Forest with a full metrics table
- **Threshold tuning** — precision-recall curve used to find optimal F1 threshold (not a default 0.5)
- **5-fold cross-validation** — statistically robust evaluation reported as Mean F1 ± Std
- **SHAP explainability** — global feature importance bar plot + per-URL force plot
- **FastAPI REST API** — 4 endpoints including batch prediction and full feature dump
- **Chrome extension** — real-time silent monitoring with badge alerts and popup threat report
- **Docker support** — containerised for one-command cloud deployment
- **Class imbalance handling** — `class_weight='balanced'` across all models

---

## Tech Stack

| Layer | Tools |
|-------|-------|
| Data & parsing | pandas, numpy, urllib.parse, tldextract |
| ML algorithms | LightGBM, XGBoost, scikit-learn (Random Forest) |
| Evaluation | scikit-learn (cross_val_score, classification_report, roc_auc_score) |
| Explainability | SHAP |
| Serialisation | joblib, JSON |
| API framework | FastAPI, uvicorn, Pydantic |
| Deployment | Docker |
| Browser extension | Chrome Manifest V3, webNavigation API, Fetch API |
| Dev environment | Google Colab, Python venv, VS Code |

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Server health check + model version |
| `POST` | `/predict` | Fast prediction — returns label, probability, confidence |
| `POST` | `/predict/explain` | Full prediction with all 25 feature values |
| `POST` | `/predict/batch` | Bulk prediction — up to 100 URLs per request |
| `GET` | `/model/info` | Training metadata — dataset size, F1, ROC-AUC, threshold |

---

## Dataset

This project uses the **Malicious and Benign URLs dataset** (`malicious_phish.csv`):

| Class | Count |
|-------|-------|
| Benign | 428,103 |
| Defacement | 96,457 |
| Phishing | 94,111 |
| Malware | 32,520 |
| **Total** | **651,191** |

**Source:** [Kaggle — Malicious URLs Dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset)

> The dataset is not included in this repository. Download it from Kaggle and place it in your Colab session before running the notebook.

---

## Model Performance

Results on 20% held-out test set (130,238 URLs):

| Model | Accuracy | F1 | ROC-AUC |
|-------|----------|----|---------|
| LightGBM | ~97% | ~0.96 | ~0.99 |
| XGBoost | ~96% | ~0.95 | ~0.98 |
| Random Forest | ~95% | ~0.94 | ~0.98 |

> Exact numbers will vary based on your dataset version and random seed. Re-run the notebook to get your specific results.

**5-Fold CV F1 (LightGBM):** `0.961 ± 0.003`

---

## Contributing

Contributions are welcome!  
You can help by:

- Adding WHOIS-based features (domain age, registrar)
- Training a character-level CNN as a second detection layer
- Building a Streamlit dashboard for live threat monitoring
- Adding support for bulk URL file upload in the extension
- Improving SHAP visualisations in the popup UI

---

## Acknowledgements

- [LightGBM](https://lightgbm.readthedocs.io/) — Microsoft's gradient boosting framework
- [scikit-learn](https://scikit-learn.org/) — ML evaluation and preprocessing utilities
- [SHAP](https://shap.readthedocs.io/) — Model explainability by Scott Lundberg
- [FastAPI](https://fastapi.tiangolo.com/) — Modern Python API framework
- [tldextract](https://github.com/john-kurkowski/tldextract) — Reliable TLD + domain parsing
- [Kaggle — Malicious URLs Dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) — Training data source
- [Chrome Extensions Documentation](https://developer.chrome.com/docs/extensions/) — Manifest V3 reference
