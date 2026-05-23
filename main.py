"""
Malicious URL Detection — FastAPI Server
Run with:
uvicorn main:app --reload --port 8000
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import joblib
import json
import math
import re
import pandas as pd
from urllib.parse import urlparse
import tldextract

from typing import Optional

# ─────────────────────────────────────────────────────────────
# LOAD MODEL
# ─────────────────────────────────────────────────────────────

try:
    MODEL = joblib.load("malicious_url_model_v2.pkl")

    SCHEMA = json.load(
        open("feature_schema.json")
    )

    FEATURES = SCHEMA["features"]

    # STRICTER THRESHOLD
    THRESHOLD = 0.3

    print(
        f"Model loaded | threshold={THRESHOLD} | features={len(FEATURES)}"
    )

except FileNotFoundError as e:

    raise RuntimeError(
        f"Model artifacts not found: {e}"
    )

# ─────────────────────────────────────────────────────────────
# TRUSTED DOMAINS
# ─────────────────────────────────────────────────────────────

WHITELIST = {
    'github',
    'stackoverflow',
    'amazon',
    'google',
    'microsoft',
    'apple',
    'youtube',
    'wikipedia',
    'reddit',
    'linkedin',
    'twitter',
    'facebook',
    'instagram',
    'netflix',
    'spotify',
    'openai'
}

# ─────────────────────────────────────────────────────────────
# SUSPICIOUS KEYWORDS
# ─────────────────────────────────────────────────────────────

SUSPICIOUS = [
    'login',
    'verify',
    'secure',
    'account',
    'update',
    'banking',
    'password',
    'confirm',
    'paypal',
    'signin',
    'alert',
    'security',
    'wallet',
    'crypto',
    'bank'
]

# ─────────────────────────────────────────────────────────────
# RISKY TLDS
# ─────────────────────────────────────────────────────────────

RISKY_TLDS = [
    'ru',
    'xyz',
    'top',
    'tk',
    'gq',
    'ml',
    'cf'
]

# ─────────────────────────────────────────────────────────────
# ENTROPY
# ─────────────────────────────────────────────────────────────

def entropy(s: str) -> float:

    if not s:
        return 0.0

    freq = {
        c: s.count(c) / len(s)
        for c in set(s)
    }

    return -sum(
        p * math.log2(p)
        for p in freq.values()
    )

# ─────────────────────────────────────────────────────────────
# FEATURE EXTRACTION
# ─────────────────────────────────────────────────────────────

def extract_features(url: str) -> dict:

    parsed = urlparse(
        url if url.startswith("http")
        else "http://" + url
    )

    extracted = tldextract.extract(url)

    domain = extracted.domain
    subdomain = extracted.subdomain
    tld = extracted.suffix

    path = parsed.path
    query = parsed.query

    full_host = parsed.netloc

    is_ip = 1 if re.match(
        r'^\d{1,3}(\.\d{1,3}){3}$',
        full_host
    ) else 0

    return {

        "url_length":
            len(url),

        "domain_length":
            len(domain),

        "path_length":
            len(path),

        "query_length":
            len(query),

        "num_dots":
            url.count("."),

        "num_hyphens":
            url.count("-"),

        "num_underscores":
            url.count("_"),

        "num_slashes":
            url.count("/"),

        "num_at_signs":
            url.count("@"),

        "num_question_marks":
            url.count("?"),

        "num_ampersands":
            url.count("&"),

        "num_equals":
            url.count("="),

        "num_percent":
            url.count("%"),

        "num_digits":
            sum(c.isdigit() for c in url),

        "num_subdomains":
            len(subdomain.split("."))
            if subdomain else 0,

        "has_ip_address":
            is_ip,

        "uses_https":
            1 if parsed.scheme == "https"
            else 0,

        "has_port":
            1 if parsed.port else 0,

        "tld_length":
            len(tld),

        "url_entropy":
            round(entropy(url), 4),

        "domain_entropy":
            round(entropy(domain), 4),

        "path_entropy":
            round(entropy(path), 4),

        "has_suspicious_word":
            int(
                any(
                    kw in url.lower()
                    for kw in SUSPICIOUS
                )
            ),

        "digit_ratio":
            round(
                sum(c.isdigit() for c in url)
                / max(len(url), 1),
                4
            ),

        "special_char_ratio":
            round(
                sum(
                    not c.isalnum()
                    for c in url
                )
                / max(len(url), 1),
                4
            ),
    }

# ─────────────────────────────────────────────────────────────
# REQUEST MODELS
# ─────────────────────────────────────────────────────────────

class URLRequest(BaseModel):
    url: str

class URLResponse(BaseModel):
    url: str
    label: str
    probability: float
    confidence: str
    threshold: float
    features: Optional[dict] = None

class BatchRequest(BaseModel):
    urls: list[str]

# ─────────────────────────────────────────────────────────────
# FASTAPI APP
# ─────────────────────────────────────────────────────────────

app = FastAPI(
    title="Malicious URL Detector",
    description="AI-based real-time phishing URL detection API",
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# ─────────────────────────────────────────────────────────────
# CONFIDENCE LOGIC
# ─────────────────────────────────────────────────────────────

def _confidence(
    probability: float,
    threshold: float
):

    delta = abs(
        probability - threshold
    )

    if delta < 0.10:
        return "low"

    elif delta < 0.30:
        return "medium"

    return "high"

# ─────────────────────────────────────────────────────────────
# CLASSIFICATION LOGIC
# ─────────────────────────────────────────────────────────────

def _classify(
    url: str,
    include_features: bool = False
):

    extracted = tldextract.extract(url)

    # WHITELIST CHECK
    if extracted.domain.lower() in WHITELIST:

        return {

            "url":
                url,

            "label":
                "benign",

            "probability":
                0.0,

            "confidence":
                "high",

            "threshold":
                THRESHOLD,

            "features":
                None,
        }

    # FEATURE EXTRACTION
    feats = extract_features(url)

    row = pd.DataFrame(
        [feats]
    )[FEATURES]

    # ML PREDICTION
    proba = float(
        MODEL.predict_proba(row)[0, 1]
    )

    # ─────────────────────────────
    # RULE-BASED PHISHING BOOST
    # ─────────────────────────────

    suspicious_hits = sum(
        kw in url.lower()
        for kw in SUSPICIOUS
    )

    # STRONG PHISHING KEYWORDS
    if suspicious_hits >= 2:

        proba = max(
            proba,
            0.95
        )

    # RISKY TLD BOOST
    if (
        extracted.suffix.lower()
        in RISKY_TLDS
        and suspicious_hits >= 1
    ):

        proba = max(
            proba,
            0.90
        )

    # FINAL LABEL
    label = (
        "malicious"
        if proba >= THRESHOLD
        else "benign"
    )

    result = {

        "url":
            url,

        "label":
            label,

        "probability":
            round(proba, 4),

        "confidence":
            _confidence(
                proba,
                THRESHOLD
            ),

        "threshold":
            THRESHOLD,

        "features":
            None,
    }

    if include_features:
        result["features"] = feats

    return result

# ─────────────────────────────────────────────────────────────
# ENDPOINTS
# ─────────────────────────────────────────────────────────────

@app.get("/health")
def health():

    return {

        "status":
            "ok",

        "model":
            SCHEMA.get("model_type"),

        "version":
            "3.0.0"
    }

@app.post(
    "/predict",
    response_model=URLResponse
)
def predict(
    request: URLRequest
):

    if not request.url.strip():

        raise HTTPException(
            status_code=422,
            detail="URL must not be empty"
        )

    return _classify(
        request.url,
        include_features=False
    )

@app.post("/predict/explain")
def predict_explain(
    request: URLRequest
):

    if not request.url.strip():

        raise HTTPException(
            status_code=422,
            detail="URL must not be empty"
        )

    return _classify(
        request.url,
        include_features=True
    )

@app.post("/predict/batch")
def predict_batch(
    request: BatchRequest
):

    if len(request.urls) > 100:

        raise HTTPException(
            status_code=422,
            detail="Max 100 URLs per request"
        )

    return [
        _classify(url)
        for url in request.urls
    ]

@app.get("/model/info")
def model_info():

    return SCHEMA