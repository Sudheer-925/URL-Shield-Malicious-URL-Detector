import pandas as pd
import numpy as np
import json
import joblib
import math
import re
import tldextract

from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from lightgbm import LGBMClassifier

# Load dataset
df = pd.read_csv("malicious_phish.csv")

# Convert labels
df['type'] = df['type'].apply(lambda x: 0 if x == 'benign' else 1)

# Entropy calculation
def entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())

# Suspicious keywords
SUSPICIOUS = [
    'login', 'verify', 'secure', 'account', 'update',
    'banking', 'password', 'confirm', 'paypal', 'signin'
]

# Feature extraction
def extract_features(url: str) -> dict:
    parsed = urlparse(url if str(url).startswith('http') else 'http://' + str(url))
    extracted = tldextract.extract(str(url))

    domain = extracted.domain
    subdomain = extracted.subdomain
    tld = extracted.suffix
    path = parsed.path
    query = parsed.query
    full_host = parsed.netloc

    is_ip = 1 if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', full_host) else 0

    return {
        'url_length': len(str(url)),
        'domain_length': len(domain),
        'path_length': len(path),
        'query_length': len(query),
        'num_dots': str(url).count('.'),
        'num_hyphens': str(url).count('-'),
        'num_underscores': str(url).count('_'),
        'num_slashes': str(url).count('/'),
        'num_at_signs': str(url).count('@'),
        'num_question_marks': str(url).count('?'),
        'num_ampersands': str(url).count('&'),
        'num_equals': str(url).count('='),
        'num_percent': str(url).count('%'),
        'num_digits': sum(c.isdigit() for c in str(url)),
        'num_subdomains': len(subdomain.split('.')) if subdomain else 0,
        'has_ip_address': is_ip,
        'uses_https': 1 if parsed.scheme == 'https' else 0,
        'has_port': 1 if parsed.port else 0,
        'tld_length': len(tld),
        'url_entropy': round(entropy(str(url)), 4),
        'domain_entropy': round(entropy(domain), 4),
        'path_entropy': round(entropy(path), 4),
        'has_suspicious_word': int(any(kw in str(url).lower() for kw in SUSPICIOUS)),
        'digit_ratio': round(sum(c.isdigit() for c in str(url)) / max(len(str(url)), 1), 4),
        'special_char_ratio': round(sum(not c.isalnum() for c in str(url)) / max(len(str(url)), 1), 4),
    }

print("Extracting features...")

feature_data = []
labels = []

for url, label in zip(df['url'], df['type']):
    try:
        feats = extract_features(str(url))
        feature_data.append(feats)
        labels.append(label)
    except Exception:
        continue

X = pd.DataFrame(feature_data)
y = labels

print("Splitting dataset...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)

print("Training model...")

model = LGBMClassifier(
    n_estimators=100,
    learning_rate=0.1
)

model.fit(X_train, y_train)

print("Testing model...")

y_pred = model.predict(X_test)

print(classification_report(y_test, y_pred))

print("Saving model...")

joblib.dump(model, "malicious_url_model_v2.pkl")

schema = {
    "model_type": "LightGBM",
    "optimal_threshold": 0.5,
    "features": list(X.columns)
}

with open("feature_schema.json", "w") as f:
    json.dump(schema, f, indent=4)

print("Done!")
print("Model and schema saved successfully!")