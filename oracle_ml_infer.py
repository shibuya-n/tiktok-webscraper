#!/usr/bin/env python
"""ML Oracle inference - runs in Python 3.11 venv, called as subprocess."""
import joblib
import numpy as np
import pandas as pd
import json
import sys
import tldextract

# Load components
preprocess = joblib.load('oracle_preprocess.pkl')
rf = joblib.load('oracle_rf.pkl')
feature_cols = joblib.load('oracle_feature_cols.pkl')

# Read domains from stdin
input_data = sys.stdin.read().strip()
if not input_data:
    print(json.dumps({}))
    sys.exit(0)

domains = json.loads(input_data)

results = {}
for domain in domains:
    # Build feature row
    X = pd.DataFrame(0, index=[0], columns=feature_cols, dtype=float)
    for col in ['tld', 'registrar_name', 'registrar_country', 'registrant_country']:
        X[col] = 'unknown'

    # Extract TLD from domain
    ext = tldextract.extract(domain)
    X['tld'] = ext.suffix if ext.suffix else 'unknown'

    X_transformed = preprocess.transform(X)
    proba = rf.predict_proba(X_transformed)[:, 1][0]
    pred = rf.predict(X_transformed)[0]

    results[domain] = {'prob': float(proba), 'is_fraud': bool(pred)}

print(json.dumps(results))