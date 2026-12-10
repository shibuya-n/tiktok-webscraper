#!/usr/bin/env python
"""ML Oracle inference - fixed version with manual preprocessing to avoid sklearn version issues."""
import joblib
import numpy as np
import pandas as pd
import json
import sys
import tldextract
import onnxruntime as ort

# Load components
feature_cols = joblib.load('oracle_feature_cols.pkl')
preprocess = joblib.load('oracle_preprocess.pkl')  # Load to get categories
session = ort.InferenceSession('oracle_rf.onnx')

# Extract preprocessing parameters from the loaded (but broken) pipeline
# Numerical imputer: strategy=constant, fill_value=0
# Categorical imputer: strategy=constant, fill_value="UnKnown"
# OrdinalEncoder categories

# Get TLD categories
cat_transformers = {}
for name, trans, cols in preprocess.transformers_:
    if name == 'cat':
        for n, s in trans.named_steps.items():
            if n == 'enc':
                for i, cat in enumerate(s.categories_):
                    cat_transformers[cols[i]] = list(cat)

TLD_CATEGORIES = cat_transformers.get('tld', ['UnKnown'])
REGISTRAR_CATEGORIES = cat_transformers.get('registrar_name', ['UnKnown'])
REGISTRAR_COUNTRY_CATEGORIES = cat_transformers.get('registrar_country', ['UnKnown'])
REGISTRANT_COUNTRY_CATEGORIES = cat_transformers.get('registrant_country', ['UnKnown'])

def encode_categorical(value, categories):
    """Encode a categorical value using ordinal encoding."""
    if value in categories:
        return categories.index(value)
    return 0  # UnKnown = 0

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

    # Set categorical defaults
    X['tld'] = 0
    X['registrar_name'] = 0
    X['registrar_country'] = 0
    X['registrant_country'] = 0

    # Extract TLD from domain
    ext = tldextract.extract(domain)
    tld = ext.suffix if ext.suffix else 'unknown'
    X['tld'] = encode_categorical(tld, TLD_CATEGORIES)

    # For now, leave other categorical as 0 (UnKnown)
    # These would need WHOIS data which we don't have in this simple inference

    # Convert to numpy array for ONNX
    input_array = X.values.astype(np.float32)

    input_name = session.get_inputs()[0].name
    outputs = session.run(None, {input_name: input_array})

    # Parse ONNX output: [label, probability_map]
    label = outputs[0][0]
    prob_dict = outputs[1][0]
    prob_fraud = prob_dict.get(1, 0.0)

    results[domain] = {'prob': float(prob_fraud), 'is_fraud': bool(label)}

print(json.dumps(results))