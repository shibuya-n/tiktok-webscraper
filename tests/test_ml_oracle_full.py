#!/usr/bin/env python3
"""
Test the ML oracle model using feature_prep.py to extract features for annotated domains.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import os
import pandas as pd
import numpy as np
import joblib

# Set up paths to local datasets
os.environ["ORACLE_CISCO_CSV"] = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\datasets\top-1m.csv"
os.environ["ORACLE_MAJESTIC_CSV"] = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\datasets\majestic_million.csv"
os.environ["ORACLE_TRANCO_CSV"] = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\datasets\tranco_GQG5K.csv"
os.environ["ORACLE_FEATURE_BASE_DIR"] = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\oracle\feature_data"
os.environ["ORACLE_DOMAINS_CSV"] = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\oracle\test_domains.csv"
os.environ["ORACLE_SCAM_URL"] = "shopping_annotated"

# Create feature data directory
Path("oracle/feature_data").mkdir(parents=True, exist_ok=True)
Path("oracle/feature_data/html").mkdir(parents=True, exist_ok=True)

# Parse shopping-annotated-domains.md to get test domains
def parse_shopping_domains(md_path: str):
    with open(md_path, 'r') as f:
        content = f.read()
    rows = []
    for line in content.strip().split('\n'):
        if line.startswith('| D'):
            parts = [p.strip() for p in line.split('|')]
            if len(parts) >= 5:
                rows.append({
                    'domain': parts[2],
                    'saved_label': parts[3],
                    'shopping': parts[4]
                })
    return rows

domains_data = parse_shopping_domains("shopping-annotated-domains.md")
test_domains = [d['domain'] for d in domains_data]
print(f"Loaded {len(test_domains)} domains from annotations")

# Create test domains CSV
df_domains = pd.DataFrame({'domain': test_domains})
df_domains.to_csv("oracle/test_domains.csv", index=False)
print(f"Saved test domains to oracle/test_domains.csv")

# Create minimal DNS/WHOIS/HTML data files (empty but valid structure)
# feature_prep.py expects these files to exist
for fname, cols in [
    ("dns_data.csv", ["domain"] + [f"{t}_{f}" for t in ["A","MX","NS","TXT","AAAA","CNAME","DNAME","HINFO","RP","SOA"] for f in [""]]),
    ("whois_data.csv", ["domain", "creation_date", "expiration_date", "registrar", "privacy_protected_guess", "whois_emails", "registrant_country_guess", "free_email_provider_guess"]),
    ("html_data.csv", ["domain", "html_path"]),
]:
    path = Path(f"oracle/feature_data/{fname}")
    if not path.exists():
        pd.DataFrame(columns=cols).to_csv(path, index=False)
        print(f"Created empty {fname}")

# Now we need to run a modified feature_prep that works with minimal data
# Let's import and adapt the feature extraction functions
sys.path.insert(0, "oracle")

from feature_prep import (
    dict_cisco, dict_majestic, dict_majestic_tldrank, dict_majestic_refsubnets, dict_majestic_refips,
    max_tldmajestic, max_cisco, max_majestic, dict_tranco, max_tranco,
    extract_url_features, is_cheap_tld,
    parse_dns_records_for_features, extract_whois_attributes, extract_whois_features_exhaustive,
    extract_social_features_social_corrected, extract_social_features_deepseek_additional,
    extract_social_features_enhanced, extract_trustpilot_present,
    domain_master_dns, domain_master_whois
)

import tldextract
import wordninja
import re
from bs4 import BeautifulSoup
from urllib.parse import urlparse

# Create minimal master dictionaries for our test domains (empty data)
for domain in test_domains:
    domain_master_dns[domain] = []
    domain_master_whois[domain] = {
        'dates': {'created': None, 'expiry': None},
        'registrar': {'name': None},
        'contacts': {'registrant': {}},
        'privacy_protected_guess': None,
        'free_email_provider_guess': None,
    }

print("\nBuilding feature matrix for test domains...")

# Build feature DataFrame
rows = []
for domain in test_domains:
    row = {'domain': domain}

    # DNS features (all zeros - no DNS data)
    dns_feats = parse_dns_records_for_features([])
    row.update(dns_feats)

    # WHOIS features (all None/zeros - no WHOIS data)
    try:
        whois_feats = extract_whois_attributes(domain, domain_master_whois[domain])
        row.update(whois_feats)
    except:
        row.update({
            'domain_age': None, 'time_to_expiry': None, 'tld': tldextract.extract(domain).suffix,
            'registration_hour': None
        })

    whois_exhaustive = extract_whois_features_exhaustive(domain_master_whois[domain])
    row.update(whois_exhaustive)

    # URL features
    url_feats = extract_url_features(domain)
    row.update(url_feats)
    row['cheap_tld'] = is_cheap_tld(domain)
    row['domain_subwords'] = len(wordninja.split(domain)) - 1

    # HTML features (all zeros - no HTML data)
    row.update({
        'facebook_profile_linked': 0, 'facebook_profile_valid': 0,
        'instagram_profile_linked': 0, 'instagram_profile_valid': 0,
        'social_link_matches_domain': 0,
        'presence_of_contact_link': 0, 'num_mailto_links': 0, 'num_telephone_links': 0,
        'num_whatsapp_links': 0, 'review_system_linked': 0, 'has_app_store': 0,
        'has_review_widget': 0, 'num_links': 0, 'num_internal_links': 0,
        'num_external_links': 0, 'num_h1_h6_tags': 0, 'num_css_classes': 0,
        'num_css_ids': 0, 'num_distinct_html_tags': 0, 'num_img_tags': 0,
        'num_iframe_tags': 0, 'num_external_http_links': 0, 'num_external_https_links': 0,
        'num_links_with_ip': 0, 'presence_work_with_us_link': 0,
        'presence_cookie_consent_notice': 0, 'mailto_contact_free_provider': 0,
        'trustpilot_present': 0,
        'verified_purchase_badges': 0, 'secure_payment_gateway': 0,
        'presence_privacy_policy': 0, 'presence_terms_conditions': 0,
        'broken_images': 0, 'has_shopping_cart': 0, 'has_checkout_process': 0,
        'has_product_schema': 0, 'has_price_schema': 0, 'has_stock_indicator': 0,
        'has_size_guide': 0, 'has_return_policy': 0, 'has_shipping_info': 0,
        'social_share_buttons': 0, 'social_follower_count': 0,
        'social_engagement_widgets': 0, 'has_consistent_structure': 0,
        'ssl_trust_badges': 0, 'payment_trust_badges': 0, 'security_trust_badges': 0,
        'common_trust_signals': 0, 'has_contact_form': 0, 'has_physical_address': 0,
        'has_business_hours': 0, 'has_valid_email': 0, 'has_valid_phone': 0,
    })

    # Ranking features
    row['majestic_refips'] = dict_majestic_refips.get(domain, 1)
    row['majestic_refsubnets'] = dict_majestic_refsubnets.get(domain, 1)
    row['majestic_tldrank'] = dict_majestic_tldrank.get(domain, max_tldmajestic)
    row['majestic'] = dict_majestic.get(domain, max_majestic)
    row['cisco'] = dict_cisco.get(domain, max_cisco)
    row['tranco'] = dict_tranco.get(domain, max_tranco if max_tranco else 1000001)

    rows.append(row)

df = pd.DataFrame(rows)
print(f"Feature matrix shape: {df.shape}")

# Load model and predict
bundle = joblib.load("oracle/oracle_pipeline.pkl")
pipeline = bundle["pipeline"]
feature_cols = bundle["feature_cols"]

print(f"\nModel expects {len(feature_cols)} features")
missing = [c for c in feature_cols if c not in df.columns]
print(f"Missing features: {len(missing)}")
for c in missing:
    df[c] = 0

# Select in correct order
X_test = df[feature_cols].fillna(0)

# Make predictions
proba = pipeline.predict_proba(X_test)[:, 1]
pred = (proba >= 0.85).astype(int)

# Results
results = pd.DataFrame({
    'domain': test_domains,
    'fraud_probability': proba,
    'is_fraud': pred,
})

# Merge with ground truth
gt_map = {d['domain']: d['saved_label'] for d in domains_data}
results['true_label'] = results['domain'].map(gt_map)

def label_to_binary(label):
    if label in ('fraudulent_supported', 'likely_fraudulent'):
        return 1
    elif label in ('legitimate_supported',):
        return 0
    return None

results['true_binary'] = results['true_label'].apply(label_to_binary)

# Evaluate
eval_df = results.dropna(subset=['true_binary'])
tp = ((eval_df['true_binary'] == 1) & (eval_df['is_fraud'] == 1)).sum()
tn = ((eval_df['true_binary'] == 0) & (eval_df['is_fraud'] == 0)).sum()
fp = ((eval_df['true_binary'] == 0) & (eval_df['is_fraud'] == 1)).sum()
fn = ((eval_df['true_binary'] == 1) & (eval_df['is_fraud'] == 0)).sum()
total = len(eval_df)

print(f"\n{'='*60}")
print(f"ML ORACLE RESULTS (with ranking + URL features only)")
print(f"{'='*60}")
print(f"Total evaluated: {total}")
print(f"TP={tp}, TN={tn}, FP={fp}, FN={fn}")
if total > 0:
    acc = (tp + tn) / total
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0
    print(f"Accuracy:  {acc:.3f}")
    print(f"Precision: {prec:.3f}")
    print(f"Recall:    {rec:.3f}")
    print(f"F1 Score:  {f1:.3f}")

print(f"\n--- Top 20 Highest Fraud Probability ---")
top20 = results.nlargest(20, 'fraud_probability')
for _, r in top20.iterrows():
    true_str = r['true_label'] if pd.notna(r['true_label']) else 'N/A'
    print(f"  {r['domain']:<40} p={r['fraud_probability']:.4f} pred={'FRAUD' if r['is_fraud'] else 'benign'} true={true_str}")

print(f"\n--- False Negatives (Fraud predicted as Benign) ---")
fn_domains = eval_df[(eval_df['true_binary'] == 1) & (eval_df['is_fraud'] == 0)]
for _, r in fn_domains.iterrows():
    print(f"  {r['domain']:<40} p={r['fraud_probability']:.4f} true={r['true_label']}")

print(f"\n--- False Positives (Benign predicted as Fraud) ---")
fp_domains = eval_df[(eval_df['true_binary'] == 0) & (eval_df['is_fraud'] == 1)]
for _, r in fp_domains.iterrows():
    print(f"  {r['domain']:<40} p={r['fraud_probability']:.4f} true={r['true_label']}")

# Save results
results.to_csv("oracle/ml_oracle_results.csv", index=False)
print(f"\nResults saved to oracle/ml_oracle_results.csv")