#!/usr/bin/env python3
"""
Test the ML oracle model using only the feature functions (bypassing feature_prep main).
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

# Load ranking data directly
print("Loading ranking data...")
df_cisco = pd.read_csv(os.environ["ORACLE_CISCO_CSV"], names=['ranking','domain'])
dict_cisco = dict(zip(df_cisco['domain'], df_cisco['ranking']))

df_majestic = pd.read_csv(os.environ["ORACLE_MAJESTIC_CSV"])
dict_majestic = dict(zip(df_majestic['Domain'], df_majestic['GlobalRank']))
dict_majestic_tldrank = dict(zip(df_majestic['Domain'], df_majestic['TldRank']))
dict_majestic_refsubnets = dict(zip(df_majestic['Domain'], df_majestic['RefSubNets']))
dict_majestic_refips = dict(zip(df_majestic['Domain'], df_majestic['RefIPs']))

max_tldmajestic = max(dict_majestic_tldrank.values()) + 1
max_cisco = len(dict_cisco) + 1
max_majestic = len(dict_majestic) + 1

tranco_path = os.environ["ORACLE_TRANCO_CSV"]
dict_tranco = {}
if os.path.exists(tranco_path):
    df_tranco = pd.read_csv(tranco_path)
    if {"domain", "rank"}.issubset(df_tranco.columns):
        dict_tranco = dict(zip(df_tranco["domain"], df_tranco["rank"]))
    elif {"Domain", "Rank"}.issubset(df_tranco.columns):
        dict_tranco = dict(zip(df_tranco["Domain"], df_tranco["Rank"]))
    else:
        if df_tranco.shape[1] >= 2:
            dict_tranco = dict(zip(df_tranco.iloc[:, 1], df_tranco.iloc[:, 0]))
max_tranco = len(dict_tranco) + 1 if dict_tranco else 1000001

print(f"  Cisco: {len(dict_cisco)}, Majestic: {len(dict_majestic)}, Tranco: {len(dict_tranco)}")

# Now define all feature extraction functions locally (copied from feature_prep.py)
import tldextract
import wordninja
import re
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import dateparser
import pytz
from datetime import datetime

FREE_EMAIL_PROVIDERS = ["gmail.com", "mail.com", "hotmail.com", "outlook.com", "aol.com", "aim.com", "yahoo.com",
                     "icloud.com", "protonmail.com", "pm.com", "zoho.com", "yandex.com", "titan.com", "gmx.com",
                     "hubspot.com", "tutanota.com"]

CHEAP_TLDS = {'.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc', '.club',
              '.online', '.site', '.website', '.space', '.tech', '.store', '.fun',
              '.buzz', '.live', '.click', '.bid', '.loan', '.racing', '.win', '.work',
              '.party', '.date', '.trade', '.review', '.science', '.stream', '.download'}

def is_cheap_tld(domain):
    domain = domain.lower()
    for tld in CHEAP_TLDS:
        if domain.endswith(tld):
            return 1
    return 0

def extract_url_features(domain):
    if '//' not in domain:
        domain = 'https://' + domain
    parsed = urlparse(domain)
    full_domain = parsed.netloc.lower()
    if '@' in full_domain:
        full_domain = full_domain.split('@')[1]
    features = {}
    main_domain = full_domain.split('.')[-2] if '.' in full_domain else full_domain
    features['url_has_hyphen'] = '-' in main_domain
    features['url_has_digit'] = bool(re.search(r'\d', main_domain))
    features['url_subdomain_count'] = len(full_domain.split('.')) - 2
    if features['url_subdomain_count'] < 0:
        features['url_subdomain_count'] = 0
    return features

def parse_dns_records_for_features(dns_records):
    tracked_record_types = ["MX", "CNAME", "DNAME", "HINFO", "AAAA", "NS", "RP", "SOA", "TXT"]
    record_counts = {rtype: 0 for rtype in tracked_record_types}
    domain_verification_count = 0
    for record in dns_records:
        rtype = record.get("type", "").upper()
        if rtype in record_counts:
            record_counts[rtype] += 1
        if rtype == "TXT":
            txt_data = record.get("data", "")
            if "verification" in txt_data.lower():
                domain_verification_count += 1
    features = {}
    for rtype in tracked_record_types:
        features[f"dns_has_{rtype.lower()}"] = (record_counts[rtype] > 0)
        features[f"dns_num_{rtype.lower()}"] = record_counts[rtype]
    features["dns_domain_verification_count"] = domain_verification_count
    return features

def extract_whois_attributes(rootdomain, whois_record):
    created_date = -1
    expiry_date = -1
    rslt = whois_record
    if 'result' in rslt:
        for event in rslt['result']['events']:
            if event['eventAction'] == 'registration':
                created_date = event['eventDate']
            if event['eventAction'] == 'expiration':
                expiry_date = event['eventDate']
    elif 'dates' in rslt:
        created_date = rslt['dates'].get('created')
        expiry_date = rslt['dates'].get('expiry')
    else:
        raise ValueError("Unexpected data structure for WHOIS record.")
    if created_date == -1 or expiry_date == -1 or created_date is None or expiry_date is None:
        raise ValueError("Missing date information in WHOIS record.")
    created_date = dateparser.parse(created_date) if created_date else None
    expiry_date = dateparser.parse(expiry_date) if expiry_date else None
    if expiry_date is None:
        raise ValueError("Could not parse expiry_date")
    if created_date and created_date.tzinfo:
        created_date = created_date.astimezone(pytz.utc).replace(tzinfo=None)
    if expiry_date and expiry_date.tzinfo:
        expiry_date = expiry_date.astimezone(pytz.utc).replace(tzinfo=None)
    registration_hour = created_date.hour if created_date else None
    now = datetime.utcnow()
    domain_age_days = (now - created_date).days if created_date else None
    time_to_expiry_days = (expiry_date - now).days if expiry_date else None
    tld = tldextract.extract(rootdomain).suffix
    return {
        "domain_age": domain_age_days,
        "time_to_expiry": time_to_expiry_days,
        "tld": tld,
        "registration_hour": registration_hour
    }

CHEAP_REGISTRARS = {'register.ie', 'godaddy', 'namecheap', 'hostgator', 'bluehost',
    '1and1', 'ipage', 'domains.com', 'netart', 'namesilo'}

COUNTRY_CODES = {
    '1': 'US/CA', '44': 'UK', '86': 'CN', '91': 'IN', '81': 'JP',
    '49': 'DE', '33': 'FR', '61': 'AU', '7': 'RU', '39': 'IT',
    '34': 'ES', '55': 'BR', '31': 'NL', '48': 'PL', '46': 'SE',
    '41': 'CH', '32': 'BE', '43': 'AT', '45': 'DK', '47': 'NO',
    '65': 'SG', '82': 'KR', '972': 'IL', '52': 'MX', '66': 'TH',
    '84': 'VN', '27': 'ZA', '971': 'AE', '351': 'PT', '353': 'IE',
    '358': 'FI', '420': 'CZ', '852': 'HK', '886': 'TW'
}

def extract_whois_features_exhaustive(whois_data):
    features = {}
    created_date = whois_data.get('dates', {}).get('created')
    if created_date:
        try:
            dt = dateparser.parse(created_date)
            if dt and dt.tzinfo:
                dt = dt.astimezone(pytz.utc).replace(tzinfo=None)
            features['domain_registration_hour'] = dt.hour if dt else None
        except Exception:
            features['domain_registration_hour'] = None
    else:
        features['domain_registration_hour'] = None

    registrar_info = whois_data.get('registrar', {})
    features['registrar_name'] = str(registrar_info.get('name')) if registrar_info.get('name') else None
    features['is_cheap_registrar'] = any(
        cheap in str(features['registrar_name']).lower()
        for cheap in CHEAP_REGISTRARS
    ) if features['registrar_name'] else False

    registrar_phone = (
        whois_data.get('whois', {})
        .get('whois.verisign-grs.com', {})
        .get('Registrar Abuse Contact Phone', '')
    )
    if registrar_phone:
        phone = registrar_phone.replace('+', '').replace('.', '').strip()
        features['registrar_country'] = 'Others'
        for code, country in COUNTRY_CODES.items():
            if phone.startswith(code):
                features['registrar_country'] = country
                break
    else:
        features['registrar_country'] = 'Others'

    registrant_country = whois_data.get('contacts', {}).get('registrant', {}).get('country')
    features['registrant_country'] = str(registrant_country) if registrant_country else 'Others'

    privacy_guess = whois_data.get('privacy_protected_guess', None)
    if privacy_guess is not None:
        features['privacy_protected'] = int(float(privacy_guess) == 1.0)
    else:
        registrant_info = whois_data.get('contacts', {}).get('registrant', {})
        features['privacy_protected'] = int(
            bool(registrant_info) and all(not v for v in registrant_info.values() if v is not None)
        )

    free_email_guess = whois_data.get('free_email_provider_guess', None)
    if free_email_guess is not None:
        features['free_email_provider'] = int(float(free_email_guess) == 1.0)
    else:
        registrant_email = whois_data.get('contacts', {}).get('registrant', {}).get('email', '') or ''
        features['free_email_provider'] = int(any(
            f"@{provider}" in registrant_email.lower()
            for provider in FREE_EMAIL_PROVIDERS
        ))
    return features

# Build feature matrix
print("\nBuilding feature matrix...")
rows = []
for domain in test_domains:
    row = {'domain': domain}

    # DNS features (empty - no DNS data)
    dns_feats = parse_dns_records_for_features([])
    row.update(dns_feats)

    # WHOIS features (empty/default - no WHOIS data)
    empty_whois = {
        'dates': {'created': None, 'expiry': None},
        'registrar': {'name': None},
        'contacts': {'registrant': {}},
        'privacy_protected_guess': None,
        'free_email_provider_guess': None,
    }
    try:
        whois_feats = extract_whois_attributes(domain, empty_whois)
        row.update(whois_feats)
    except:
        row.update({
            'domain_age': None, 'time_to_expiry': None,
            'tld': tldextract.extract(domain).suffix, 'registration_hour': None
        })

    whois_exhaustive = extract_whois_features_exhaustive(empty_whois)
    row.update(whois_exhaustive)
    row['whois_data_missing'] = 1  # We have no WHOIS data

    # URL features
    url_feats = extract_url_features(domain)
    row.update(url_feats)
    row['cheap_tld'] = is_cheap_tld(domain)
    row['domain_subwords'] = len(wordninja.split(domain)) - 1

    # HTML features (all zeros - no HTML data)
    html_features = {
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
    }
    row.update(html_features)

    # Ranking features
    row['majestic_refips'] = dict_majestic_refips.get(domain, 1)
    row['majestic_refsubnets'] = dict_majestic_refsubnets.get(domain, 1)
    row['majestic_tldrank'] = dict_majestic_tldrank.get(domain, max_tldmajestic)
    row['majestic'] = dict_majestic.get(domain, max_majestic)
    row['cisco'] = dict_cisco.get(domain, max_cisco)
    row['tranco'] = dict_tranco.get(domain, max_tranco)

    rows.append(row)

df = pd.DataFrame(rows)
print(f"Feature matrix shape: {df.shape}")

# Load model and predict
print("\nLoading model...")
bundle = joblib.load("oracle/oracle_pipeline.pkl")
pipeline = bundle["pipeline"]
feature_cols = bundle["feature_cols"]

print(f"Model expects {len(feature_cols)} features")
missing = [c for c in feature_cols if c not in df.columns]
print(f"Missing features: {len(missing)}")
for c in missing:
    df[c] = 0

# Handle categorical columns
for col in ["tld", "registrar_name", "registrar_country", "registrant_country", "domain_category"]:
    if col in df.columns:
        df[col] = df[col].fillna("UnKnown").astype(str)
    else:
        df[col] = "UnKnown"

# Select in correct order
X_test = df[feature_cols].fillna(0)

# Make predictions
print("Making predictions...")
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
print(f"ML ORACLE RESULTS (ranking + URL + WHOIS/DNS defaults)")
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