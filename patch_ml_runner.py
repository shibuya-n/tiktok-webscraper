import re

# Read the file
with open('oracle/oracle_ml_runner.py', 'r') as f:
    content = f.read()

# 1. Add pre-collected data paths after ONNX_MODEL_PATH
old_config = '''# Model path
ONNX_MODEL_PATH = Path(os.environ.get("ML_ORACLE_ONNX", "./oracle_rf.onnx"))

# Domains the oracle should never be pointed at'''

new_config = '''# Model path
ONNX_MODEL_PATH = Path(os.environ.get("ML_ORACLE_ONNX", "./oracle_rf.onnx"))

# Pre-collected data paths (from extract_images.py)
PRECOLLECTED_BASE = Path(r"C:\\Users\\aduon\\Documents\\GitHub\\tiktok-webscraper\\oracle\\feature_data")
DNS_CSV = PRECOLLECTED_BASE / "dns_data.csv"
WHOIS_CSV = PRECOLLECTED_BASE / "whois_data.csv"
HTML_CSV = PRECOLLECTED_BASE / "html_data.csv"
HTML_DIR = PRECOLLECTED_BASE / "html"

# Domains the oracle should never be pointed at'''

content = content.replace(old_config, new_config)

# 2. Add pre-collected data loading in MLOracleRunner.__init__
old_init = '''    def __init__(self):
        self._cache = None
        self._feature_cache = None
        self._session = None
        self._feature_cols = None
        self._preprocess = None
        self._load_model()'''

new_init = '''    def __init__(self):
        self._cache = None
        self._feature_cache = None
        self._session = None
        self._feature_cols = None
        self._preprocess = None
        self._precollected_dns = None
        self._precollected_whois = None
        self._precollected_html = None
        self._load_precollected_data()
        self._load_model()

    def _load_precollected_data(self):
        """Load pre-collected DNS/WHOIS/HTML data from extract_images.py output."""
        global _PRECOLLECTED_DNS, _PRECOLLECTED_WHOIS, _PRECOLLECTED_HTML
        try:
            self._precollected_dns = pd.read_csv(DNS_CSV)
            self._precollected_whois = pd.read_csv(WHOIS_CSV)
            self._precollected_html = pd.read_csv(HTML_CSV)
            _PRECOLLECTED_DNS = self._precollected_dns
            _PRECOLLECTED_WHOIS = self._precollected_whois
            _PRECOLLECTED_HTML = self._precollected_html
            print(f"[ML ORACLE] Loaded pre-collected data: DNS={len(self._precollected_dns)}, WHOIS={len(self._precollected_whois)}, HTML={len(self._precollected_html)}")
        except Exception as e:
            print(f"[ML ORACLE] Could not load pre-collected data: {e}")
            self._precollected_dns = pd.DataFrame()
            self._precollected_whois = pd.DataFrame()
            self._precollected_html = pd.DataFrame()
            _PRECOLLECTED_DNS = self._precollected_dns
            _PRECOLLECTED_WHOIS = self._precollected_whois
            _PRECOLLECTED_HTML = self._precollected_html'''

content = content.replace(old_init, new_init)

# 3. Add helper functions and modify extract_features_for_domain
old_extract_start = '''# ─── FEATURE EXTRACTION PIPELINE ─────────────────────────────────────────
def extract_features_for_domain(domain: str) -> Optional[dict]:
    """Extract all 95 features for a single domain."""
    try:
        features = {}

        # DNS features
        dns_records = fetch_dns(domain)'''

new_extract_start = '''# ─── PRE-COLLECTED DATA HELPERS ──────────────────────────────────────────
_PRECOLLECTED_DNS = None
_PRECOLLECTED_WHOIS = None
_PRECOLLECTED_HTML = None

def _get_precollected_dns(domain: str) -> List[dict]:
    """Get DNS records from pre-collected data."""
    if _PRECOLLECTED_DNS is None or _PRECOLLECTED_DNS.empty:
        return []
    row = _PRECOLLECTED_DNS[_PRECOLLECTED_DNS['domain'] == domain]
    if row.empty:
        return []
    row = row.iloc[0]
    records = []
    for col in ['A_', 'MX_', 'NS_', 'TXT_', 'AAAA_', 'CNAME_', 'DNAME_', 'HINFO_', 'RP_', 'SOA_']:
        if col in row.index and pd.notna(row[col]):
            try:
                vals = ast.literal_eval(str(row[col]))
                if not isinstance(vals, list):
                    vals = [vals]
                rtype = col.rstrip('_')
                for v in vals:
                    records.append({'type': rtype, 'data': str(v)})
            except Exception:
                pass
    return records

def _get_precollected_whois(domain: str) -> dict:
    """Get WHOIS data from pre-collected data."""
    if _PRECOLLECTED_WHOIS is None or _PRECOLLECTED_WHOIS.empty:
        return {'error': 'no_precollected_data'}
    row = _PRECOLLECTED_WHOIS[_PRECOLLECTED_WHOIS['domain'] == domain]
    if row.empty:
        return {'error': 'no_precollected_data'}
    row = row.iloc[0]
    return {
        'dates': {
            'created': row['creation_date'] if pd.notna(row.get('creation_date')) else None,
            'expiry': row['expiration_date'] if pd.notna(row.get('expiration_date')) else None,
        },
        'registrar': {'name': row['registrar'] if pd.notna(row.get('registrar')) else None},
        'contacts': {
            'registrant': {
                'country': row['registrant_country_guess'] if pd.notna(row.get('registrant_country_guess')) else None,
                'email': (ast.literal_eval(str(row['whois_emails']))[0] if pd.notna(row.get('whois_emails')) and str(row['whois_emails']) != '[]' else None)
            } if (pd.notna(row.get('registrant_country_guess')) or pd.notna(row.get('whois_emails'))) else {}
        },
        'privacy_protected_guess': row['privacy_protected_guess'] if pd.notna(row.get('privacy_protected_guess')) else None,
        'free_email_provider_guess': row['free_email_provider_guess'] if pd.notna(row.get('free_email_provider_guess')) else None,
    }

def _get_precollected_html(domain: str) -> Optional[str]:
    """Get HTML content from pre-collected data."""
    if _PRECOLLECTED_HTML is None or _PRECOLLECTED_HTML.empty:
        return None
    row = _PRECOLLECTED_HTML[_PRECOLLECTED_HTML['domain'] == domain]
    if row.empty:
        return None
    row = row.iloc[0]
    html_path_val = row['html_path']
    if pd.isna(html_path_val):
        return None
    if isinstance(html_path_val, str) and html_path_val.strip().startswith('{'):
        try:
            d = ast.literal_eval(html_path_val)
            if isinstance(d, dict):
                html_path_val = d.get('html_path')
        except Exception:
            return None
    if not isinstance(html_path_val, str) or not html_path_val.strip():
        return None
    # Use the saved HTML file
    if os.path.exists(html_path_val):
        try:
            with open(html_path_val, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception:
            return None
    # Fallback: check standard location
    std_path = HTML_DIR / f"{domain}.html"
    if std_path.exists():
        try:
            with open(std_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception:
            return None
    return None

# ─── FEATURE EXTRACTION PIPELINE ─────────────────────────────────────────
def extract_features_for_domain(domain: str) -> Optional[dict]:
    """Extract all 95 features for a single domain."""
    try:
        features = {}

        # DNS features - try pre-collected first, fall back to live
        dns_records = _get_precollected_dns(domain)
        if not dns_records:
            dns_records = fetch_dns(domain)
        dns_feats = parse_dns_records_for_features(dns_records)
        features.update(dns_feats)

        # WHOIS features - try pre-collected first, fall back to live
        whois_record = _get_precollected_whois(domain)
        if 'error' in whois_record:
            whois_record = fetch_whois(domain)
        if 'error' not in whois_record:
            try:
                whois_attrs = extract_whois_attributes(domain, whois_record)
                features.update(whois_attrs)
            except Exception:
                features.update({
                    'domain_age': None, 'time_to_expiry': None,
                    'tld': tldextract.extract(domain).suffix, 'registration_hour': None
                })

            whois_exhaustive = extract_whois_features_exhaustive(whois_record)
            features.update(whois_exhaustive)
        else:
            features.update({
                'domain_age': None, 'time_to_expiry': None,
                'tld': tldextract.extract(domain).suffix, 'registration_hour': None,
                'domain_registration_hour': None, 'is_cheap_registrar': False,
                'registrar_name': None, 'registrar_country': 'Others',
                'registrant_country': 'Others', 'privacy_protected': 0,
                'free_email_provider': 0,
            })

        # URL features
        url_feats = extract_url_features(domain)
        features.update(url_feats)
        features['cheap_tld'] = is_cheap_tld(domain)
        features['domain_subwords'] = len(wordninja.split(domain)) - 1

        # HTML features - try pre-collected first, fall back to live
        html = _get_precollected_html(domain)
        if html is None:
            html = fetch_html(domain)
        if html:
            html_feats = extract_social_features_social_corrected(html, domain)
            features.update(html_feats)

            html_feats2 = extract_social_features_deepseek_additional(html, domain)
            features.update(html_feats2)
            features['trustpilot_present'] = extract_trustpilot_present(html)

            html_feats3 = extract_social_features_enhanced(html)
            features.update(html_feats3)
        else:
            # Default HTML features (zeros)
            default_html = {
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
            features.update(default_html)

        # Ranking features
        rd = _load_ranking_data()
        features['majestic_refips'] = rd['majestic_refips'].get(domain, 1)
        features['majestic_refsubnets'] = rd['majestic_refsubnets'].get(domain, 1)
        features['majestic_tldrank'] = rd['majestic_tldrank'].get(domain, rd['max_tldmajestic'])
        features['majestic'] = rd['majestic'].get(domain, rd['max_majestic'])
        features['cisco'] = rd['cisco'].get(domain, rd['max_cisco'])
        features['tranco'] = rd['tranco'].get(domain, rd['max_tranco'])

        # Categorical defaults
        features['trustpilot_present'] = features.get('trustpilot_present', 0)

        return features
    except Exception as e:
        print(f"[ML ORACLE] Feature extraction failed for {domain}: {e}")
        return None'''

content = content.replace(old_extract_start, new_extract_start)

# Write the modified file
with open('oracle/oracle_ml_runner.py', 'w') as f:
    f.write(content)

print("Patched oracle_ml_runner.py successfully")