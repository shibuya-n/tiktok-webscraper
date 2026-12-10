#!/usr/bin/env python3
"""
Run the full pipeline: collect data -> extract features -> predict
Fixed version that handles Windows paths correctly.
"""
import os
import sys
import pandas as pd
import numpy as np
import joblib
import tldextract
import wordninja
import re
import json
import ast
import csv
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import dateparser
import pytz
from datetime import datetime
from pathlib import Path
import multiprocessing
from concurrent.futures import ProcessPoolExecutor
from tqdm import tqdm
tqdm.pandas()

# ─── CONFIG ──────────────────────────────────────────────────────────────
BASE_DIR = Path(r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\oracle\feature_data")
DOMAINS_CSV = Path(r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\oracle\test_domains.csv")
SCAM_URL = "shopping_annotated"

# Ranking data paths
CISCO_CSV = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\datasets\top-1m.csv"
MAJESTIC_CSV = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\datasets\majestic_million.csv"
TRANCO_CSV = r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\datasets\tranco_GQG5K.csv"

# ─── FEATURE EXTRACTION FUNCTIONS ───────────────────────────────────────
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

# Social media features from HTML
def extract_social_features_social_corrected(html, domain_name):
    soup = BeautifulSoup(html, 'html.parser')
    all_links = soup.find_all('a')
    PLACEHOLDERS = {'shopify', 'wix', 'yourpage', 'facebook', 'instagram', 'twitter', 'template'}
    social_patterns = {
        'facebook': r'facebook\.com/(?!(marketplace|pages|groups|events|watch|search|login|recover|help|policy|privacy|terms|messages|sharer|share|policy\.php))([a-zA-Z0-9\.]{3,})/?$',
        'instagram': r'instagram\.com/(?!(p/|reel/|explore/|accounts/|tags/|directory/|login/|signup/))([a-zA-Z0-9\._]{3,30})/?$',
    }
    features = {
        'facebook_profile_linked': 0, 'facebook_profile_valid': 0,
        'instagram_profile_linked': 0, 'instagram_profile_valid': 0,
        'social_link_matches_domain': 0
    }
    try:
        clean_domain = domain_name.split('.')[0].lower()
        for a_tag in all_links:
            href = a_tag.get('href', '').strip().lower()
            if not href or 'facebook.com' not in href and 'instagram.com' not in href:
                continue
            for platform, pattern in social_patterns.items():
                match = re.search(pattern, href)
                if match:
                    username = match.group(2)
                    features[f'{platform}_profile_linked'] = 1
                    if username not in PLACEHOLDERS:
                        features[f'{platform}_profile_valid'] = 1
                    if clean_domain in username or username in clean_domain:
                        features['social_link_matches_domain'] = 1
    except:
        features["error"] = 1
    return features

def extract_social_features_deepseek_additional(html, domain):
    soup = BeautifulSoup(html, 'html.parser')
    features = {
        'presence_of_contact_link': 0, 'num_mailto_links': 0, 'num_telephone_links': 0,
        'num_whatsapp_links': 0, 'review_system_linked': 0, 'has_app_store': 0,
        'has_review_widget': 0, 'num_links': 0, 'num_internal_links': 0,
        'num_external_links': 0, 'num_h1_h6_tags': 0, 'num_css_classes': 0,
        'num_css_ids': 0, 'num_distinct_html_tags': 0, 'num_img_tags': 0,
        'num_iframe_tags': 0, 'num_external_http_links': 0, 'num_external_https_links': 0,
        'num_links_with_ip': 0, 'presence_work_with_us_link': 0,
        'presence_cookie_consent_notice': 0, 'mailto_contact_free_provider': 0
    }
    contact_patterns = [
        re.compile(r'^mailto:', re.I), re.compile(r'^tel:', re.I),
        re.compile(r'^https?://(www\.)?(wa\.me|api\.whatsapp\.com)/', re.I)
    ]
    review_platform_domains = ['trustpilot.com', 'sitejabber.com', 'g2.com', 'capterra.com',
        'glassdoor.com', 'yelp.com', 'bbb.org', 'consumeraffairs.com',
        'resellerratings.com', 'reviews.io', 'feefo.com']
    review_widget_patterns = [
        re.compile(r'trustpilot', re.I), re.compile(r'g2[-_]review', re.I),
        re.compile(r'sitejabber[-_]widget', re.I), re.compile(r'rating[-_]?widget', re.I),
        re.compile(r'review(s)?[-_]?widget', re.I), re.compile(r'(customer|product)[-_]?reviews', re.I),
        re.compile(r'star[-_]?rating', re.I)
    ]
    try:
        all_links = soup.find_all('a')
        features['num_links'] = len(all_links)
        external_http, external_https = 0, 0
        ipv4_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}(:\d+)?$')
        for a_tag in all_links:
            href = a_tag.get('href', '')
            href_lower = href.lower()
            parsed_href = urlparse(href)
            parsed_domain = parsed_href.netloc.lower()
            for pattern in contact_patterns:
                if pattern.match(href):
                    features['presence_of_contact_link'] = 1
            if any(domain in parsed_domain for domain in review_platform_domains):
                features['review_system_linked'] = 1
            if href.startswith('http://'):
                external_http += 1
            elif href.startswith('https://'):
                external_https += 1
            if href.startswith(('http://', 'https://')):
                netloc = parsed_href.netloc.split(':')[0]
                if ipv4_pattern.match(netloc):
                    features['num_links_with_ip'] += 1
            if href_lower.startswith('mailto:'):
                features['num_mailto_links'] += 1
                email_content = href_lower.partition('mailto:')[2].split('?')[0]
                emails = email_content.split(',')
                for email in emails:
                    email = email.strip()
                    if "@" in email:
                        _, provider = email.split("@", 1)
                        if provider.lower() in FREE_EMAIL_PROVIDERS:
                            features['mailto_contact_free_provider'] = 1
            elif href_lower.startswith('tel:'):
                features['num_telephone_links'] += 1
            elif 'wa.me' in href_lower or 'api.whatsapp.com' in href_lower:
                features['num_whatsapp_links'] += 1
            link_text = a_tag.get_text().lower()
            if re.search(r'work\s*with\s*us|careers', link_text, re.I):
                features['presence_work_with_us_link'] = 1
        features['num_external_http_links'] = external_http
        features['num_external_https_links'] = external_https
        features['num_external_links'] = external_http + external_https
        features['num_internal_links'] = features['num_links'] - features['num_external_links']
        for iframe in soup.find_all('iframe'):
            src = iframe.get('src', '')
            if any(domain in src for domain in review_platform_domains):
                features['has_review_widget'] = 1
                break
        if not features['has_review_widget']:
            for script in soup.find_all('script'):
                src = script.get('src', '')
                if any(domain in src for domain in review_platform_domains):
                    features['has_review_widget'] = 1
                    break
        features['num_h1_h6_tags'] = len(soup.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'h6']))
        features['num_img_tags'] = len(soup.find_all('img'))
        features['num_iframe_tags'] = len(soup.find_all('iframe'))
        classes = set()
        ids = set()
        for element in soup.find_all():
            classes.update(element.get('class', []))
            element_id = element.get('id')
            if element_id:
                ids.add(element_id)
        features['num_css_classes'] = len(classes)
        features['num_css_ids'] = len(ids)
        features['num_distinct_html_tags'] = len({tag.name for tag in soup.find_all()})
        cookie_keywords = ['cookie', 'consent', 'gdpr']
        cookie_elements = soup.find_all(
            lambda tag: any(keyword in tag.get_text().lower() for keyword in cookie_keywords) or
                        any(keyword in str(tag.attrs).lower() for keyword in cookie_keywords)
        )
        features['presence_cookie_consent_notice'] = 1 if cookie_elements else 0
    except Exception as e:
        features["error"] = 1
    return features

TRUSTPILOT_DOMAINS = {"trustpilot.com", "www.trustpilot.com"}
def extract_trustpilot_present(html: str) -> int:
    if not html or not isinstance(html, str):
        return 0
    h = html.lower()
    if "trustpilot" not in h:
        return 0
    for m in re.finditer(r'href\s*=\s*["\']([^"\']+)["\']', h):
        url = m.group(1)
        try:
            netloc = urlparse(url).netloc.lower()
            if netloc in TRUSTPILOT_DOMAINS or netloc.endswith(".trustpilot.com"):
                return 1
        except Exception:
            continue
    widget_markers = ["trustpilot-widget", "tp-widget", "widget.trustpilot.com", "trustbox", "data-trustpilot"]
    if any(x in h for x in widget_markers):
        return 1
    return 0

def extract_social_features_enhanced(html_source):
    features = {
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
    soup = BeautifulSoup(html_source, 'html.parser')
    html_text = soup.get_text().lower()
    # Verified Purchase Badges
    verified_badges = set()
    for tag in soup.find_all(['div', 'span', 'img']):
        classes = ' '.join(tag.get('class', [])).lower()
        alt_text = tag.get('alt', '').lower()
        aria_label = tag.get('aria-label', '').lower()
        tag_text = tag.get_text().lower()
        if any(kw in classes for kw in ['verified', 'purchase']):
            verified_badges.add(tag)
        elif 'verified purchase' in alt_text or 'verified buyer' in tag_text:
            verified_badges.add(tag)
        elif 'verified' in aria_label or 'purchase' in aria_label:
            verified_badges.add(tag)
    features['verified_purchase_badges'] = len(verified_badges)
    # Secure Payment Gateway
    secure_keywords = ['secure payment', 'ssl', 'https', 'encrypted']
    secure_payment_signals = []
    for keyword in secure_keywords:
        secure_payment_signals.extend(soup.find_all(string=lambda s: s and keyword in s.lower()))
    features['secure_payment_gateway'] = 1 if secure_payment_signals else 0
    # Privacy Policy
    privacy_links = soup.find_all('a', href=re.compile(r'privacy', re.I))
    privacy_links += [a for a in soup.find_all('a') if 'privacy' in a.get_text().lower()]
    features['presence_privacy_policy'] = 1 if privacy_links else 0
    # Terms & Conditions
    terms_links = soup.find_all('a', href=re.compile(r'terms|conditions', re.I))
    terms_links += [a for a in soup.find_all('a') if 'terms and conditions' in a.get_text().lower()]
    features['presence_terms_conditions'] = 1 if terms_links else 0
    # Broken Images
    broken_images = 0
    for img in soup.find_all('img'):
        src = img.get('src', '').strip().lower()
        if not src or any(bad in src for bad in ['placeholder', 'example', 'noimage']):
            broken_images += 1
    features['broken_images'] = broken_images
    # Shopping Cart
    cart_elements = soup.find_all(lambda tag:
        ((tag.name in ['a', 'button']) and
         ((tag.get('href') and 'cart' in tag.get('href').lower()) or ('cart' in tag.get_text().lower()))) or
        (tag.get('id') and 'cart' in tag.get('id').lower()) or
        (any('cart' in token for token in tag.get('class', [])))
    )
    features['has_shopping_cart'] = 1 if cart_elements else 0
    # Checkout Process
    checkout_elements = soup.find_all(lambda tag:
        ((tag.name in ['a', 'button']) and
         ((tag.get('href') and 'checkout' in tag.get('href').lower()) or ('checkout' in tag.get_text().lower()))) or
        (tag.name == 'form' and tag.get('action') and 'checkout' in tag.get('action').lower())
    )
    features['has_checkout_process'] = 1 if checkout_elements else 0
    # Product Schema
    has_product = False
    has_price = False
    for script in soup.find_all('script', {'type': 'application/ld+json'}):
        try:
            data = json.loads(script.string)
            data_list = data if isinstance(data, list) else [data]
            for item in data_list:
                if isinstance(item, dict) and item.get('@type') == 'Product':
                    has_product = True
                    offers = item.get('offers', {})
                    if isinstance(offers, list) and offers:
                        offers = offers[0]
                    if isinstance(offers, dict) and 'price' in offers:
                        has_price = True
        except Exception:
            continue
    features['has_product_schema'] = int(has_product)
    features['has_price_schema'] = int(has_price)
    # Stock Indicator
    stock_elements = soup.find_all(string=re.compile(r'in stock|out of stock|only\s*\d+\s*left', re.I))
    features['has_stock_indicator'] = 1 if stock_elements else 0
    # Size Guide
    size_guide = soup.find_all(lambda tag:
        (tag.name == 'a' and (tag.get('href') and 'size' in tag.get('href').lower())) or
        ('size guide' in tag.get_text().lower())
    )
    features['has_size_guide'] = 1 if size_guide else 0
    # Return/Shipping
    return_policy = soup.find_all(lambda tag: (
        (tag.name == 'a' and ((tag.get('href') and 'return' in tag.get('href').lower()) or ('return policy' in tag.get_text().lower()))) or
        ('refund' in tag.get_text().lower())
    ))
    shipping_info = soup.find_all(lambda tag: (
        (tag.name == 'a' and ((tag.get('href') and 'shipping' in tag.get('href').lower()) or ('shipping info' in tag.get_text().lower()))) or
        ('delivery' in tag.get_text().lower())
    ))
    features['has_return_policy'] = 1 if return_policy else 0
    features['has_shipping_info'] = 1 if shipping_info else 0
    # Social Share Buttons
    social_share = soup.find_all('a', href=re.compile(
        r'facebook\.com/sharer|twitter\.com/intent/tweet|linkedin\.com/share|pinterest|reddit', re.I))
    features['social_share_buttons'] = len(social_share)
    # Social Follower Count
    follower_texts = soup.find_all(string=re.compile(
        r'\b\d+([.,]?\d+)?\s*(million|m|thousand|k)?\s*(followers|likes|fans)\b', re.I))
    features['social_follower_count'] = 1 if follower_texts else 0
    # Social Engagement Widgets
    social_widgets = soup.find_all(lambda tag:
        ((tag.name in ['iframe', 'script']) and
         any(platform in (tag.get('src') or '').lower() for platform in ['facebook', 'twitter', 'instagram', 'pinterest', 'reddit']))
    )
    features['social_engagement_widgets'] = 1 if social_widgets else 0
    # Consistent Structure
    class_counts = {}
    for tag in soup.find_all(class_=True):
        for cls in tag.get('class'):
            cls = cls.lower()
            class_counts[cls] = class_counts.get(cls, 0) + 1
    repeated_classes = [cls for cls, count in class_counts.items() if count > 1]
    features['has_consistent_structure'] = 1 if len(repeated_classes) > 3 else 0
    # Trust Badges
    ssl_badges = soup.find_all('img', alt=re.compile(r'ssl|secure', re.I))
    features['ssl_trust_badges'] = len(ssl_badges)
    payment_badges = soup.find_all('img', alt=re.compile(r'visa|mastercard|amex|paypal', re.I))
    features['payment_trust_badges'] = len(payment_badges)
    security_badges = soup.find_all('img', alt=re.compile(r'mcafee|norton|bbb', re.I))
    features['security_trust_badges'] = len(security_badges)
    # Common Trust Signals
    trust_text = soup.find_all(string=re.compile(r'trusted by|secure checkout|100%\s*safety|money back', re.I))
    features['common_trust_signals'] = 1 if trust_text else 0
    # Contact Form
    forms = soup.find_all('form')
    for form in forms:
        inputs = form.find_all('input')
        textareas = form.find_all('textarea')
        has_email = any((input_.get('type') == 'email' or 'email' in (input_.get('name') or '').lower()) for input_ in inputs)
        has_phone = any((input_.get('type') == 'tel' or 'phone' in (input_.get('name') or '').lower()) for input_ in inputs)
        if (has_email or has_phone) and textareas:
            features['has_contact_form'] = 1
            break
    # Physical Address
    address_pattern = re.compile(r'\d{1,5}\s+\w+(\s+\w+)*\s+(st|street|rd|road|ave|avenue|blvd|boulevard|lane|ln|suite|ste|apt)\b', re.I)
    addresses = soup.find_all(string=address_pattern)
    features['has_physical_address'] = 1 if addresses else 0
    # Business Hours
    hours_pattern = re.compile(r'\b(24/7|open\s+24\s*hours|mon[-\s]?fri|hours|opening|closing)\b', re.I)
    hours_elements = soup.find_all(string=hours_pattern)
    features['has_business_hours'] = 1 if hours_elements else 0
    # Valid Email
    email_regex = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
    emails = email_regex.findall(html_text)
    valid_emails = [email for email in emails if all(substr not in email.lower() for substr in ['example', 'test'])]
    features['has_valid_email'] = 1 if valid_emails else 0
    # Valid Phone
    phone_regex = re.compile(r'(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}')
    phones = phone_regex.findall(html_text)
    valid_phones = [phone for phone in phones if not re.search(r'0{3}[-.\s]?0{3}[-.\s]?0{4}', phone)]
    features['has_valid_phone'] = 1 if valid_phones else 0
    return features

# Multiprocessing helper functions
# Global references for multiprocessing (set in main())
_domain_master_dns = None
_domain_master_whois = None
_html_df_global = None

def set_globals(dns_dict, whois_dict, html_df):
    global _domain_master_dns, _domain_master_whois, _html_df_global
    _domain_master_dns = dns_dict
    _domain_master_whois = whois_dict
    _html_df_global = html_df

def process_dns(domain):
    try:
        parsed = parse_dns_records_for_features(_domain_master_dns.get(domain, []))
        return (domain, parsed, None)
    except Exception as e:
        return (domain, None, e)

def process_whois(domain):
    try:
        parsed = extract_whois_attributes(domain, _domain_master_whois.get(domain, {}))
        return (domain, parsed, None)
    except Exception as e:
        return (domain, None, e)

def process_html_social(domain):
    matching_rows = _html_df_global[_html_df_global['domain'] == domain]
    if matching_rows.empty:
        return {"error": 2}
    html_path = matching_rows['html_path'].values[0]
    if pd.isna(html_path) or not isinstance(html_path, str):
        return {"error": 2}
    if not os.path.exists(html_path):
        return {"error": 2}
    try:
        with open(html_path, "r", encoding='utf-8', errors='ignore') as file:
            html = file.read()
        parsed = extract_social_features_social_corrected(html, domain)
        return parsed
    except Exception as e:
        return {"error": str(e)}

def process_html_additional(domain):
    matching_rows = _html_df_global[_html_df_global['domain'] == domain]
    if matching_rows.empty:
        return {"error": 2}
    html_path = matching_rows['html_path'].values[0]
    if pd.isna(html_path) or not isinstance(html_path, str):
        return {"error": 2}
    if not os.path.exists(html_path):
        return {"error": 2}
    try:
        with open(html_path, "r", encoding="utf-8", errors="ignore") as file:
            html = file.read()
        parsed = extract_social_features_deepseek_additional(html, domain)
        parsed["trustpilot_present"] = extract_trustpilot_present(html)
        return parsed
    except Exception as e:
        return {"error": str(e)}

def process_html_enhanced(domain):
    matching_rows = _html_df_global[_html_df_global['domain'] == domain]
    if matching_rows.empty:
        return {"error": 2}
    html_path = matching_rows['html_path'].values[0]
    if pd.isna(html_path) or not isinstance(html_path, str):
        return {"error": 2}
    if not os.path.exists(html_path):
        return {"error": 2}
    try:
        with open(html_path, "r", encoding="utf-8", errors="ignore") as file:
            html = file.read()
        parsed = extract_social_features_enhanced(html)
        return parsed
    except Exception as e:
        return {"error": str(e)}

def unpack_html_info(x):
    if pd.isna(x):
        return {"reachable": 0, "html_path": None}
    if isinstance(x, str) and x.strip().startswith("{") and "reachable" in x:
        try:
            d = ast.literal_eval(x)
            return d if isinstance(d, dict) else {"reachable": 0, "html_path": None}
        except Exception:
            return {"reachable": 0, "html_path": None}
    return {"reachable": 1, "html_path": x}

def safe_parse_list(x):
    if pd.isna(x): return []
    if isinstance(x, list): return x
    try:
        v = ast.literal_eval(str(x))
        return v if isinstance(v, list) else [v]
    except Exception:
        return [str(x)]

def label_to_binary(label):
    if label in ('fraudulent_supported', 'likely_fraudulent'):
        return 1
    elif label in ('legitimate_supported',):
        return 0
    return None


def main():
    # ─── LOAD RANKING DATA ──────────────────────────────────────────────────
    print("Loading ranking data...")
    df_cisco = pd.read_csv(CISCO_CSV, names=['ranking','domain'])
    dict_cisco = dict(zip(df_cisco['domain'], df_cisco['ranking']))

    df_majestic = pd.read_csv(MAJESTIC_CSV)
    dict_majestic = dict(zip(df_majestic['Domain'], df_majestic['GlobalRank']))
    dict_majestic_tldrank = dict(zip(df_majestic['Domain'], df_majestic['TldRank']))
    dict_majestic_refsubnets = dict(zip(df_majestic['Domain'], df_majestic['RefSubNets']))
    dict_majestic_refips = dict(zip(df_majestic['Domain'], df_majestic['RefIPs']))

    max_tldmajestic = max(dict_majestic_tldrank.values()) + 1
    max_cisco = len(dict_cisco) + 1
    max_majestic = len(dict_majestic) + 1

    df_tranco = pd.read_csv(TRANCO_CSV)
    if {"domain", "rank"}.issubset(df_tranco.columns):
        dict_tranco = dict(zip(df_tranco["domain"], df_tranco["rank"]))
    elif {"Domain", "Rank"}.issubset(df_tranco.columns):
        dict_tranco = dict(zip(df_tranco["Domain"], df_tranco["Rank"]))
    else:
        dict_tranco = dict(zip(df_tranco.iloc[:, 1], df_tranco.iloc[:, 0]))
    max_tranco = len(dict_tranco) + 1

    print(f"  Cisco: {len(dict_cisco)}, Majestic: {len(dict_majestic)}, Tranco: {len(dict_tranco)}")

    # ─── LOAD COLLECTED DATA ────────────────────────────────────────────────
    print("Loading collected data...")
    domains_df = pd.read_csv(DOMAINS_CSV)
    domains_df = domains_df.dropna(subset=["domain"]).astype({"domain": "string"}).drop_duplicates(subset=["domain"]).reset_index(drop=True)

    dns_df = pd.read_csv(BASE_DIR / "dns_data.csv")
    whois_df = pd.read_csv(BASE_DIR / "whois_data.csv")

    # Read html_data.csv with proper CSV parsing (handles nested quotes/commas)
    html_rows = []
    with open(BASE_DIR / "html_data.csv", 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        header = next(reader)
        for row in reader:
            html_rows.append({'domain': row[0], 'html_path_raw': row[1]})

    html_df = pd.DataFrame(html_rows)
    print(f"  dns_data: {len(dns_df)} rows")
    print(f"  whois_data: {len(whois_df)} rows")
    print(f"  html_data: {len(html_df)} rows")

    # ─── PARSE HTML DATA ────────────────────────────────────────────────────
    info = html_df["html_path_raw"].apply(unpack_html_info)
    html_df["reachable"] = info.apply(lambda d: d.get("reachable", 0))
    html_df["final_url"] = info.apply(lambda d: d.get("final_url"))
    html_df["http_status"] = info.apply(lambda d: d.get("http_status"))
    html_df["error"] = info.apply(lambda d: d.get("error"))
    html_df["rendered_html_path"] = info.apply(lambda d: d.get("html_path"))
    html_df["html_path"] = html_df["rendered_html_path"]

    # Filter: keep ONLY domains where HTML file actually exists
    def html_file_exists(row):
        p = row["html_path"]
        if not isinstance(p, str) or not p.strip():
            return False
        return os.path.exists(p)

    print("Checking HTML file existence...")
    html_df["file_exists"] = html_df.progress_apply(html_file_exists, axis=1)
    reachable_domains = set(html_df.loc[html_df["file_exists"], "domain"].astype(str))
    print(f"  Domains with HTML files: {len(reachable_domains)}")

    # Sync all dataframes
    domains_df = domains_df[domains_df["domain"].astype(str).isin(reachable_domains)].reset_index(drop=True)
    dns_df = dns_df[dns_df["domain"].astype(str).isin(reachable_domains)].reset_index(drop=True)
    whois_df = whois_df[whois_df["domain"].astype(str).isin(reachable_domains)].reset_index(drop=True)
    html_df = html_df[html_df["domain"].astype(str).isin(reachable_domains)].reset_index(drop=True)

    print(f"  Domains kept after filter: {len(domains_df)}")

    df = domains_df.copy()
    domain_index_map = dict(zip(df['domain'], df.index))

    # ─── CONVERT DNS DATA ───────────────────────────────────────────────────
    print("Converting DNS data...")
    domain_master_dns = {}
    for _, row in dns_df.iterrows():
        domain = row['domain']
        dns_records = []
        for col in ['A', 'MX', 'NS', 'TXT', 'AAAA', 'CNAME', 'DNAME', 'HINFO', 'RP', 'SOA', 'CAA']:
            if col in row.index and pd.notna(row[col]):
                val = row[col]
                if isinstance(val, str) and val.startswith('['):
                    try:
                        records = ast.literal_eval(val)
                        if not isinstance(records, list):
                            records = [records]
                        for rec in records:
                            dns_records.append({'type': col, 'data': str(rec)})
                    except:
                        pass
                else:
                    dns_records.append({'type': col, 'data': str(val)})
        domain_master_dns[domain] = dns_records

    # ─── CONVERT WHOIS DATA ─────────────────────────────────────────────────
    print("Converting WHOIS data...")
    domain_master_whois = {}
    for _, row in whois_df.iterrows():
        domain = row['domain']
        privacy_guess = row.get('privacy_protected_guess', np.nan)
        is_private = (not pd.isna(privacy_guess)) and float(privacy_guess) == 1.0
        emails = safe_parse_list(row.get('whois_emails', np.nan))
        email_for_features = None if is_private else (emails[0] if len(emails) > 0 else None)
        country_guess = row.get('registrant_country_guess', np.nan)
        country_for_features = None if is_private else (None if pd.isna(country_guess) else str(country_guess))

        whois_data = {
            'dates': {
                'created': row['creation_date'] if pd.notna(row.get('creation_date')) else None,
                'expiry': row['expiration_date'] if pd.notna(row.get('expiration_date')) else None,
            },
            'registrar': {'name': row['registrar'] if pd.notna(row.get('registrar')) else None},
            'contacts': {'registrant': {'country': country_for_features, 'email': email_for_features} if not is_private else {}},
            "privacy_protected_guess": int(is_private) if not pd.isna(privacy_guess) else None,
        }
        domain_master_whois[domain] = whois_data

    print(f"  Converted {len(domain_master_dns)} DNS records")
    print(f"  Converted {len(domain_master_whois)} WHOIS records")

    # Set globals for multiprocessing
    set_globals(domain_master_dns, domain_master_whois, html_df)

    # ─── PROCESS FEATURES ───────────────────────────────────────────────────
    print("Processing features...")

    # DNS features
    num_processes = min(20, multiprocessing.cpu_count())
    domains = list(df['domain'].to_list())
    with multiprocessing.Pool(processes=num_processes) as pool:
        for domain, parsed, error in tqdm(pool.imap(process_dns, domains), total=len(domains)):
            if error is None:
                for feature in parsed:
                    row_idx = domain_index_map[domain]
                    df.at[row_idx, feature] = parsed[feature]

    # WHOIS features
    with multiprocessing.Pool(processes=num_processes) as pool:
        for domain, parsed, error in tqdm(pool.imap(process_whois, domains), total=len(domains)):
            if error is None:
                for feature in parsed:
                    row_idx = domain_index_map[domain]
                    df.at[row_idx, feature] = parsed[feature]

    # Exhaustive WHOIS
    print("Adding exhaustive WHOIS features...")
    for domain in tqdm(domains):
        if domain in domain_master_whois:
            parsed = extract_whois_features_exhaustive(domain_master_whois[domain])
            for feature in parsed:
                row_idx = domain_index_map[domain]
                df.at[row_idx, feature] = parsed[feature]

    # URL features
    print("Processing URL features...")
    for domain in tqdm(domains):
        row_idx = domain_index_map[domain]
        parsed = extract_url_features(domain)
        for feature in parsed:
            df.loc[row_idx, feature] = parsed[feature]
        df.loc[row_idx, 'cheap_tld'] = is_cheap_tld(domain)
        df.loc[row_idx, 'domain_subwords'] = len(wordninja.split(domain)) - 1

    # HTML features - sequential (only 145 domains, parallel overhead not worth it)
    print("Processing HTML social features...")
    for domain in tqdm(domains):
        parsed = process_html_social(domain)
        if 'error' not in parsed:
            row_idx = domain_index_map[domain]
            for feature, value in parsed.items():
                df.loc[row_idx, feature] = value

    print("Processing HTML additional features...")
    for domain in tqdm(domains):
        parsed = process_html_additional(domain)
        if 'error' not in parsed:
            row_idx = domain_index_map[domain]
            for feature, value in parsed.items():
                df.loc[row_idx, feature] = value

    print("Processing HTML enhanced features...")
    for domain in tqdm(domains):
        parsed = process_html_enhanced(domain)
        if 'error' not in parsed:
            row_idx = domain_index_map[domain]
            for feature, value in parsed.items():
                df.loc[row_idx, feature] = value

    # Ranking features
    print("Adding ranking features...")
    for domain in tqdm(domains):
        row_idx = domain_index_map[domain]
        df.at[row_idx, 'majestic_refips'] = dict_majestic_refips.get(domain, 1)
        df.at[row_idx, 'majestic_refsubnets'] = dict_majestic_refsubnets.get(domain, 1)
        df.at[row_idx, 'majestic_tldrank'] = dict_majestic_tldrank.get(domain, max_tldmajestic)
        df.at[row_idx, 'majestic'] = dict_majestic.get(domain, max_majestic)
        df.at[row_idx, 'cisco'] = dict_cisco.get(domain, max_cisco)
        df.at[row_idx, 'tranco'] = dict_tranco.get(domain, max_tranco)

    # Trustpilot
    df['trustpilot_present'] = 0

    # ─── SAVE RAW FEATURES ──────────────────────────────────────────────────
    print("Saving raw features...")
    boolean_cols = [
        'dns_has_mx', 'dns_has_cname', 'dns_has_dname', 'dns_has_hinfo',
        'dns_has_aaaa', 'dns_has_ns', 'dns_has_rp', 'dns_has_soa', 'dns_has_txt',
        'url_has_hyphen', 'url_has_digit', 'is_cheap_registrar',
        'privacy_protected', 'free_email_provider'
    ]
    for col in boolean_cols:
        if col in df.columns:
            df[col] = df[col].fillna(0).astype(int)

    for col in ["tld", "registrar_name", "registrar_country", "registrant_country", "domain_category"]:
        if col in df.columns:
            df[col] = df[col].fillna("UnKnown").astype(str)
        else:
            df[col] = "UnKnown"

    df["label"] = 0
    raw_out = BASE_DIR / f"raw_features_{SCAM_URL}.csv"
    df.to_csv(raw_out, index=False)
    print(f"  Saved raw features to: {raw_out}")

    # ─── LOAD MODEL & PREDICT ──────────────────────────────────────────────
    print("Loading model...")
    bundle = joblib.load("oracle/oracle_pipeline.pkl")
    pipeline = bundle["pipeline"]
    feature_cols = bundle["feature_cols"]

    print(f"Model expects {len(feature_cols)} features")
    missing = [c for c in feature_cols if c not in df.columns]
    print(f"Missing features: {len(missing)}")
    for c in missing:
        df[c] = 0

    # Handle categoricals
    for col in ["tld", "registrar_name", "registrar_country", "registrant_country", "domain_category"]:
        if col in df.columns:
            df[col] = df[col].fillna("UnKnown").astype(str)
        else:
            df[col] = "UnKnown"

    X_test = df[feature_cols].fillna(0)

    print("Making predictions...")
    proba = pipeline.predict_proba(X_test)[:, 1]
    pred = (proba >= 0.85).astype(int)

    # ─── EVALUATE ───────────────────────────────────────────────────────────
    # Load ground truth
    gt_map = {}
    with open(r"C:\Users\aduon\Documents\GitHub\tiktok-webscraper\shopping-annotated-domains.md", 'r') as f:
        content = f.read()
    for line in content.strip().split('\n'):
        if line.startswith('| D'):
            parts = [p.strip() for p in line.split('|')]
            if len(parts) >= 5:
                gt_map[parts[2]] = parts[3]

    results = pd.DataFrame({
        'domain': domains,
        'fraud_probability': proba,
        'is_fraud': pred,
    })
    results['true_label'] = results['domain'].map(gt_map)
    results['true_binary'] = results['true_label'].apply(label_to_binary)

    eval_df = results.dropna(subset=['true_binary'])
    tp = ((eval_df['true_binary'] == 1) & (eval_df['is_fraud'] == 1)).sum()
    tn = ((eval_df['true_binary'] == 0) & (eval_df['is_fraud'] == 0)).sum()
    fp = ((eval_df['true_binary'] == 0) & (eval_df['is_fraud'] == 1)).sum()
    fn = ((eval_df['true_binary'] == 1) & (eval_df['is_fraud'] == 0)).sum()
    total = len(eval_df)

    print(f"\n{'='*60}")
    print(f"FULL PIPELINE RESULTS (with DNS/WHOIS/HTML features)")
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

    print(f"\n--- False Positives (Benign predicted as Fraud) ---")
    fp_domains = eval_df[(eval_df['true_binary'] == 0) & (eval_df['is_fraud'] == 1)]
    for _, r in fp_domains.iterrows():
        print(f"  {r['domain']:<40} p={r['fraud_probability']:.4f} true={r['true_label']}")

    print(f"\n--- False Negatives (Fraud predicted as Benign) ---")
    fn_domains = eval_df[(eval_df['true_binary'] == 1) & (eval_df['is_fraud'] == 0)]
    for _, r in fn_domains.iterrows():
        print(f"  {r['domain']:<40} p={r['fraud_probability']:.4f} true={r['true_label']}")

    results.to_csv(BASE_DIR / "full_pipeline_results.csv", index=False)
    print(f"\nResults saved to {BASE_DIR / 'full_pipeline_results.csv'}")


if __name__ == '__main__':
    main()