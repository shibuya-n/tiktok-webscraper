#!/usr/bin/env python3
"""
ML Oracle Runner using ONNX model with cached features.

This replaces the heuristic oracle in production with the full ML model.
Features are cached per domain (TTL-based) to avoid re-extraction on every scan.

Usage:
    from oracle_ml_runner import MLOracleRunner
    runner = MLOracleRunner()
    results = runner.score({"example.com", "shop-deals.xyz"})
    # results[domain] -> {"prob": 0.93, "is_fraud": True} or None
"""

from __future__ import annotations

import json
import os
import re
import time
import pickle
import ast
import csv
from pathlib import Path
from typing import Dict, List, Optional, Set
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_EXCEPTION

import numpy as np
import pandas as pd
import onnxruntime as ort
import tldextract
import wordninja
import dns.resolver
import whois
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import dateparser
import pytz
from datetime import datetime

from config import (
    ML_ORACLE_CACHE, ML_ORACLE_FEATURE_CACHE, ML_ORACLE_CACHE_TTL_DAYS,
    ML_ORACLE_FEATURE_TTL_DAYS, ML_ORACLE_THRESHOLD, ML_ORACLE_ONNX,
    ORACLE_FEATURE_BASE_DIR, ORACLE_CISCO_CSV, ORACLE_MAJESTIC_CSV, ORACLE_TRANCO_CSV
)

# ─── CONFIG ──────────────────────────────────────────────────────────────
CACHE_FILE = Path(ML_ORACLE_CACHE)
FEATURE_CACHE_FILE = Path(ML_ORACLE_FEATURE_CACHE)
CACHE_TTL_S = ML_ORACLE_CACHE_TTL_DAYS * 24 * 3600          # re-score a domain after 7 days
FEATURE_TTL_S = ML_ORACLE_FEATURE_TTL_DAYS * 24 * 3600       # re-extract features after 30 days
THRESHOLD = ML_ORACLE_THRESHOLD                     # fraud threshold (optimized for F1 on validation set)

# Model path
ONNX_MODEL_PATH = Path(ML_ORACLE_ONNX)

# Pre-collected data paths (from extract_images.py)
PRECOLLECTED_BASE = ORACLE_FEATURE_BASE_DIR
DNS_CSV = PRECOLLECTED_BASE / "dns_data.csv"
WHOIS_CSV = PRECOLLECTED_BASE / "whois_data.csv"
HTML_CSV = PRECOLLECTED_BASE / "html_data.csv"
HTML_DIR = PRECOLLECTED_BASE / "html"

# Domains the oracle should never be pointed at (social platforms etc.).
SKIP_DOMAINS = {
    "youtube", "youtu", "tiktok", "facebook", "instagram",
    "pinterest", "twitter", "x", "linkedin",
}

# Cheap TLDs often used by scammers
CHEAP_TLDS = {
    '.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc', '.club',
    '.online', '.site', '.website', '.space', '.tech', '.store', '.fun',
    '.buzz', '.live', '.click', '.bid', '.loan', '.racing', '.win', '.work',
    '.party', '.date', '.trade', '.review', '.science', '.stream', '.download',
}

# Known legitimate platforms (low risk) - supports subdomain matching
LEGIT_PLATFORMS = {
    'shopify.com', 'myshopify.com', 'etsy.com', 'amazon.com', 'amzn.to',
    'ebay.com', 'aliexpress.com', 'temu.com', 'shein.com', 'wish.com',
    'bigcartel.com', 'square.site', 'gumroad.com',
    'linktr.ee', 'linktree.com', 'bio.link', 'beacons.ai', 'beacons.page',
    'campsite.bio', 'lnk.bio', 'carrd.co', 'linkin.bio', 'milkshake.app',
    'solo.to', 'taplink.cc', 'shorby.com', 'koji.to', 'linkpop.com',
    'znlnk.com', 'ffm.to', 'tr.ee',
    'instagram.com', 'facebook.com', 'fb.com', 'youtube.com', 'youtu.be',
    'twitter.com', 'x.com', 'pinterest.com', 'reddit.com', 'twitch.tv',
    'discord.gg', 'discord.com',
    'wa.me', 'whatsapp.com', 'api.whatsapp.com', 't.me', 'telegram.me',
    'telegram.org', 'm.me', 'line.me', 'snapchat.com', 'zalo.me', 'viber.com', 'kakao.com',
}

# Domains that are legitimate platform bases (matches subdomains like shop.myshopify.com)
LEGIT_PLATFORM_BASES = {
    'myshopify.com', 'shopify.com', 'linktr.ee', 'linktree.com', 'bio.link',
    'beacons.ai', 'beacons.page', 'campsite.bio', 'carrd.co', 'milkshake.app',
    'solo.to', 'taplink.cc', 'shorby.com', 'koji.to', 'linkpop.com',
    'znlnk.com', 'ffm.to', 'tr.ee', 'square.site',
}

# URL shorteners (moderate risk - hide destination)
URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly',
    'rebrand.ly', 'shorturl.at', 'buff.ly',
}

# Suspicious keywords in domain
SUSPICIOUS_KEYWORDS = {
    'shop', 'store', 'buy', 'sale', 'discount', 'deal', 'offer', 'cheap',
    'free', 'win', 'prize', 'gift', 'reward', 'bonus', 'cash', 'money',
    'invest', 'profit', 'earn', 'income', 'rich', 'wealth', 'luxury',
    'brand', 'original', 'authentic', 'genuine', 'official', 'verified',
    'limited', 'exclusive', 'vip', 'premium', 'pro', 'max', 'ultra',
    'crypto', 'bitcoin', 'btc', 'eth', 'nft', 'token', 'coin', 'wallet',
    'forex', 'trading', 'signal', 'binary', 'option', 'investment',
}

FREE_EMAIL_PROVIDERS = ["gmail.com", "mail.com", "hotmail.com", "outlook.com", "aol.com", "aim.com", "yahoo.com",
                     "icloud.com", "protonmail.com", "pm.com", "zoho.com", "yandex.com", "titan.com", "gmx.com",
                     "hubspot.com", "tutanota.com"]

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

TRUSTPILOT_DOMAINS = {"trustpilot.com", "www.trustpilot.com"}


# ─── RANKING DATA (loaded lazily, cached on instance) ──────────────────────
def _load_ranking_data() -> dict:
    """Load Cisco/Majestic/Tranco ranking data from CSV files (called once per process)."""
    print("[ML ORACLE] Loading ranking data...")
    df_cisco = pd.read_csv(ORACLE_CISCO_CSV, names=['ranking','domain'])
    dict_cisco = dict(zip(df_cisco['domain'], df_cisco['ranking']))

    df_majestic = pd.read_csv(ORACLE_MAJESTIC_CSV)
    dict_majestic = dict(zip(df_majestic['Domain'], df_majestic['GlobalRank']))
    dict_majestic_tldrank = dict(zip(df_majestic['Domain'], df_majestic['TldRank']))
    dict_majestic_refsubnets = dict(zip(df_majestic['Domain'], df_majestic['RefSubNets']))
    dict_majestic_refips = dict(zip(df_majestic['Domain'], df_majestic['RefIPs']))

    max_tldmajestic = max(dict_majestic_tldrank.values()) + 1
    max_cisco = len(dict_cisco) + 1
    max_majestic = len(dict_majestic) + 1

    df_tranco = pd.read_csv(ORACLE_TRANCO_CSV)
    if {"domain", "rank"}.issubset(df_tranco.columns):
        dict_tranco = dict(zip(df_tranco["domain"], df_tranco["rank"]))
    elif {"Domain", "Rank"}.issubset(df_tranco.columns):
        dict_tranco = dict(zip(df_tranco["Domain"], df_tranco["Rank"]))
    else:
        dict_tranco = dict(zip(df_tranco.iloc[:, 1], df_tranco.iloc[:, 0]))
    max_tranco = len(dict_tranco) + 1

    ranking_data = {
        'cisco': dict_cisco, 'max_cisco': max_cisco,
        'majestic': dict_majestic, 'max_majestic': max_majestic,
        'majestic_tldrank': dict_majestic_tldrank, 'max_tldmajestic': max_tldmajestic,
        'majestic_refsubnets': dict_majestic_refsubnets,
        'majestic_refips': dict_majestic_refips,
        'tranco': dict_tranco, 'max_tranco': max_tranco,
    }
    print(f"  [ML ORACLE] Cisco: {len(dict_cisco)}, Majestic: {len(dict_majestic)}, Tranco: {len(dict_tranco)}")
    return ranking_data


def _get_ranking_data() -> dict:
    """Get cached ranking data, loading on first call."""
    global _RANKING_DATA
    if _RANKING_DATA is None:
        _RANKING_DATA = _load_ranking_data()
    return _RANKING_DATA


# Module-level cache (loaded once per process)
_RANKING_DATA = None


# ─── FEATURE EXTRACTION FUNCTIONS ────────────────────────────────────────
def is_cheap_tld(domain: str) -> int:
    domain = domain.lower()
    for tld in CHEAP_TLDS:
        if domain.endswith(tld):
            return 1
    return 0


def is_legit_platform(domain: str) -> bool:
    if domain in LEGIT_PLATFORMS:
        return True
    for base in LEGIT_PLATFORM_BASES:
        if domain == base or domain.endswith('.' + base):
            return True
    return False


def _matches_domain(domain: str, domain_set: set) -> bool:
    """Check if domain matches any in the set (exact or subdomain)."""
    return any(domain == d or domain.endswith("." + d) for d in domain_set)


def parse_dns_records_for_features(dns_records: List[dict]) -> dict:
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


def extract_whois_attributes(rootdomain: str, whois_record: dict) -> dict:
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


def extract_whois_features_exhaustive(whois_data: dict) -> dict:
    features = {}
    created_date = whois_data.get('dates', {}).get('created')
    if created_date:
        try:
            dt = dateparser.parse(created_date)
            if dt and dt.tzinfo:
                dt = dt.astimezone(pytz.utc).replace(tzinfo=None)
            features['domain_registration_hour'] = dt.hour if dt else 0
        except Exception:
            features['domain_registration_hour'] = 0
    else:
        features['domain_registration_hour'] = 0

    registrar_info = whois_data.get('registrar', {})
    features['registrar_name'] = str(registrar_info.get('name')) if registrar_info.get('name') else 'UnKnown'
    features['is_cheap_registrar'] = any(
        cheap in str(features['registrar_name']).lower()
        for cheap in CHEAP_REGISTRARS
    ) if features['registrar_name'] != 'UnKnown' else False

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


def extract_url_features(domain: str) -> dict:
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


def extract_social_features_social_corrected(html: str, domain_name: str) -> dict:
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


def extract_social_features_deepseek_additional(html: str, domain: str) -> dict:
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
            if any(d in parsed_domain for d in review_platform_domains):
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
            if any(d in src for d in review_platform_domains):
                features['has_review_widget'] = 1
                break
        if not features['has_review_widget']:
            for script in soup.find_all('script'):
                src = script.get('src', '')
                if any(d in src for d in review_platform_domains):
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


def extract_social_features_enhanced(html_source: str) -> dict:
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

    secure_keywords = ['secure payment', 'ssl', 'https', 'encrypted']
    secure_payment_signals = []
    for keyword in secure_keywords:
        secure_payment_signals.extend(soup.find_all(string=lambda s: s and keyword in s.lower()))
    features['secure_payment_gateway'] = 1 if secure_payment_signals else 0

    privacy_links = soup.find_all('a', href=re.compile(r'privacy', re.I))
    privacy_links += [a for a in soup.find_all('a') if 'privacy' in a.get_text().lower()]
    features['presence_privacy_policy'] = 1 if privacy_links else 0

    terms_links = soup.find_all('a', href=re.compile(r'terms|conditions', re.I))
    terms_links += [a for a in soup.find_all('a') if 'terms and conditions' in a.get_text().lower()]
    features['presence_terms_conditions'] = 1 if terms_links else 0

    broken_images = 0
    for img in soup.find_all('img'):
        src = img.get('src', '').strip().lower()
        if not src or any(bad in src for bad in ['placeholder', 'example', 'noimage']):
            broken_images += 1
    features['broken_images'] = broken_images

    cart_elements = soup.find_all(lambda tag:
        ((tag.name in ['a', 'button']) and
         ((tag.get('href') and 'cart' in tag.get('href').lower()) or ('cart' in tag.get_text().lower()))) or
        (tag.get('id') and 'cart' in tag.get('id').lower()) or
        (any('cart' in token for token in tag.get('class', [])))
    )
    features['has_shopping_cart'] = 1 if cart_elements else 0

    checkout_elements = soup.find_all(lambda tag:
        ((tag.name in ['a', 'button']) and
         ((tag.get('href') and 'checkout' in tag.get('href').lower()) or ('checkout' in tag.get_text().lower()))) or
        (tag.name == 'form' and tag.get('action') and 'checkout' in tag.get('action').lower())
    )
    features['has_checkout_process'] = 1 if checkout_elements else 0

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

    stock_elements = soup.find_all(string=re.compile(r'in stock|out of stock|only\s*\d+\s*left', re.I))
    features['has_stock_indicator'] = 1 if stock_elements else 0

    size_guide = soup.find_all(lambda tag:
        (tag.name == 'a' and (tag.get('href') and 'size' in tag.get('href').lower())) or
        ('size guide' in tag.get_text().lower())
    )
    features['has_size_guide'] = 1 if size_guide else 0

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

    social_share = soup.find_all('a', href=re.compile(
        r'facebook\.com/sharer|twitter\.com/intent/tweet|linkedin\.com/share|pinterest|reddit', re.I))
    features['social_share_buttons'] = len(social_share)

    follower_texts = soup.find_all(string=re.compile(
        r'\b\d+([.,]?\d+)?\s*(million|m|thousand|k)?\s*(followers|likes|fans)\b', re.I))
    features['social_follower_count'] = 1 if follower_texts else 0

    social_widgets = soup.find_all(lambda tag:
        ((tag.name in ['iframe', 'script']) and
         any(platform in (tag.get('src') or '').lower() for platform in ['facebook', 'twitter', 'instagram', 'pinterest', 'reddit']))
    )
    features['social_engagement_widgets'] = 1 if social_widgets else 0

    class_counts = {}
    for tag in soup.find_all(class_=True):
        for cls in tag.get('class'):
            cls = cls.lower()
            class_counts[cls] = class_counts.get(cls, 0) + 1
    repeated_classes = [cls for cls, count in class_counts.items() if count > 3]
    features['has_consistent_structure'] = 1 if len(repeated_classes) > 3 else 0

    ssl_badges = soup.find_all('img', alt=re.compile(r'ssl|secure', re.I))
    features['ssl_trust_badges'] = len(ssl_badges)
    payment_badges = soup.find_all('img', alt=re.compile(r'visa|mastercard|amex|paypal', re.I))
    features['payment_trust_badges'] = len(payment_badges)
    security_badges = soup.find_all('img', alt=re.compile(r'mcafee|norton|bbb', re.I))
    features['security_trust_badges'] = len(security_badges)

    trust_text = soup.find_all(string=re.compile(r'trusted by|secure checkout|100%\s*safety|money back', re.I))
    features['common_trust_signals'] = 1 if trust_text else 0

    forms = soup.find_all('form')
    for form in forms:
        inputs = form.find_all('input')
        textareas = form.find_all('textarea')
        has_email = any((input_.get('type') == 'email' or 'email' in (input_.get('name') or '').lower()) for input_ in inputs)
        has_phone = any((input_.get('type') == 'tel' or 'phone' in (input_.get('name') or '').lower()) for input_ in inputs)
        if (has_email or has_phone) and textareas:
            features['has_contact_form'] = 1
            break

    address_pattern = re.compile(r'\d{1,5}\s+\w+(\s+\w+)*\s+(st|street|rd|road|ave|avenue|blvd|boulevard|lane|ln|suite|ste|apt)\b', re.I)
    addresses = soup.find_all(string=address_pattern)
    features['has_physical_address'] = 1 if addresses else 0

    hours_pattern = re.compile(r'\b(24/7|open\s+24\s*hours|mon[-\s]?fri|hours|opening|closing)\b', re.I)
    hours_elements = soup.find_all(string=hours_pattern)
    features['has_business_hours'] = 1 if hours_elements else 0

    email_regex = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
    emails = email_regex.findall(html_text)
    valid_emails = [email for email in emails if all(substr not in email.lower() for substr in ['example', 'test'])]
    features['has_valid_email'] = 1 if valid_emails else 0

    phone_regex = re.compile(r'(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}')
    phones = phone_regex.findall(html_text)
    valid_phones = [phone for phone in phones if not re.search(r'0{3}[-.\s]?0{3}[-.\s]?0{4}', phone)]
    features['has_valid_phone'] = 1 if valid_phones else 0

    return features


# ─── PRE-COLLECTED DATA LOADING ──────────────────────────────────────────

# Global references to pre-collected data (module-level, loaded once)
_PRECOLLECTED_DNS = None
_PRECOLLECTED_WHOIS_DICT = {}
_PRECOLLECTED_HTML = None


def _load_precollected_data():
    """Load pre-collected DNS/WHOIS/HTML data from extract_images.py output."""
    global _PRECOLLECTED_DNS, _PRECOLLECTED_WHOIS_DICT, _PRECOLLECTED_HTML
    if _PRECOLLECTED_DNS is not None:
        return  # already loaded
    try:
        _PRECOLLECTED_DNS = pd.read_csv(DNS_CSV)
        _load_whois_dict()
        html_rows = []
        with open(HTML_CSV, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            header = next(reader)  # skip header
            for row in reader:
                if len(row) >= 2:
                    html_rows.append({'domain': row[0], 'html_path': row[1]})
        _PRECOLLECTED_HTML = pd.DataFrame(html_rows)
        print(f"[ML ORACLE] Loaded pre-collected data: DNS={len(_PRECOLLECTED_DNS)}, WHOIS={len(_PRECOLLECTED_WHOIS_DICT)}, HTML={len(_PRECOLLECTED_HTML)}")
    except Exception as e:
        print(f"[ML ORACLE] Could not load pre-collected data: {e}")
        _PRECOLLECTED_DNS = pd.DataFrame()
        _PRECOLLECTED_WHOIS_DICT = {}
        _PRECOLLECTED_HTML = pd.DataFrame()


def _get_precollected_dns(domain: str) -> List[dict]:
    """Get DNS records from pre-collected data."""
    _load_precollected_data()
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


# ─── PRE-COLLECTED WHOIS LOOKUP ──────────────────────────────────────────

def _parse_raw_dict(raw_dict_str: str) -> dict:
    """Parse raw_dict string that may contain datetime.datetime() calls with nested parentheses."""
    import re

    def replace_datetime_calls(s: str) -> str:
        """Replace all datetime.datetime(...) calls with ISO format strings."""
        result = []
        i = 0
        while i < len(s):
            if s.startswith('datetime.datetime(', i):
                start = i
                i += len('datetime.datetime(')
                paren_count = 1
                while i < len(s) and paren_count > 0:
                    if s[i] == '(':
                        paren_count += 1
                    elif s[i] == ')':
                        paren_count -= 1
                    i += 1
                full_call = s[start:i]
                nums = re.search(r'\((\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)', full_call)
                if nums:
                    year, month, day, hour, minute, second = map(int, nums.groups())
                    iso = f'"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}"'
                    result.append(iso)
                else:
                    result.append('"invalid_date"')
            else:
                result.append(s[i])
                i += 1
        return ''.join(result)

    raw_dict_str = replace_datetime_calls(raw_dict_str)
    try:
        return ast.literal_eval(raw_dict_str)
    except Exception as e:
        return {}


def _load_whois_dict():
    """Load WHOIS data as a dict for fast lookups."""
    global _PRECOLLECTED_WHOIS_DICT
    if _PRECOLLECTED_WHOIS_DICT:
        return
    try:
        import csv
        with open(WHOIS_CSV, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            header = next(reader)  # skip header
            for row in reader:
                if len(row) < 2:
                    continue
                domain = row[0].strip().lower()
                if not domain:
                    continue

                raw_dict_str = None
                for val in reversed(row):
                    val = val.strip()
                    if val.startswith('{'):
                        raw_dict_str = val
                        break

                if not raw_dict_str:
                    continue
                raw_dict = _parse_raw_dict(raw_dict_str)
                if not raw_dict:
                    continue

                creation_date = raw_dict.get('creation_date')
                expiration_date = raw_dict.get('expiration_date')
                registrar = raw_dict.get('registrar')
                emails = raw_dict.get('emails', [])
                country = raw_dict.get('country')
                privacy_guess = raw_dict.get('privacy_protected_guess')
                free_email_guess = raw_dict.get('free_email_provider_guess')

                if creation_date and hasattr(creation_date, 'isoformat'):
                    creation_date = creation_date.isoformat()
                if expiration_date and hasattr(expiration_date, 'isoformat'):
                    expiration_date = expiration_date.isoformat()

                if isinstance(emails, list) and emails:
                    whois_emails = str(emails)
                else:
                    whois_emails = '[]'

                _PRECOLLECTED_WHOIS_DICT[domain] = {
                    'domain': domain,
                    'creation_date': creation_date,
                    'expiration_date': expiration_date,
                    'registrar': registrar,
                    'privacy_protected_guess': privacy_guess,
                    'whois_emails': whois_emails,
                    'registrant_country_guess': country,
                    'free_email_provider_guess': free_email_guess,
                }
        print(f"[ML ORACLE] Loaded WHOIS dict: {len(_PRECOLLECTED_WHOIS_DICT)} entries")
    except Exception as e:
        print(f"[ML ORACLE] Could not load WHOIS dict: {e}")
        _PRECOLLECTED_WHOIS_DICT = {}


def _get_precollected_whois(domain: str) -> dict:
    """Get WHOIS data from pre-collected data."""
    _load_whois_dict()
    if not _PRECOLLECTED_WHOIS_DICT:
        return {'error': 'no_precollected_data'}
    row = _PRECOLLECTED_WHOIS_DICT.get(domain)
    if not row:
        return {'error': 'no_precollected_data'}
    emails = []
    if row['whois_emails'] and row['whois_emails'] != '[]':
        try:
            emails = ast.literal_eval(row['whois_emails'])
            if not isinstance(emails, list):
                emails = [emails]
        except Exception:
            emails = []
    return {
        'dates': {
            'created': row['creation_date'],
            'expiry': row['expiration_date'],
        },
        'registrar': {'name': row['registrar']},
        'contacts': {
            'registrant': {
                'country': row['registrant_country_guess'],
                'email': emails[0] if emails else None
            } if (row['registrant_country_guess'] or emails) else {}
        },
        'privacy_protected_guess': row['privacy_protected_guess'] if row['privacy_protected_guess'] else None,
        'free_email_provider_guess': row['free_email_provider_guess'] if row['free_email_provider_guess'] else None,
    }


def _get_precollected_html(domain: str) -> Optional[str]:
    """Get HTML content from pre-collected data."""
    _load_precollected_data()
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
    if os.path.exists(html_path_val):
        try:
            with open(html_path_val, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception:
            return None
    std_path = HTML_DIR / f"{domain}.html"
    if std_path.exists():
        try:
            with open(std_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception:
            return None
    return None


# ─── LIVE DATA FETCHING (fallback, with timeouts) ────────────────────────

# Timeout constants for live fetching
DNS_TIMEOUT_S = 5
WHOIS_TIMEOUT_S = 10
HTTP_TIMEOUT_S = 15


def fetch_dns(domain: str) -> List[dict]:
    """Fetch DNS records for a domain with timeout."""
    records = []
    for rtype in ['A', 'MX', 'NS', 'TXT', 'AAAA', 'CNAME']:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=DNS_TIMEOUT_S)
            for r in answers:
                records.append({'type': rtype, 'data': str(r)})
        except Exception:
            pass
    return records


def fetch_whois(domain: str) -> dict:
    """Fetch WHOIS data for a domain with timeout."""
    try:
        w = whois.whois(domain)
        return {
            'dates': {
                'created': w.creation_date.isoformat() if w.creation_date and not isinstance(w.creation_date, list) else (w.creation_date[0].isoformat() if w.creation_date and isinstance(w.creation_date, list) and w.creation_date else None),
                'expiry': w.expiration_date.isoformat() if w.expiration_date and not isinstance(w.expiration_date, list) else (w.expiration_date[0].isoformat() if w.expiration_date and isinstance(w.expiration_date, list) and w.expiration_date else None),
            },
            'registrar': {'name': w.registrar},
            'contacts': {
                'registrant': {
                    'country': w.country,
                    'email': w.emails[0] if w.emails else None
                } if (w.country or w.emails) else {}
            },
            'privacy_protected_guess': 0,
            'free_email_provider_guess': 0,
        }
    except Exception as e:
        return {'error': str(e)}


def fetch_html(domain: str) -> Optional[str]:
    """Fetch HTML content for a domain with timeout."""
    try:
        url = f"https://{domain}"
        r = requests.get(url, timeout=HTTP_TIMEOUT_S, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
        return r.text
    except Exception:
        try:
            url = f"http://{domain}"
            r = requests.get(url, timeout=HTTP_TIMEOUT_S, headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'})
            return r.text
        except Exception:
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
                    'domain_age': 0, 'time_to_expiry': 0,
                    'tld': tldextract.extract(domain).suffix, 'registration_hour': 0,
                    'domain_registration_hour': 0, 'is_cheap_registrar': False,
                    'registrar_name': 'UnKnown', 'registrar_country': 'UnKnown',
                    'registrant_country': 'UnKnown', 'privacy_protected': 0,
                    'free_email_provider': 0,
                })

            whois_exhaustive = extract_whois_features_exhaustive(whois_record)
            features.update(whois_exhaustive)

            # Ensure categorical features have proper string values for preprocess transformer
            for col in ['tld', 'registrar_name', 'registrar_country', 'registrant_country']:
                val = features.get(col)
                if val is None or (isinstance(val, float) and pd.isna(val)):
                    features[col] = 'UnKnown'
                else:
                    features[col] = str(val)
        else:
            features.update({
                'domain_age': 0, 'time_to_expiry': 0,
                'tld': tldextract.extract(domain).suffix, 'registration_hour': 0,
                'domain_registration_hour': 0, 'is_cheap_registrar': False,
                'registrar_name': 'UnKnown', 'registrar_country': 'UnKnown',
                'registrant_country': 'UnKnown', 'privacy_protected': 0,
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

        # Ranking features (use cached data)
        rd = _get_ranking_data()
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
        return None


# ─── ONNX MODEL RUNNER ───────────────────────────────────────────────────
class MLOracleRunner:
    def __init__(self):
        self._cache = None
        self._feature_cache = None
        self._session = None
        self._feature_cols = None
        self._preprocess = None
        _load_precollected_data()
        self._load_model()

    def _load_model(self):
        """Load ONNX model, feature columns, and preprocess transformer from sklearn pipeline."""
        import joblib
        bundle = joblib.load('oracle/oracle_pipeline.pkl')
        self._feature_cols = bundle['feature_cols']
        self._preprocess = joblib.load('oracle/oracle_preprocess.pkl')

        # Load ONNX model
        self._session = ort.InferenceSession(str(ONNX_MODEL_PATH))
        print(f"[ML ORACLE] Loaded ONNX model: {ONNX_MODEL_PATH}")
        print(f"[ML ORACLE] Model expects {len(self._feature_cols)} features")

    def _load_caches(self):
        """Load prediction and feature caches."""
        if self._cache is None:
            try:
                self._cache = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
            except Exception:
                self._cache = {}

        if self._feature_cache is None:
            try:
                self._feature_cache = pickle.loads(FEATURE_CACHE_FILE.read_bytes())
            except Exception:
                self._feature_cache = {}

    def _save_caches(self):
        """Save prediction and feature caches."""
        try:
            CACHE_FILE.write_text(json.dumps(self._cache, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"[ML ORACLE] Could not write cache: {e}")

        try:
            FEATURE_CACHE_FILE.write_bytes(pickle.dumps(self._feature_cache))
        except Exception as e:
            print(f"[ML ORACLE] Could not write feature cache: {e}")

    def _get_features(self, domain: str) -> Optional[np.ndarray]:
        """Get feature vector for domain (from cache or fresh extraction)."""
        self._load_caches()
        now = time.time()

        # Check feature cache
        cached = self._feature_cache.get(domain)
        if cached and now - cached['ts'] < FEATURE_TTL_S:
            if isinstance(cached['features'], np.ndarray):
                return cached['features']
            print(f"[ML ORACLE] Cache has old format for {domain}, re-extracting...")

        # Extract fresh features
        print(f"[ML ORACLE] Extracting features for {domain}...")
        features = extract_features_for_domain(domain)
        if features is None:
            return None

        # Build feature vector using the preprocess transformer
        import pandas as pd
        df = pd.DataFrame([features])

        # Ensure all feature columns exist
        for col in self._feature_cols:
            if col not in df.columns:
                df[col] = 0

        # Reorder columns
        df = df[self._feature_cols]

        # Apply preprocessing (handles categoricals, imputation, encoding)
        try:
            vec = self._preprocess.transform(df)
            vec = vec.astype(np.float32)
        except Exception as e:
            print(f"[ML ORACLE] Preprocessing failed for {domain}: {e}")
            vec_list = []
            for col in self._feature_cols:
                val = features.get(col, 0)
                if col in ["tld", "registrar_name", "registrar_country", "registrant_country", "domain_category"]:
                    val = str(val) if val is not None else "UnKnown"
                if isinstance(val, bool):
                    val = int(val)
                if val is None:
                    val = 0
                vec_list.append(val)
            vec = np.array(vec_list, dtype=np.float32).reshape(1, -1)

        # Cache the TRANSFORMED feature vector
        self._feature_cache[domain] = {'ts': now, 'features': vec}
        self._save_caches()

        return vec

    def _predict(self, feature_vec: np.ndarray) -> tuple[float, bool]:
        """Run ONNX inference."""
        input_name = self._session.get_inputs()[0].name
        outputs = self._session.run(None, {input_name: feature_vec})

        if len(outputs) == 2:
            prob_dict = outputs[1][0]
            prob = prob_dict.get(1, 0.0) if isinstance(prob_dict, dict) else prob_dict[1]
        else:
            prob = outputs[0][0] if outputs[0].ndim > 1 else outputs[0][0]

        is_fraud = prob >= THRESHOLD
        return float(prob), bool(is_fraud)

    def score(self, domains) -> dict:
        """domain -> {"prob", "is_fraud"} or None (unreachable / failed)."""
        # Input validation
        if isinstance(domains, str):
            domains = [domains]
        try:
            domains = sorted({d for d in domains if d})
        except TypeError:
            domains = []
        if not domains:
            return {}

        self._load_caches()
        now = time.time()
        results, todo = {}, []

        # Check prediction cache first
        for d in domains:
            hit = self._cache.get(d)
            if hit and now - hit["ts"] < CACHE_TTL_S:
                results[d] = hit["result"]
            else:
                todo.append(d)

        if todo:
            print(f"[ML ORACLE] Scoring {len(todo)} new domain(s): {', '.join(todo)}")
            fresh = self._score_domains(todo)
            for d in todo:
                results[d] = fresh.get(d)
                self._cache[d] = {"ts": now, "result": results[d]}
            self._save_caches()

        return results

    def _score_domains(self, domains: List[str]) -> dict:
        """Score multiple domains with feature extraction + ONNX inference (parallel)."""
        results = {}
        if len(domains) == 1:
            # Single domain - avoid thread overhead
            domain = domains[0]
            try:
                vec = self._get_features(domain)
                if vec is None:
                    print(f"[ML ORACLE] {domain}: feature extraction failed")
                    results[domain] = None
                else:
                    prob, is_fraud = self._predict(vec)
                    verdict = "FRAUD" if is_fraud else "benign"
                    print(f"[ML ORACLE] {domain}: p={prob:.3f} -> {verdict}")
                    results[domain] = {"prob": prob, "is_fraud": is_fraud}
            except Exception as e:
                print(f"[ML ORACLE ERROR] {domain}: {e}")
                results[domain] = None
            return results

        # Parallel feature extraction + inference for multiple domains
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=min(4, len(domains))) as executor:
            future_to_domain = {executor.submit(self._score_one, d): d for d in domains}
            for future in as_completed(future_to_domain):
                domain = future_to_domain[future]
                try:
                    result = future.result()
                    if result is not None:
                        prob, is_fraud = result
                        verdict = "FRAUD" if is_fraud else "benign"
                        print(f"[ML ORACLE] {domain}: p={prob:.3f} -> {verdict}")
                        results[domain] = {"prob": prob, "is_fraud": is_fraud}
                    else:
                        print(f"[ML ORACLE] {domain}: feature extraction failed")
                        results[domain] = None
                except Exception as e:
                    print(f"[ML ORACLE ERROR] {domain}: {e}")
                    results[domain] = None
        return results

    def _score_one(self, domain: str):
        """Score a single domain (for parallel execution)."""
        vec = self._get_features(domain)
        if vec is None:
            return None
        return self._predict(vec)


# ─── CLI TEST ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    runner = MLOracleRunner()
    test_domains = {
        "example.com",
        "shop-deals.xyz",
        "nike-sale.top",
        "linktr.ee",
        "bit.ly",
        "luxury-watches.shop",
    }
    results = runner.score(test_domains)
    for d, r in results.items():
        if r:
            print(f"{d}: prob={r['prob']:.3f}, fraud={r['is_fraud']}")
        else:
            print(f"{d}: no score")