#!/usr/bin/env python3
"""
Test live DNS/WHOIS/HTML fetching for a few domains.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import dns.resolver
import whois
import requests
from bs4 import BeautifulSoup
import tldextract

test_domains = [
    "rebensonntag.de",      # legitimate
    "lojalardecharme.shop", # fraud
    "arabura.shop",         # fraud
]

def fetch_dns(domain):
    """Fetch DNS records."""
    records = {}
    for rtype in ['A', 'MX', 'NS', 'TXT', 'AAAA', 'CNAME']:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            records[rtype] = [str(r) for r in answers]
        except:
            records[rtype] = []
    return records

def fetch_whois(domain):
    """Fetch WHOIS data."""
    try:
        w = whois.whois(domain)
        return {
            'creation_date': w.creation_date,
            'expiration_date': w.expiration_date,
            'registrar': w.registrar,
            'emails': w.emails,
            'country': w.country,
        }
    except Exception as e:
        return {'error': str(e)}

def fetch_html(domain):
    """Fetch HTML content."""
    try:
        url = f"https://{domain}"
        r = requests.get(url, timeout=10, headers={'User-Agent': 'Mozilla/5.0'})
        return r.text
    except Exception as e:
        return f"ERROR: {e}"

for domain in test_domains:
    print(f"\n{'='*60}")
    print(f"Domain: {domain}")
    print(f"{'='*60}")

    print("\n--- DNS ---")
    dns = fetch_dns(domain)
    for rtype, vals in dns.items():
        if vals:
            print(f"  {rtype}: {vals[:3]}")

    print("\n--- WHOIS ---")
    w = fetch_whois(domain)
    for k, v in w.items():
        print(f"  {k}: {v}")

    print("\n--- HTML (first 500 chars) ---")
    html = fetch_html(domain)
    print(f"  {html[:500]}...")