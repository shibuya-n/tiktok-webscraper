# ─── oracle_runner.py ─────────────────────────────────────────────────────────
# Glue between the TikTok scraper and the domain-level "oracle" fraud model.
#
# This version uses the ML oracle (RandomForest + ONNX) with cached features
# from extract_images.py output. The full pipeline achieves ~75% accuracy,
# ~79% recall, ~93% precision, F1=0.85 on 170 annotated shopping domains.
#
# Usage from scraper.py:
#     runner = OracleRunner()
#     results = runner.score({"example.com", "shop-deals.xyz"})
#     results["example.com"]  ->  {"prob": 0.93, "is_fraud": True}  or  None
# ──────────────────────────────────────────────────────────────────────────────

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import tldextract

from config import ORACLE_CACHE, ORACLE_CACHE_TTL_DAYS, ORACLE_THRESHOLD, ML_ORACLE_ONNX
from oracle.oracle_ml_runner import MLOracleRunner

# ── Configuration ──────────────────────────────────────────────────────────────
CACHE_FILE = Path(ORACLE_CACHE)
CACHE_TTL_S = ORACLE_CACHE_TTL_DAYS * 24 * 3600      # re-score a domain after 7 days (matches ML oracle)
THRESHOLD = ORACLE_THRESHOLD                 # fraud threshold (matches ML oracle)

# Domains the oracle should never be pointed at (social platforms etc.).
SKIP_DOMAINS = {
    "youtube", "youtu", "tiktok", "facebook", "instagram",
    "pinterest", "twitter", "x", "linkedin",
}


def oracle_domain(video_data: dict) -> str:
    """Registered domain (example.com, not www.example.com) to score, or ''.

    The ranking tables in feature_prep.py (Cisco/Majestic/Tranco) are keyed by
    registered domain, so hostnames with subdomains would silently miss them.
    """
    link = (video_data.get("bio_link") or "").strip()
    if not link:
        return ""
    if "://" not in link:
        link = "http://" + link
    ext = tldextract.extract(link)
    if not ext.domain or not ext.suffix:
        return ""
    if ext.domain.lower() in SKIP_DOMAINS:
        return ""
    return f"{ext.domain}.{ext.suffix}".lower()


class OracleRunner:
    def __init__(self):
        self._ml_runner = None

    # ── public ────────────────────────────────────────────────────────────────
    def score(self, domains) -> dict:
        """domain -> {"prob", "is_fraud"} or None (unreachable / failed)."""
        # Input validation: handle non-iterable or string input
        if isinstance(domains, str):
            domains = [domains]
        try:
            domains = sorted({d for d in domains if d})
        except TypeError:
            domains = []
        if not domains:
            return {}

        # Filter out skip domains
        filtered_domains = [d for d in domains if d not in SKIP_DOMAINS]
        if len(filtered_domains) != len(domains):
            skipped = set(domains) - set(filtered_domains)
            print(f"  [ORACLE] Skipping {len(skipped)} social platform domain(s): {', '.join(skipped)}")

        if not filtered_domains:
            return {}

        # Use ML oracle for scoring
        if self._ml_runner is None:
            self._ml_runner = MLOracleRunner()

        try:
            print(f"  [ORACLE] Scoring {len(filtered_domains)} new domain(s): {', '.join(filtered_domains)}")
            ml_results = self._ml_runner.score(filtered_domains)
        except Exception as e:  # never let the oracle break a scan
            print(f"  [ORACLE ERROR] ML oracle failed: {e}")
            ml_results = {d: None for d in filtered_domains}

        # Convert ML oracle results to expected format
        results = {}
        for d in domains:
            if d in SKIP_DOMAINS:
                results[d] = None
            else:
                r = ml_results.get(d)
                if r is not None:
                    results[d] = {"prob": r["prob"], "is_fraud": r["is_fraud"]}
                    verdict = "FRAUD" if r["is_fraud"] else "benign"
                    print(f"  [ORACLE] {d}: p={r['prob']:.3f} -> {verdict}")
                else:
                    results[d] = None

        return results

    # ── cache ─────────────────────────────────────────────────────────────────
    def _load_cache(self) -> dict:
        try:
            return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_cache(self, cache: dict) -> None:
        try:
            CACHE_FILE.write_text(json.dumps(cache, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"  [ORACLE] Could not write cache: {e}")


if __name__ == "__main__":
    # Quick test
    runner = OracleRunner()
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