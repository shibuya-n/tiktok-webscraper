import os
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
DATASETS_DIR = BASE_DIR / "datasets"

# Oracle ranking data paths (can be overridden via env)
ORACLE_CISCO_CSV = Path(os.environ.get("ORACLE_CISCO_CSV", DATASETS_DIR / "top-1m.csv"))
ORACLE_MAJESTIC_CSV = Path(os.environ.get("ORACLE_MAJESTIC_CSV", DATASETS_DIR / "majestic_million.csv"))
ORACLE_TRANCO_CSV = Path(os.environ.get("ORACLE_TRANCO_CSV", DATASETS_DIR / "tranco_GQG5K.csv"))

# ── Scraper ────────────────────────────────────────────────────────────────────
TIKTOK_URL = "https://www.tiktok.com/foryou"
SCAN_INTERVAL_MINUTES = 15
VIDEOS_PER_RUN = 50
HEADLESS = False  # TikTok detects headless Chromium; use headed mode
PAGE_LOAD_WAIT_MS = 4000
SCROLL_WAIT_MS = 8000
USER_DATA_DIR = "./browser_profile"
DELAY_BETWEEN_VIDEOS_MS = 8000
COOKIES_FILE = "tiktok_cookies.json"

# Blacklist of TikTok usernames to ignore (verifiably not a scam)
BLACKLIST = ["thewatchkingnyc", "nicovanderhorst"]

# ── Scam Detection ─────────────────────────────────────────────────────────────
SCAM_SCORE_THRESHOLD = 5

# ── Google Sheets / Drive ──────────────────────────────────────────────────────
GOOGLE_SHEET_NAME = "TikTok Scraper Data"
CREDENTIALS_FILE = "credentials.json"
DRIVE_FOLDER_ID = "1euCymqN5XyqvqIbtKkSLdMH8uwu9ftLb"
ENABLE_DRIVE_UPLOAD = False

# ── Oracle ─────────────────────────────────────────────────────────────────────
ORACLE_CACHE = "./oracle_cache.json"
ORACLE_CACHE_TTL_DAYS = 7
ORACLE_THRESHOLD = 0.50

ML_ORACLE_CACHE = "./ml_oracle_cache.json"
ML_ORACLE_FEATURE_CACHE = "./ml_oracle_features.pkl"
ML_ORACLE_CACHE_TTL_DAYS = 7
ML_ORACLE_FEATURE_TTL_DAYS = 30
ML_ORACLE_THRESHOLD = 0.50
ML_ORACLE_ONNX = "./oracle_rf.onnx"

# Pre-collected data paths (from extract_images.py)
ORACLE_FEATURE_BASE_DIR = BASE_DIR / "oracle" / "feature_data"