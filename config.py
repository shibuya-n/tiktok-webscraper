TIKTOK_URL = "https://www.tiktok.com/foryou"
SCAN_INTERVAL_MINUTES = 15
VIDEOS_PER_RUN = 50

SCAM_SCORE_THRESHOLD = 5
GOOGLE_SHEET_NAME = "TikTok Scraper Data"
CREDENTIALS_FILE = "credentials.json"
COOKIES_FILE = "tiktok_cookies.json"
HEADLESS = False  # TikTok detects headless Chromium; use headed mode
PAGE_LOAD_WAIT_MS = 4000
SCROLL_WAIT_MS = 8000
USER_DATA_DIR = "./browser_profile"
DRIVE_FOLDER_ID = "1euCymqN5XyqvqIbtKkSLdMH8uwu9ftLb"
ENABLE_DRIVE_UPLOAD = False
DELAY_BETWEEN_VIDEOS_MS = 8000

# Blacklist of TikTok usernames to ignore (verifiably not a scam)
BLACKLIST = [
    "thewatchkingnyc", "nicovanderhorst",
] 