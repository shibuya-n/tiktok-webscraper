import signal
import schedule
import sys
import time
import importlib
import subprocess
from scraper import TikTokScraper, run_once
from config import SCAN_INTERVAL_MINUTES


REQUIRED_DEPENDENCIES = [
    "gspread",
    "google.auth",
    "google.oauth2.service_account",
    "pandas",
    "numpy",
    "sklearn",
    "joblib",
    "onnxruntime",
    "tldextract",
    "wordninja",
    "bs4",
    "lxml",
    "dns.resolver",
    "whois",
    "requests",
    "dateparser",
    "pytz",
    "schedule",
    "psutil",
    "undetected_chromedriver",
    "playwright",
]


def check_dependencies() -> bool:
    """Verify all required dependencies are installed."""
    missing = []
    for dep in REQUIRED_DEPENDENCIES:
        try:
            importlib.import_module(dep)
        except ImportError:
            missing.append(dep)

    if missing:
        print("ERROR: Missing dependencies:")
        for dep in missing:
            print(f"   - {dep}")
        print("\nInstall with: pip install -r requirements.txt")
        return False
    return True


def main():
    if not check_dependencies():
        sys.exit(1)

    scraper = TikTokScraper()
    shutdown = {"flag": False}

    def signal_handler(signum, frame):
        print(f"\n[{signum}] Shutdown signal received — finishing current scan...")
        shutdown["flag"] = True

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    print("=" * 55)
    print("   TikTok Scam Scanner")
    print(f"   Running every {SCAN_INTERVAL_MINUTES} minute(s). Press Ctrl+C to stop.")
    print("=" * 55)

    # Run once immediately
    run_once(scraper)

    schedule.every(SCAN_INTERVAL_MINUTES).minutes.do(run_once, scraper)

    while not shutdown["flag"]:
        schedule.run_pending()
        time.sleep(1)

    print("Graceful shutdown complete.")


if __name__ == "__main__":
    main()