import signal
import schedule
import sys
import time
from scraper import TikTokScraper, run_once
from config import SCAN_INTERVAL_MINUTES


def main():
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