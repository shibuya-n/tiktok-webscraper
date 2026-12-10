import gspread
from google.oauth2.service_account import Credentials
from config import GOOGLE_SHEET_NAME, CREDENTIALS_FILE, ENABLE_DRIVE_UPLOAD
from drive_uploader import upload_frame
import time
import random


SCOPES = [
    "https://spreadsheets.google.com/feeds",
    "https://www.googleapis.com/auth/drive"
]

# Order MUST match the row built in log_to_sheet().
# Priority: Oracle model results first, then scam detection, then metadata.
HEADERS = [
    "Timestamp", "URL",
    "Oracle Domain", "Oracle Prob", "Oracle Fraud",   # Oracle model results (priority 1)
    "Scam Score", "Risk Label", "Scam Reasons",       # Scam detection results (priority 2)
    "Author", "Description", "Hashtags",              # Video metadata
    "Likes", "Comments", "Shares", "Is Ad",           # Engagement
    "Bio", "Bio Link", "Bio Link Type",               # Account metadata
    "Total Followers", "Total Likes",                 # Account stats
    "Frame URLs", "Thumbnail",                        # Media
]

URL_COL = HEADERS.index("URL") + 1  # gspread columns are 1-indexed


def _col_letter(n: int) -> str:
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def normalize_url(url) -> str:
    """Drop the query string (?is_from_webapp=1&sender_device=pc ...) so the
    same video always compares equal."""
    return str(url or "").strip().split("?")[0].rstrip("/")


def get_sheet():
    creds = Credentials.from_service_account_file(CREDENTIALS_FILE, scopes=SCOPES)
    client = gspread.authorize(creds)
    try:
        return client.open(GOOGLE_SHEET_NAME).sheet1
    except gspread.SpreadsheetNotFound:
        print(f"  [ERROR] Google Sheet '{GOOGLE_SHEET_NAME}' not found.")
        print(f"  Make sure it exists and is shared with your service account email.")
        raise


def ensure_headers(sheet):
    first_row = sheet.row_values(1)  # cheaper than get_all_values()
    if first_row != HEADERS:
        sheet.update(range_name="A1", values=[HEADERS])  # works on old + new gspread
        sheet.freeze(rows=1)
        sheet.format(f"A1:{_col_letter(len(HEADERS))}1", {"textFormat": {"bold": True}})
        print("  [SHEET] Header row created/corrected.")


# Cache of already-logged video URLs (normalized), loaded once per process.
_seen_urls: set | None = None


def _load_seen_urls() -> set:
    global _seen_urls
    if _seen_urls is None:
        sheet = get_sheet()
        vals = sheet.col_values(URL_COL)[1:]  # skip header
        _seen_urls = {normalize_url(v) for v in vals if normalize_url(v)}
    return _seen_urls


def _append_row_with_retry(sheet, row, max_retries: int = 3) -> bool:
    """Append row with exponential backoff retry for transient errors."""
    for attempt in range(max_retries):
        try:
            sheet.append_row(row, value_input_option="USER_ENTERED")
            return True
        except Exception as e:
            if attempt == max_retries - 1:
                raise
            # Exponential backoff with jitter: 2s, 4s, 8s + random
            wait_time = (2 ** attempt) + random.uniform(0, 1)
            print(f"  [RETRY] Sheets append failed (attempt {attempt + 1}/{max_retries}): {e}. Waiting {wait_time:.1f}s...")
            time.sleep(wait_time)
    return False


def log_to_sheet(video_data: dict, score: int, label: str, reasons: list, frame_paths: list = None):
    try:
        sheet = get_sheet()
        ensure_headers(sheet)

        hashtags = video_data.get("hashtags", [])
        hashtags_str = ", ".join(hashtags) if hashtags else "N/A"

        frame_urls = []
        if ENABLE_DRIVE_UPLOAD:
            for path in (frame_paths or []):
                url = upload_frame(path)
                if url:
                    frame_urls.append(url)

        frame_urls_str = ", ".join(frame_urls) if frame_urls else "N/A"
        thumbnail_formula = f'=IMAGE("{frame_urls[0]}")' if frame_urls else ""

        clean_url = normalize_url(video_data.get("url"))
        oracle_prob = video_data.get("oracle_prob")

        row = [
            video_data.get("timestamp",        "N/A"),          # Timestamp
            clean_url or "N/A",                                    # URL
            video_data.get("oracle_domain") or "N/A",             # Oracle Domain
            round(oracle_prob, 4) if oracle_prob is not None else "N/A",  # Oracle Prob
            video_data.get("oracle_is_fraud", False),              # Oracle Fraud
            score,                                                 # Scam Score
            label,                                                 # Risk Label
            ", ".join(reasons) if reasons else "N/A",             # Scam Reasons
            video_data.get("author",           "N/A"),             # Author
            video_data.get("description",      "N/A"),             # Description
            hashtags_str,                                           # Hashtags
            video_data.get("likes",            "N/A"),             # Likes
            video_data.get("comments",         "N/A"),             # Comments
            video_data.get("shares",           "N/A"),             # Shares
            video_data.get("isAd",             False),             # Is Ad
            video_data.get("bio",              "N/A"),             # Bio
            video_data.get("bio_link",         "N/A"),             # Bio Link
            video_data.get("bio_link_type",    "N/A"),             # Bio Link Type
            video_data.get("total_followers",  "N/A"),             # Total Followers
            video_data.get("total_likes",      "N/A"),             # Total Likes
            frame_urls_str,                                          # Frame URLs
            thumbnail_formula,                                       # Thumbnail
        ]
        assert len(row) == len(HEADERS), "row/HEADERS length mismatch"

        # USER_ENTERED so the =IMAGE(...) formula actually renders instead
        # of being written as a literal text string
        _append_row_with_retry(sheet, row)

        if clean_url and _seen_urls is not None:
            _seen_urls.add(clean_url)

        print(f"  [LOGGED] Row added to '{GOOGLE_SHEET_NAME}'")
    except Exception as e:
        print(f"  [ERROR] Failed to log to Google Sheets: {e}")
        # Write to local dead-letter queue for later replay
        _write_failed_log(video_data, score, label, reasons, frame_paths)


def _write_failed_log(video_data: dict, score: int, label: str, reasons: list, frame_paths: list):
    """Write failed log entry to local CSV for later replay."""
    try:
        import csv
        from datetime import datetime

        path = "./failed_logs.csv"
        new_file = not os.path.exists(path)

        with open(path, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            if new_file:
                w.writerow(["timestamp", "video_url", "author", "description",
                           "hashtags", "likes", "comments", "shares", "is_ad",
                           "scam_score", "risk_label", "scam_reasons",
                           "bio", "bio_link", "bio_link_type", "total_followers", "total_likes",
                           "oracle_domain", "oracle_prob", "oracle_is_fraud",
                           "frame_paths", "error", "retry_count"])

            w.writerow([
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                normalize_url(video_data.get("url")),
                video_data.get("author", ""),
                video_data.get("description", ""),
                ", ".join(video_data.get("hashtags", [])),
                video_data.get("likes", ""),
                video_data.get("comments", ""),
                video_data.get("shares", ""),
                video_data.get("isAd", False),
                score,
                label,
                ", ".join(reasons),
                video_data.get("bio", ""),
                video_data.get("bio_link", ""),
                video_data.get("bio_link_type", ""),
                video_data.get("total_followers", ""),
                video_data.get("total_likes", ""),
                video_data.get("oracle_domain", ""),
                video_data.get("oracle_prob", ""),
                video_data.get("oracle_is_fraud", False),
                ", ".join(frame_paths or []),
                "sheets_append_failed",
                0
            ])
        print(f"  [DEAD-LETTER] Failed log written to {path}")
    except Exception as e:
        print(f"  [ERROR] Could not write failed log: {e}")


def get_log_count() -> int:
    try:
        sheet = get_sheet()
        return max(0, len(sheet.col_values(1)) - 1)  # one column is enough
    except Exception as e:
        print(f"  [ERROR] Could not fetch row count: {e}")
        return 0


def check_for_duplicates(link) -> bool:
    """True if this video URL (ignoring ?query params) is already in the sheet."""
    key = normalize_url(link)
    if not key:  # empty URL must not "match" blank cells
        return False
    try:
        return key in _load_seen_urls()
    except Exception as e:
        print(f"  [ERROR] Duplicate check failed: {e}")
        return False


import os  # for _write_failed_log