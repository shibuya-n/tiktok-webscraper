import re
from config import SCAM_SCORE_THRESHOLD


PHONE_REGEX = re.compile(r'(\+?\d[\d\s\-().]{7,15}\d)')


# ── Scam Keywords (lowercase) ────────────────────────────────────────────────
SCAM_KEYWORDS = [
    "free money", "giveaway", "click the link", "dm me",
    "limited time offer", "guaranteed profit", "crypto investment",
    "double your money", "make money fast", "work from home",
    "passive income", "financial freedom", "earn $", "make $",
    "wire transfer", "send me", "cash app", "venmo", "zelle",
    "paypal me", "act now", "risk free", "100% profit",
    "binary options", "forex signal", "mlm", "pyramid scheme",
    "no risk", "exclusive deal", "secret method", "loophole",
    "i made $", "you can too", "easy money", "instant profit",
    "follow for more tips", "link in bio", "message me",
    "sign up now", "limited spots", "only a few left",

    # keywords found after manual scraping
    "bag", "fashion", "contact", "whatsapp", "luxury", "rolex", "watch",
    "quality", "buy", "shoes", "dm", "click", "link", "shop",
    "1:1", "wx", "ws"
]


# ── Scam Hashtags (lowercase) ────────────────────────────────────────────────
SCAM_HASHTAGS = [
    "#crypto", "#nft", "#forex", "#makemoneyonline",
    "#passiveincome", "#financialfreedom", "#workfromhome",
    "#getrichquick", "#investing101", "#sidehustle",
    "#dropshipping", "#affiliatemarketing", "#cryptotrading",
    "#forextrader", "#binaryoptions", "#moneytips",
    "#wealthmindset", "#millionairemindset", "#hustle",
    "#earnmoneyonline",

    # hashtags found after manual scraping
    "#watch", "#watches", "#luxury", "#fashion", "#unboxing", "#perfumes",
    "#jewlery",
]


# ── Suspicious Link Keywords ─────────────────────────────────────────────────
SUSPICIOUS_LINK_KEYWORDS = [
    "whatsapp", "t.me", "telegram", "wa.me", "wechat",
    "discord", "linktr.ee", "beacons.ai", "urlgeni",
    "bit.ly", "tinyurl", "shorturl", ".com"
]


def parse_count(value: str) -> int:
    # converts values like 12.3M or 13K to integer values
    value = value.strip().upper().replace(",","")
    if not value:
        return 0
    try:
        if value.endswith("M"):
            return int(float(value[:-1]) * 1_000_000)
        if value.endswith("K"):
            return int(float(value[:-1]) * 1_000)
        return int(float(value))
    except ValueError:
        return 0


def _score_text(text: str) -> tuple[int, list]:
    """Score text against keywords and hashtags. Returns (score, reasons)."""
    text_lower = text.lower()
    reasons = []
    score = 0

    for kw in SCAM_KEYWORDS:
        if kw.lower() in text_lower:
            score += 2
            reasons.append(f"Keyword: '{kw}'")

    return score, reasons


def _score_hashtags(hashtags: list) -> tuple[int, list]:
    """Score hashtags against scam hashtag list. Returns (score, reasons)."""
    hashtag_text = " ".join([h.strip().lower() for h in hashtags if h.strip()])
    reasons = []
    score = 0

    for ht in SCAM_HASHTAGS:
        if ht.lower() in hashtag_text:
            score += 1
            reasons.append(f"Hashtag: '{ht}'")

    return score, reasons


def _score_link(link: str) -> int:
    """Score bio/ad link for suspicious keywords."""
    if not link:
        return 0
    link_lower = link.lower()
    return sum(2 for kw in SUSPICIOUS_LINK_KEYWORDS if kw in link_lower)


def score_video(video_data: dict) -> int:
    """Score a video's description + author + hashtags + engagement."""
    text = (video_data.get("description", "") + " " + video_data.get("author", "")).lower()
    score, reasons = _score_text(text)

    hashtag_score, hashtag_reasons = _score_hashtags(video_data.get("hashtags", []))
    score += hashtag_score
    reasons.extend(hashtag_reasons)

    # Engagement signals
    likes = parse_count(video_data.get("likes", ""))
    comments = parse_count(video_data.get("comments", ""))
    shares = parse_count(video_data.get("shares", ""))

    if likes < 1000:
        score += 1
    if comments < 15:
        score += 1
    if shares < 5:
        score += 1

    # Phone number in description
    if has_phone_number(video_data.get("description", "")):
        score += 2

    return score


def score_account(video_data: dict) -> int:
    """Score account bio + bio link + follower metrics."""
    score = 0
    reasons = []

    # Bio text
    bio_text = video_data.get("bio", "").lower()
    bio_score, bio_reasons = _score_text(bio_text)
    score += bio_score
    reasons.extend(bio_reasons)

    # Hashtags in bio
    bio_hashtag_score, bio_hashtag_reasons = _score_hashtags([bio_text])
    score += bio_hashtag_score
    reasons.extend(bio_hashtag_reasons)

    # Phone number in bio
    if has_phone_number(video_data.get("bio", "")):
        score += 2

    # Bio link
    link = video_data.get("bio_link", "").lower()
    if link:
        score += _score_link(link)

    return score


def is_scam(video_data: dict) -> int:
    """Total scam score = video score + account score."""
    return score_video(video_data) + score_account(video_data)


def is_scam_with_reasons(video_data: dict) -> tuple[int, list]:
    """Total scam score + reasons in one pass (avoids duplicate scoring)."""
    score = 0
    reasons = []

    # Video text
    text = (video_data.get("description", "") + " " + video_data.get("author", "")).lower()
    v_score, v_reasons = _score_text(text)
    score += v_score
    reasons.extend(v_reasons)

    # Video hashtags
    h_score, h_reasons = _score_hashtags(video_data.get("hashtags", []))
    score += h_score
    reasons.extend(h_reasons)

    # Video engagement signals
    likes = parse_count(video_data.get("likes", ""))
    comments = parse_count(video_data.get("comments", ""))
    shares = parse_count(video_data.get("shares", ""))
    if likes < 1000:
        score += 1
    if comments < 15:
        score += 1
    if shares < 5:
        score += 1

    # Phone in description
    if has_phone_number(video_data.get("description", "")):
        score += 2
        reasons.append("Phone number in description")

    # Account bio
    bio_text = video_data.get("bio", "").lower()
    b_score, b_reasons = _score_text(bio_text)
    score += b_score
    reasons.extend(b_reasons)

    # Bio hashtags
    bh_score, bh_reasons = _score_hashtags([bio_text])
    score += bh_score
    reasons.extend(bh_reasons)

    # Phone in bio
    if has_phone_number(video_data.get("bio", "")):
        score += 2
        reasons.append("Phone number in bio")

    # Bio link
    link = video_data.get("bio_link", "").lower()
    if link:
        score += _score_link(link)

    return score, reasons


def get_scam_reasons(video_data: dict) -> list:
    """Get all scam reasons for logging (uses combined function)."""
    return is_scam_with_reasons(video_data)[1]


def get_score_label(score: int) -> str:
    if score == 0:
        return "Clean"
    elif score <= 1:
        return "Low Risk"
    elif score <= 3:
        return "Suspicious"
    elif score <= 6:
        return "Probable Scam"
    else:
        return "Almost Certainly a Scam"


def has_phone_number(text: str) -> bool:
    return bool(PHONE_REGEX.search(text))