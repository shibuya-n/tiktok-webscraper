#!/usr/bin/env python3
"""
Unit tests for scam_detector.py
Run with: python -m pytest test_scam_detector.py -v
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import pytest
from scam_detector import (
    SCAM_KEYWORDS,
    SCAM_HASHTAGS,
    SUSPICIOUS_LINK_KEYWORDS,
    _score_text,
    _score_hashtags,
    _score_link,
    score_video,
    score_account,
    is_scam,
    get_scam_reasons,
    get_score_label,
    has_phone_number,
    parse_count,
)


class TestParseCount:
    def test_millions(self):
        assert parse_count("12.3M") == 12_300_000
        assert parse_count("1M") == 1_000_000

    def test_thousands(self):
        assert parse_count("13K") == 13_000
        assert parse_count("1K") == 1_000

    def test_plain_numbers(self):
        assert parse_count("500") == 500
        assert parse_count("0") == 0

    def test_empty_and_invalid(self):
        assert parse_count("") == 0
        assert parse_count("abc") == 0
        assert parse_count("1.5x") == 0


class TestHasPhoneNumber:
    def test_us_phone_formats(self):
        assert has_phone_number("Call me at 555-123-4567")
        assert has_phone_number("Call +1 555 123 4567")
        assert has_phone_number("(555) 123-4567")
        assert has_phone_number("555.123.4567")

    def test_international(self):
        assert has_phone_number("+44 20 7946 0958")
        assert has_phone_number("+86 138 0013 8000")

    def test_no_phone(self):
        assert not has_phone_number("No phone here")
        assert not has_phone_number("Just text")
        assert not has_phone_number("")


class TestScoreText:
    def test_keyword_scoring(self):
        # Each keyword adds 2 points
        score, reasons = _score_text("This is a free money giveaway")
        assert score == 4  # "free money" + "giveaway"
        assert len(reasons) == 2

    def test_case_insensitive(self):
        score, _ = _score_text("FREE MONEY giveaway")
        assert score == 4

    def test_no_match(self):
        score, reasons = _score_text("Hello world")
        assert score == 0
        assert reasons == []

    def test_partial_word_match(self):
        # "buy" matches "buying" - this is expected behavior
        score, reasons = _score_text("Start buying now")
        assert score == 2  # "buy" matches
        assert any("buy" in r.lower() for r in reasons)


class TestScoreHashtags:
    def test_hashtag_scoring(self):
        hashtags = ["#crypto", "#nft", "#legit"]
        score, reasons = _score_hashtags(hashtags)
        assert score == 2  # #crypto + #nft
        assert len(reasons) == 2

    def test_case_insensitive(self):
        score, _ = _score_hashtags(["#CRYPTO", "#NFT"])
        assert score == 2

    def test_no_match(self):
        score, reasons = _score_hashtags(["#fun", "#life"])
        assert score == 0
        assert reasons == []

    def test_empty_list(self):
        score, reasons = _score_hashtags([])
        assert score == 0
        assert reasons == []


class TestScoreLink:
    def test_suspicious_keywords(self):
        # Each keyword adds 2 points
        assert _score_link("https://wa.me/12345") == 2  # whatsapp
        assert _score_link("https://t.me/channel") == 2  # telegram
        assert _score_link("https://bit.ly/xyz") == 2  # bit.ly
        assert _score_link("https://linktr.ee/user") == 2  # linktr.ee

    def test_multiple_keywords(self):
        assert _score_link("https://wa.me/bit.ly") == 4  # whatsapp + bit.ly

    def test_clean_link(self):
        # Note: ".com" is in SUSPICIOUS_LINK_KEYWORDS, so any .com link scores
        assert _score_link("https://example.com") == 2
        assert _score_link("") == 0
        assert _score_link(None) == 0


class TestScoreVideo:
    def test_clean_video(self):
        video = {
            "description": "Just a fun video",
            "author": "cooluser",
            "hashtags": ["#fun", "#life"],
            "likes": "1000",
            "comments": "50",
            "shares": "10",
        }
        score = score_video(video)
        # Low engagement adds points: likes < 1000 (+1), comments < 15 (+1), shares < 5 (+1)
        # This video has likes=1000 (not < 1000), comments=50 (not < 15), shares=10 (not < 5)
        assert score == 0

    def test_low_engagement(self):
        video = {
            "description": "Check this out",
            "author": "user",
            "hashtags": [],
            "likes": "500",      # < 1000 -> +1
            "comments": "10",     # < 15 -> +1
            "shares": "2",        # < 5 -> +1
        }
        score = score_video(video)
        assert score == 3  # all three engagement signals

    def test_scam_keywords_in_description(self):
        video = {
            "description": "free money giveaway click the link",
            "author": "scammer",
            "hashtags": [],
            "likes": "5000",
            "comments": "100",
            "shares": "20",
        }
        score = score_video(video)
        # "free money" + "giveaway" + "click the link" = 3 keywords * 2 = 6
        assert score >= 6

    def test_phone_in_description(self):
        video = {
            "description": "Call me at 555-123-4567",
            "author": "user",
            "hashtags": [],
            "likes": "5000",
            "comments": "100",
            "shares": "20",
        }
        score = score_video(video)
        assert score >= 2  # phone number adds 2


class TestScoreAccount:
    def test_clean_account(self):
        video = {
            "bio": "Just a regular user",
            "bio_link": "https://example.com",
        }
        score = score_account(video)
        # Note: ".com" in SUSPICIOUS_LINK_KEYWORDS adds 2
        assert score == 2

    def test_scam_keywords_in_bio(self):
        video = {
            "bio": "free money giveaway dm me",
            "bio_link": "https://example.com",
        }
        score = score_account(video)
        # "free money" + "giveaway" + "dm me" = 3 * 2 = 6
        assert score >= 6

    def test_suspicious_bio_link(self):
        video = {
            "bio": "Check my link",
            "bio_link": "https://wa.me/123456",
        }
        score = score_account(video)
        assert score >= 2  # whatsapp in link

    def test_phone_in_bio(self):
        video = {
            "bio": "Contact: 555-123-4567",
            "bio_link": "https://example.com",
        }
        score = score_account(video)
        assert score >= 2


class TestIsScam:
    def test_combined_score(self):
        video = {
            "description": "free money giveaway",
            "author": "scammer",
            "hashtags": ["#crypto"],
            "likes": "500",
            "comments": "10",
            "shares": "2",
            "bio": "dm me for info",
            "bio_link": "https://wa.me/123",
        }
        score = is_scam(video)
        # Video: 3 keywords*2 + 3 engagement + phone = 12
        # Account: 1 keyword*2 + 1 link = 3
        # Total = 15
        assert score >= 10


class TestGetScamReasons:
    def test_returns_list(self):
        video = {
            "description": "free money giveaway",
            "author": "user",
            "hashtags": ["#crypto"],
            "bio": "dm me",
            "bio_link": "https://wa.me/123",
        }
        reasons = get_scam_reasons(video)
        assert isinstance(reasons, list)
        assert len(reasons) > 0
        # Check expected reasons are present
        assert any("free money" in r.lower() for r in reasons)
        assert any("giveaway" in r.lower() for r in reasons)
        assert any("#crypto" in r for r in reasons)


class TestGetScoreLabel:
    def test_labels(self):
        assert get_score_label(0) == "Clean"
        assert get_score_label(1) == "Low Risk"
        assert get_score_label(2) == "Suspicious"
        assert get_score_label(3) == "Suspicious"
        assert get_score_label(4) == "Probable Scam"
        assert get_score_label(6) == "Probable Scam"
        assert get_score_label(7) == "Almost Certainly a Scam"
        assert get_score_label(100) == "Almost Certainly a Scam"


class TestConstants:
    def test_keywords_not_empty(self):
        assert len(SCAM_KEYWORDS) > 0

    def test_hashtags_not_empty(self):
        assert len(SCAM_HASHTAGS) > 0

    def test_link_keywords_not_empty(self):
        assert len(SUSPICIOUS_LINK_KEYWORDS) > 0

    def test_known_keywords_present(self):
        assert "free money" in [k.lower() for k in SCAM_KEYWORDS]
        assert "#crypto" in [h.lower() for h in SCAM_HASHTAGS]
        assert "whatsapp" in [k.lower() for k in SUSPICIOUS_LINK_KEYWORDS]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])