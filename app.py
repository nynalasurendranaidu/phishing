"""PhishGuard backend: scores a URL for phishing / scam signals."""
import os
import re
import ipaddress
from urllib.parse import urlparse, unquote

import requests
import tldextract
from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
# Set ALLOWED_ORIGIN to your GitHub Pages URL in production, e.g. https://you.github.io
CORS(app, origins=os.environ.get("ALLOWED_ORIGIN", "*"))

# Offline suffix list (no network call at startup)
extract = tldextract.TLDExtract(suffix_list_urls=())

SAFE_BROWSING_KEY = os.environ.get("SAFE_BROWSING_API_KEY")  # optional

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "cutt.ly", "rb.gy", "shorturl.at"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk",
              "ml", "cf", "ga", "work", "support", "rest", "icu", "cam"}
KEYWORDS = ["login", "signin", "verify", "update", "secure", "account",
            "password", "bank", "wallet", "confirm", "suspend", "unlock",
            "invoice", "refund", "prize", "winner", "claim", "free", "gift",
            "urgent", "otp", "kyc"]
BRANDS = ["google", "paypal", "amazon", "apple", "microsoft", "facebook",
          "instagram", "netflix", "whatsapp", "sbi", "hdfc", "icici", "paytm",
          "phonepe", "binance", "coinbase", "dhl", "fedex", "irs", "uidai"]


def edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalize(raw):
    raw = raw.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
        raw = "http://" + raw
    return raw


def safe_browsing(url):
    """Optional: Google Safe Browsing lookup. Returns list of threat types."""
    if not SAFE_BROWSING_KEY:
        return []
    body = {
        "client": {"clientId": "phishguard", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        r = requests.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": SAFE_BROWSING_KEY}, json=body, timeout=4)
        return [m["threatType"] for m in r.json().get("matches", [])]
    except Exception:
        return []


def analyze(raw):
    url = normalize(raw)
    p = urlparse(url)
    host = (p.hostname or "").lower()
    reasons = []  # (points, message)

    if not host or "." not in host:
        return {"url": raw, "score": 0, "verdict": "invalid",
                "reasons": ["That does not look like a web address."]}

    ext = extract(host)
    domain = ext.domain
    registered = ".".join(x for x in (ext.domain, ext.suffix) if x)

    # --- Structural checks ---
    if p.scheme != "https":
        reasons.append((15, "Connection is not encrypted (no HTTPS)."))
    try:
        ipaddress.ip_address(host)
        reasons.append((30, "Uses a raw IP address instead of a domain name."))
    except ValueError:
        pass
    if "@" in p.netloc:
        reasons.append((25, "Contains '@' which can hide the real destination."))
    if "xn--" in host:
        reasons.append((25, "Uses punycode, often for look-alike characters."))
    if len(url) > 100:
        reasons.append((10, "Unusually long address."))
    if host.count(".") >= 4:
        reasons.append((15, "Has many subdomains, a common way to fake a trusted name."))
    if domain.count("-") >= 2:
        reasons.append((10, "Domain has several hyphens."))
    if registered in SHORTENERS:
        reasons.append((15, "Link shortener hides where the link really goes."))
    if ext.suffix.split(".")[-1] in RISKY_TLDS:
        reasons.append((15, f"'.{ext.suffix}' is a domain ending often used in scams."))
    if re.search(r"\d", domain) and re.search(r"[a-z]", domain) and re.search(r"[0il1]{2,}", domain):
        reasons.append((5, "Domain mixes letters and numbers that look alike."))

    # --- Content checks ---
    text = unquote(host + p.path + p.query).lower()
    hits = [k for k in KEYWORDS if k in text]
    if hits:
        reasons.append((min(5 * len(hits), 20),
                        "Pressure or account words in the address: " + ", ".join(hits[:5]) + "."))

    # --- Brand impersonation ---
    for brand in BRANDS:
        if domain == brand:
            break  # the real brand name as the registered domain
        if brand in host:
            reasons.append((30, f"Mentions '{brand}' but the real site is '{registered}'."))
            break
        if abs(len(domain) - len(brand)) <= 2 and edit_distance(domain, brand) <= 2 and len(brand) > 4:
            reasons.append((35, f"'{domain}' is a near-copy of '{brand}'."))
            break

    # --- Threat feed ---
    threats = safe_browsing(url)
    if threats:
        reasons.append((60, "Google Safe Browsing flags this URL: " + ", ".join(threats) + "."))

    score = min(sum(pts for pts, _ in reasons), 100)
    verdict = "dangerous" if score >= 60 else "suspicious" if score >= 30 else "likely safe"
    return {
        "url": raw,
        "host": host,
        "registered_domain": registered,
        "score": score,
        "verdict": verdict,
        "reasons": [m for _, m in sorted(reasons, reverse=True)] or ["No warning signs found."],
        "feed_checked": bool(SAFE_BROWSING_KEY),
    }


@app.get("/")
def health():
    return jsonify(status="ok")


@app.post("/api/check")
def check():
    data = request.get_json(silent=True) or {}
    raw = (data.get("url") or "").strip()
    if not raw or len(raw) > 2000:
        return jsonify(error="Send a URL under 2000 characters."), 400
    return jsonify(analyze(raw))


if __name__ == "__main__":
    app.run(port=5000, debug=True)
