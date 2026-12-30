"""VERDICT detection engine: a Naive Bayes text classifier plus forensic heuristics
(homoglyphs, link expansion, hosting geography, sender and phone checks).

All strings returned for display are HTML-escaped here, because the front end
renders alert and link entries as HTML.
"""
import ipaddress
import os
import re
import socket
import time
from html import escape
from urllib.parse import urljoin, urlparse

import pandas as pd
import phonenumbers
import requests
import tldextract
from phonenumbers import carrier, geocoder
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import NewConnectionError

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "data", "sms.tsv")  # SMS Spam Collection (UCI)

# Offline suffix list so tldextract never writes a cache to a read-only filesystem.
_tld = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_model = None

MAX_URLS = 5
MAX_REDIRECTS = 5
LINK_BUDGET = 15  # seconds per scan: no new hop or lookup starts after this


# --- 1. CORE ML ---
def build_model():
    """Character n-gram TF-IDF + linear SVM, calibrated so it outputs real probabilities.

    Character n-grams (2-5 letters, within word boundaries) catch obfuscated spam like "fr33 pr1ze"
    that a word model misses. Measured with 5-fold cross-validation in evaluate.py: precision 0.993,
    recall 0.960, F1 0.976 on the spam class. The previous word-level Naive Bayes model only
    reached 0.782 recall, missing about 1 in 5 spam messages.
    """
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True, min_df=2)),
        ("clf", CalibratedClassifierCV(LinearSVC(C=1, class_weight="balanced"), cv=3)),
    ])


def load_dataset():
    df = pd.read_csv(DATASET_PATH, sep="\t", header=None, names=["label", "message"])
    return df["message"], df.label.map({"ham": 0, "spam": 1})


def train():
    """Train the model in memory (a few seconds on startup)."""
    global _model
    X, y = load_dataset()
    _model = build_model().fit(X, y)
    return _model


def predict_text_ml(text):
    """Returns (verdict, spam_probability_percent)."""
    model = _model or train()
    p_spam = float(model.predict_proba([text])[0][1])
    return ("SPAM" if p_spam >= 0.5 else "SAFE"), round(p_spam * 100, 1)


# --- 2. OCR (needs the Tesseract binary; unavailable on serverless hosts) ---
def ocr_available():
    try:
        import pytesseract
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        return False


def extract_text_from_image(image_path):
    try:
        import pytesseract
        from PIL import Image
        return pytesseract.image_to_string(Image.open(image_path)).strip()
    except Exception:
        return ""


# --- 3. HOMOGLYPH DETECTOR ---
_DANGEROUS = re.compile(r"[Ѐ-ӿͰ-Ͽ]")  # Cyrillic, Greek
_LATIN = re.compile(r"[a-zA-Z]")


def detect_homoglyphs(text):
    """Flag words that mix Latin letters with look-alike Cyrillic/Greek letters."""
    risks = []
    for word in text.split():
        if _LATIN.search(word) and _DANGEROUS.search(word):
            risks.append(
                f"🅰️ <b>Homoglyph Detected:</b> The word '{escape(word[:80])}' contains hidden "
                "Cyrillic/Greek characters. This is a common phishing tactic."
            )
    return risks


# --- 4. PHONE FORENSICS ---
SUSPICIOUS_CARRIERS = ["Google", "Twilio", "Bandwidth", "Skype", "Vonage", "TextNow"]


def analyze_phone(number_str):
    risks = []
    try:
        parsed = phonenumbers.parse(number_str, None)
        if not phonenumbers.is_valid_number(parsed):
            return [f"⚠️ <b>Invalid Number:</b> {escape(number_str)} does not match global telecom standards."]
        loc = geocoder.description_for_number(parsed, "en")
        car = carrier.name_for_number(parsed, "en")
        risks.append(f"ℹ️ <b>Phone Scan:</b> {escape(loc)} | Carrier: {escape(car) if car else 'Unknown'}")
        if car and any(s in car for s in SUSPICIOUS_CARRIERS):
            risks.append(
                f"🚨 <b>Burner Phone Risk:</b> Number belongs to '{escape(car)}' (VoIP). "
                "High likelihood of scammer."
            )
    except Exception:
        pass
    return risks


# --- 5. LINK & GEO ANALYSIS ---
def _public_ip(host):
    """Resolve host and return its IP only if every address is publicly routable."""
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return None
    ips = {info[4][0] for info in infos}
    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:
            return None
    return next(iter(ips), None)


def _refuse_private_peer(conn, sock):
    """Check the address the socket really reached, before any request is sent on it. Looking the name
    up first isn't enough on its own: DNS can answer differently the second time."""
    if not ipaddress.ip_address(sock.getpeername()[0]).is_global:
        sock.close()
        raise NewConnectionError(conn, "refusing a non-public address")
    return sock


class _PublicHTTPConnection(HTTPConnection):
    def _new_conn(self):
        return _refuse_private_peer(self, super()._new_conn())


class _PublicHTTPSConnection(HTTPSConnection):
    def _new_conn(self):
        return _refuse_private_peer(self, super()._new_conn())


class _PublicHTTPPool(HTTPConnectionPool):
    ConnectionCls = _PublicHTTPConnection


class _PublicHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _PublicHTTPSConnection


class _PublicOnlyAdapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _PublicHTTPPool, "https": _PublicHTTPSPool}


def _head(url):
    with requests.Session() as session:
        session.trust_env = False  # a proxy would hide the real peer address
        session.mount("http://", _PublicOnlyAdapter())
        session.mount("https://", _PublicOnlyAdapter())
        return session.head(url, allow_redirects=False, timeout=3,
                            headers={"User-Agent": "VERDICT-link-scanner/1.0"})


def _hostname(url):
    """Host part of a URL, or "" if the URL is malformed (urlparse raises on "http://[oops")."""
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""


def expand_url(url, deadline=None):
    """Follow redirects one hop at a time, refusing private, loopback or link-local targets (SSRF guard)."""
    current = url
    for _ in range(MAX_REDIRECTS):
        if deadline and time.monotonic() > deadline:
            return current
        host = _hostname(current)
        if not host or urlparse(current).scheme not in ("http", "https"):
            return current
        if _public_ip(host) is None:
            return current
        try:
            resp = _head(current)
            location = resp.headers.get("Location")
            if not (resp.is_redirect and location):
                return current
            current = urljoin(current, location)
        except (requests.RequestException, ValueError):
            return current
    return current


def get_geo_location(host):
    ip = _public_ip(host)
    if not ip:
        return "Unknown", "Unknown"
    try:
        data = requests.get(f"http://ip-api.com/json/{ip}", timeout=2).json()
        if data.get("status") == "success":
            return f"{data.get('country')}, {data.get('city')}", data.get("country")
    except (requests.RequestException, ValueError):
        pass
    return "Unknown", "Unknown"


HIGH_RISK_COUNTRIES = ["Russia", "China", "North Korea", "Iran", "Nigeria"]
_IP_URL = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def analyze_links(text):
    urls = re.findall(r"(https?://\S+)", text)[:MAX_URLS]
    risks, final_urls = [], []
    deadline = time.monotonic() + LINK_BUDGET
    for url in urls:
        real_url = expand_url(url, deadline)
        host = _hostname(real_url)
        ext = _tld(real_url)
        domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
        location, country = "Unknown", "Unknown"
        if time.monotonic() < deadline:
            location, country = get_geo_location(host)

        final_urls.append(
            f"{escape(url)} <br>⬇️ <br><b>{escape(real_url)}</b> <br>🌍 <b>{escape(location)}</b>"
        )
        risks.extend(detect_homoglyphs(domain))
        if country in HIGH_RISK_COUNTRIES:
            risks.append(f"🚩 <b>Geo Alert:</b> Server hosted in {escape(country)}.")
        if _IP_URL.match(host):
            risks.append(f"⚠️ <b>IP URL:</b> {escape(real_url)} (Phishing Risk)")
    return final_urls, risks


# --- 6. SENDER ANALYSIS ---
FREE_PROVIDERS = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com"]


def analyze_sender(sender):
    sender = sender.strip()[:200]
    if not sender:
        return []
    if re.match(r"^[\+\d\-\(\)\s]+$", sender) and len(re.sub(r"\D", "", sender)) > 6:
        return analyze_phone(sender)
    risks = []
    sender = sender.lower()
    if "@" in sender:
        domain = sender.split("@")[-1]
        if domain in FREE_PROVIDERS:
            risks.append(f"ℹ️ <b>Free Provider:</b> Sender using {escape(domain)}.")
        risks.extend(detect_homoglyphs(sender))
    return risks
