import re
import os
import socket
import requests
import joblib
import pandas as pd
import numpy as np
import warnings
import ipaddress
from urllib.parse import urlparse
from datetime import datetime
from bs4 import BeautifulSoup

warnings.filterwarnings("ignore")

FEATURE_NAMES = [
    "having_IP_Address", "URL_Length", "Shortining_Service", "having_At_Symbol",
    "double_slash_redirecting", "Prefix_Suffix", "having_Sub_Domain", "SSLfinal_State",
    "Domain_registeration_length", "Favicon", "port", "HTTPS_token", "Request_URL",
    "URL_of_Anchor", "Links_in_tags", "SFH", "Submitting_to_email", "Abnormal_URL",
    "Redirect", "on_mouseover", "RightClick", "popUpWidow", "Iframe", "age_of_domain",
    "DNSRecord", "web_traffic", "Page_Rank", "Google_Index", "Links_pointing_to_page",
    "Statistical_report"
]

def is_public_ip(hostname):
    """Prevents SSRF by checking if resolved IP is private/loopback/metadata."""
    try:
        clean_host = hostname.split(":")[0]
        ip_str = socket.gethostbyname(clean_host)
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except Exception:
        return False

def safe_fetch_html(url):
    """Streams response safely, restricting size to 2MB and checking Content-Type."""
    try:
        hostname = urlparse(url).netloc
        if not is_public_ip(hostname):
            print(f"    [SECURITY] Blocked SSRF attempt to non-public host: {hostname}")
            return None

        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishGuard/2.0"}
        resp = requests.get(url, timeout=3, headers=headers, stream=True, allow_redirects=True)
        
        content_type = resp.headers.get("Content-Type", "").lower()
        if "text/html" not in content_type:
            return None

        content = bytearray()
        max_bytes = 2 * 1024 * 1024  # 2 MB limit
        for chunk in resp.iter_content(chunk_size=4096):
            content.extend(chunk)
            if len(content) > max_bytes:
                break

        return BeautifulSoup(content.decode("utf-8", errors="ignore"), "html.parser")
    except Exception as e:
        print(f"    [HTML Fetch Error]: {e}")
        return None

def having_IP_Address(url):
    try:
        hostname = urlparse(url).netloc.split(":")[0]
        ipaddress.ip_address(hostname)
        return 1
    except ValueError:
        return -1

def URL_Length(url):
    return -1 if len(url) < 54 else (0 if len(url) <= 75 else 1)

def Shortining_Service(url):
    shorteners = r"bit\.ly|goo\.gl|tinyurl|ow\.ly|t\.co|is\.gd|cli\.gs|tiny\.cc|cutt\.ly|rb\.gy|t\.ly"
    return 1 if re.search(shorteners, url) else -1

def having_At_Symbol(url):
    return 1 if "@" in url else -1

def double_slash_redirecting(url):
    path = urlparse(url).path
    return 1 if "//" in path else -1

def Prefix_Suffix(url):
    hostname = urlparse(url).netloc
    return 1 if "-" in hostname else -1

def having_Sub_Domain(url):
    hostname = re.sub(r"^www\.", "", urlparse(url).netloc)
    dot_count = hostname.count(".")
    return -1 if dot_count == 1 else (0 if dot_count == 2 else 1)

def SSLfinal_State(url):
    return -1 if urlparse(url).scheme == "https" else 1

def Domain_registeration_length(domain_info):
    try:
        if not domain_info or not domain_info.expiration_date:
            return 1
        exp = domain_info.expiration_date
        exp = exp[0] if isinstance(exp, list) else exp
        if hasattr(exp, 'tzinfo') and exp.tzinfo:
            exp = exp.replace(tzinfo=None)
        return -1 if (exp - datetime.now()).days >= 365 else 1
    except Exception:
        return 1

def Favicon(url, soup):
    if not soup: return 0
    try:
        icons = soup.find_all("link", rel=lambda v: v and "icon" in " ".join(v).lower())
        base = urlparse(url).netloc
        for icon in icons:
            href = icon.get("href", "")
            if href and urlparse(href).netloc and urlparse(href).netloc != base:
                return 1
        return -1
    except Exception:
        return 0

def port(url):
    parsed = urlparse(url)
    return 1 if parsed.port and parsed.port not in (80, 443) else -1

def HTTPS_token(url):
    hostname = urlparse(url).netloc
    return 1 if "https" in hostname.lower() and urlparse(url).scheme != "https" else -1

def Request_URL(url, soup):
    if not soup: return 0
    try:
        base = urlparse(url).netloc
        tags = soup.find_all(["img", "video", "audio", "script"])
        total, external = 0, 0
        for tag in tags:
            src = tag.get("src", "")
            if src:
                total += 1
                if src.startswith("http") and urlparse(src).netloc != base:
                    external += 1
        if total == 0: return -1
        ratio = external / total
        return -1 if ratio < 0.22 else (0 if ratio < 0.61 else 1)
    except Exception:
        return 0

def URL_of_Anchor(url, soup):
    if not soup: return 0
    try:
        base = urlparse(url).netloc
        anchors = soup.find_all("a", href=True)
        total, suspicious = 0, 0
        for a in anchors:
            href = a.get("href", "")
            total += 1
            if href in ("#", "", "javascript:void(0)"):
                suspicious += 1
            elif href.startswith("http") and urlparse(href).netloc != base:
                suspicious += 1
        if total == 0: return -1
        ratio = suspicious / total
        return -1 if ratio < 0.31 else (0 if ratio < 0.67 else 1)
    except Exception:
        return 0

def Links_in_tags(url, soup):
    if not soup: return 0
    try:
        base = urlparse(url).netloc
        tags = soup.find_all(["meta", "script", "link"])
        total, external = 0, 0
        for tag in tags:
            href = tag.get("href") or tag.get("src") or ""
            if href and href.startswith("http"):
                total += 1
                if urlparse(href).netloc != base:
                    external += 1
        if total == 0: return -1
        ratio = external / total
        return -1 if ratio < 0.17 else (0 if ratio < 0.81 else 1)
    except Exception:
        return 0

def SFH(url, soup):
    if not soup: return 0
    try:
        base = urlparse(url).netloc
        for form in soup.find_all("form", action=True):
            action = form["action"]
            if action in ("", "about:blank") or (action.startswith("http") and urlparse(action).netloc != base):
                return 1
        return -1
    except Exception:
        return 0

def Submitting_to_email(url, soup):
    if not soup: return -1
    try:
        for form in soup.find_all("form", action=True):
            if "mailto:" in form.get("action", "").lower():
                return 1
        return -1
    except Exception:
        return -1

def Abnormal_URL(url, domain_info):
    try:
        if not domain_info or not domain_info.domain: return 1
        hostname = urlparse(url).netloc
        reg_domain = domain_info.domain if isinstance(domain_info.domain, str) else domain_info.domain[0]
        return -1 if reg_domain.lower() in hostname.lower() else 1
    except Exception:
        return 1

def Redirect(url):
    return 1 if url.count("//") > 1 else -1

def on_mouseover(url, soup):
    if not soup: return -1
    try:
        scripts = " ".join([str(s) for s in soup.find_all("script")])
        return 1 if "onmouseover" in scripts.lower() and "window.status" in scripts.lower() else -1
    except Exception:
        return -1

def RightClick(url, soup):
    if not soup: return -1
    try:
        scripts = " ".join([str(s) for s in soup.find_all("script")])
        return 1 if "event.button==2" in scripts or "contextmenu" in scripts.lower() else -1
    except Exception:
        return -1

def popUpWidow(url, soup):
    if not soup: return -1
    try:
        scripts = " ".join([str(s) for s in soup.find_all("script")])
        return 1 if "prompt(" in scripts or "window.open(" in scripts else -1
    except Exception:
        return -1

def Iframe(url, soup):
    if not soup: return -1
    try:
        for iframe in soup.find_all("iframe"):
            if iframe.get("frameborder") == "0" or not iframe.get("src"):
                return 1
        return -1
    except Exception:
        return -1

def age_of_domain(domain_info):
    try:
        if not domain_info or not domain_info.creation_date: return 1
        creation = domain_info.creation_date
        creation = creation[0] if isinstance(creation, list) else creation
        if hasattr(creation, 'tzinfo') and creation.tzinfo:
            creation = creation.replace(tzinfo=None)
        return -1 if (datetime.now() - creation).days >= 180 else 1
    except Exception:
        return 1

def DNSRecord(domain_info):
    try:
        return -1 if domain_info and domain_info.domain else 1
    except Exception:
        return 1

def web_traffic(url):
    hostname = urlparse(url).netloc.lower()
    known = ["google.com", "facebook.com", "amazon.com", "youtube.com", "wikipedia.org", "paypal.com"]
    return -1 if any(hostname == k or hostname.endswith("." + k) for k in known) else 0

def Page_Rank(url): return 0
def Google_Index(url): return 0
def Links_pointing_to_page(url, soup): return 0

def Statistical_report(url):
    hostname = urlparse(url).netloc
    flagged = [".tk", ".ml", ".ga", ".cf", ".gq"]
    return 1 if any(hostname.endswith(f) for f in flagged) else -1


def extract_features_df(url, fetch_html=True, skip_whois=False):
    soup = safe_fetch_html(url) if fetch_html else None
    domain_info = None

    if not skip_whois:
        try:
            import whois as whois_lib
            hostname = urlparse(url).netloc.split(":")[0]
            if is_public_ip(hostname):
                domain_info = whois_lib.whois(hostname)
        except Exception as e:
            print(f"    [WHOIS Error]: {e}")

    feature_dict = {
        "having_IP_Address": having_IP_Address(url),
        "URL_Length": URL_Length(url),
        "Shortining_Service": Shortining_Service(url),
        "having_At_Symbol": having_At_Symbol(url),
        "double_slash_redirecting": double_slash_redirecting(url),
        "Prefix_Suffix": Prefix_Suffix(url),
        "having_Sub_Domain": having_Sub_Domain(url),
        "SSLfinal_State": SSLfinal_State(url),
        "Domain_registeration_length": Domain_registeration_length(domain_info),
        "Favicon": Favicon(url, soup),
        "port": port(url),
        "HTTPS_token": HTTPS_token(url),
        "Request_URL": Request_URL(url, soup),
        "URL_of_Anchor": URL_of_Anchor(url, soup),
        "Links_in_tags": Links_in_tags(url, soup),
        "SFH": SFH(url, soup),
        "Submitting_to_email": Submitting_to_email(url, soup),
        "Abnormal_URL": Abnormal_URL(url, domain_info),
        "Redirect": Redirect(url),
        "on_mouseover": on_mouseover(url, soup),
        "RightClick": RightClick(url, soup),
        "popUpWidow": popUpWidow(url, soup),
        "Iframe": Iframe(url, soup),
        "age_of_domain": age_of_domain(domain_info),
        "DNSRecord": DNSRecord(domain_info),
        "web_traffic": web_traffic(url),
        "Page_Rank": Page_Rank(url),
        "Google_Index": Google_Index(url),
        "Links_pointing_to_page": Links_pointing_to_page(url, soup),
        "Statistical_report": Statistical_report(url)
    }

    # Guarantees strictly ordered DataFrame mapping to avoid feature alignment bugs
    return pd.DataFrame([feature_dict], columns=FEATURE_NAMES)


def scan_url(url, fetch_html=True, skip_whois=False):
    MODEL_FILE = os.path.join(os.path.dirname(__file__), "hybrid_model.pkl")
    if not os.path.exists(MODEL_FILE):
        return {"error": f"Model file '{MODEL_FILE}' not found. Run build_system.py first."}

    # 1. Extract features into a strictly ordered DataFrame
    features_df = extract_features_df(url, fetch_html=fetch_html, skip_whois=skip_whois)

    # 2. Run pure inference through the model
    model = joblib.load(MODEL_FILE)
    prediction = model.predict(features_df)[0]
    probabilities = model.predict_proba(features_df)[0]

    is_phishing = bool(prediction == 1)
    risk_score = float(probabilities[1]) * 100
    confidence = abs(risk_score - 50) * 2

    # 3. Return results based purely on model confidence
    row = features_df.iloc[0]
    return {
        "url": url,
        "is_phishing": is_phishing,
        "label": "PHISHING" if is_phishing else "LEGITIMATE",
        "confidence": round(confidence, 2),
        "risk_score": round(risk_score, 2),
        "features": {
            "has_ip": bool(row["having_IP_Address"] == 1),
            "url_length": int(row["URL_Length"]),
            "uses_shortener": bool(row["Shortining_Service"] == 1),
            "has_at_symbol": bool(row["having_At_Symbol"] == 1),
            "uses_https": bool(row["SSLfinal_State"] == -1),
            "domain_age_suspicious": bool(row["age_of_domain"] == 1),
            "has_prefix_suffix": bool(row["Prefix_Suffix"] == 1),
        }
    }

if __name__ == "__main__":
    print(scan_url("https://www.google.com", fetch_html=False))
    print()
    print(scan_url("http://paypal-security-check-unusual-activity.com", fetch_html=False))