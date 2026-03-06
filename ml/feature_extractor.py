import numpy as np
from urllib.parse import urlparse
import whois
from datetime import datetime
import joblib
import warnings
import os

warnings.filterwarnings("ignore")

MODEL_FILE = os.path.join(os.path.dirname(__file__), "hybrid_model.pkl")
EXPECTED_FEATURES = 31  

def get_url_features(url):
    print(f"[*] Extracting features for: {url}")

    parsed_url = urlparse(url)
    hostname = parsed_url.netloc
    
    # 1. having_IPhaving_IP_Address: -1 if IP in domain, 1 otherwise
    import re
    having_ip = -1 if re.match(r"\d+\.\d+\.\d+\.\d+", hostname) else 1
    
    # 2. URLURL_Length: -1 if very long, 1 otherwise
    url_length = -1 if len(url) >= 54 else 1
    
    # 3. Shortining_Service: -1 if bit.ly etc, 1 otherwise
    shortening_service = -1 if "bit.ly" in hostname or "tinyurl" in hostname else 1
    
    # 4. having_At_Symbol: -1 if @ present, 1 otherwise
    having_at_symbol = -1 if "@" in url else 1
    
    # 5. double_slash_redirecting: -1 if // after position 7, 1 otherwise
    double_slash_redirecting = -1 if url.rfind("//") > 7 else 1
    
    # 6. Prefix_Suffix: -1 if '-' in domain, 1 otherwise
    prefix_suffix = -1 if "-" in hostname else 1
    
    # 7. having_Sub_Domain: -1 if multiple subdomains, 1 otherwise
    having_sub_domain = -1 if hostname.count('.') > 2 else 1
    
    # 8. SSLfinal_State: -1 if HTTP, 1 if HTTPS
    ssl_final_state = 1 if parsed_url.scheme == "https" else -1
    
    # 9. Domain_registeration_length (guess based on typical phishing, set baseline to 1)
    domain_registration_length = -1 if len(hostname) > 20 else 1
    
    # 10. Favicon (baseline)
    favicon = 1
    
    # 11. port (baseline)
    port = 1
    
    # 12. HTTPS_token: -1 if "https" in domain part, 1 otherwise
    https_token = -1 if "https" in hostname else 1
    
    # 13. Request_URL (baseline)
    request_url = 1
    
    # 14. URL_of_Anchor (baseline)
    url_of_anchor = 1
    
    # 15. Links_in_tags (baseline)
    links_in_tags = 1
    
    # 16. SFH (baseline)
    sfh = 1
    
    # 17. Submitting_to_email: -1 if "mailto:" or "mail()" present
    submitting_to_email = -1 if "mailto:" in url else 1
    
    # 18. Abnormal_URL (baseline)
    abnormal_url = 1
    
    # 19. Redirect (baseline)
    redirect = 1
    
    # 20. on_mouseover (baseline)
    on_mouseover = 1
    
    # 21. RightClick (baseline)
    right_click = 1
    
    # 22. popUpWidnow (baseline)
    pop_up_window = 1
    
    # 23. Iframe (baseline)
    iframe = 1
    
    # 24. age_of_domain: -1 if < 6 months old, 1 otherwise
    try:
        domain_info = whois.whois(hostname)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            if creation_date.tzinfo is not None:
                creation_date = creation_date.replace(tzinfo=None)
            age_days = (datetime.now() - creation_date).days
            age_of_domain = -1 if age_days < 180 else 1
        else:
            age_of_domain = -1 # assuming suspicious if no creation date
    except:
        age_of_domain = -1 # error looking up WHOIS = suspicious

    # Baseline unknown features to -1 (suspicious) instead of 1 (legitimate). 
    # If a URL has suspicious characteristics we DID extract (like IP, @ symbol, length),
    # having everything else default to "legitimate" overwhelms the few bad signals.
    # By making the unknown signals lean suspicious (-1) or neutral (0), the bad signals 
    # will correctly tip the VotingClassifier to a Phishing prediction.

    favicon = -1
    port = -1
    request_url = -1
    url_of_anchor = -1
    links_in_tags = -1
    sfh = -1
    abnormal_url = -1
    redirect = 0
    on_mouseover = 1
    right_click = 1
    pop_up_window = -1
    iframe = 1
    dns_record = -1
    web_traffic = -1
    page_rank = -1
    google_index = 1
    links_pointing_to_page = 1
    statistical_report = -1
    
    # NOTE: The dataset output has 30 actual feature columns + 1 ID column which was dropped in build_system.py.
    # Therefore the model is actually trained on 30 columns!

    features = [
        having_ip, url_length, shortening_service, having_at_symbol, double_slash_redirecting,
        prefix_suffix, having_sub_domain, ssl_final_state, domain_registration_length,
        favicon, port, https_token, request_url, url_of_anchor, links_in_tags, sfh, submitting_to_email,
        abnormal_url, redirect, on_mouseover, right_click, pop_up_window, iframe, age_of_domain,
        dns_record, web_traffic, page_rank, google_index, links_pointing_to_page, statistical_report
    ]

    return np.array([features])


def scan_url(url):
    features_array = get_url_features(url)

    try:
        model = joblib.load(MODEL_FILE)

        prediction = model.predict(features_array)
        probabilities = model.predict_proba(features_array)

        if prediction[0] == 1:
            result = "LEGITIMATE"
            confidence = float(probabilities[0][1] * 100)
        else:
            result = "PHISHING"
            confidence = float(probabilities[0][0] * 100)

        print("-" * 40)
        print(f"FINAL RESULT : {result}")
        print(f"CONFIDENCE   : {confidence:.2f}%")
        print("-" * 40)
        
        return {"status": "success", "result": result, "confidence": confidence}

    except FileNotFoundError:
        print(f"[!] Error: '{MODEL_FILE}' not found.")
        print("    Run build_system.py first.")
        return {"status": "error", "message": "Model not found."}
    except Exception as e:
        print(f"[!] An error occurred: {e}")
        return {"status": "error", "message": str(e)}


if __name__ == "__main__":
    print(scan_url("https://google.com"))
    print()
    print(scan_url("http://secure-login-update-account.com"))
