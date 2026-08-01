import os
import re
from urllib.parse import urlparse
import numpy as np
import joblib

MODELS_DIR = os.path.join(os.path.dirname(__file__), 'models')

# Load models lazily or on import
email_model = None
email_vectorizer = None
url_model = None
url_scaler = None

def load_models():
    global email_model, email_vectorizer, url_model, url_scaler
    email_model_path = os.path.join(MODELS_DIR, 'email_model.joblib')
    email_vec_path = os.path.join(MODELS_DIR, 'email_vectorizer.joblib')
    url_model_path = os.path.join(MODELS_DIR, 'url_model.joblib')
    url_scaler_path = os.path.join(MODELS_DIR, 'url_scaler.joblib')

    if not (os.path.exists(email_model_path) and os.path.exists(url_model_path)):
        # Import and train if missing
        from train_model import train_email_model, train_url_model
        train_email_model()
        train_url_model()

    if email_model is None:
        email_model = joblib.load(email_model_path)
        email_vectorizer = joblib.load(email_vec_path)
        url_model = joblib.load(url_model_path)
        url_scaler = joblib.load(url_scaler_path)

# Rule-based threat trigger keywords
URGENCY_KEYWORDS = ['urgent', 'immediately', 'suspended', 'action required', 'warning', 'expired', 'lock', 'compromised', 'restrict', 'alert']
FINANCIAL_KEYWORDS = ['ssn', 'bank', 'credit card', 'password', 'login', 'wire transfer', 'refund', 'lottery', 'pay', 'billing', 'wallet', 'deposit']
SUSPICIOUS_KEYWORDS = ['login', 'verify', 'account', 'update', 'banking', 'secure', 'ebayisapi', 'paypal', 'signin', 'confirm', 'free', 'bonus', 'admin', 'wallet']
SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click', '.link', '.buzz', '.info', '.site']

def predict_email(text):
    load_models()
    text_clean = str(text).strip()
    if not text_clean:
        return {
            'error': 'Email body content cannot be empty.'
        }

    # Vectorize and predict
    X_vec = email_vectorizer.transform([text_clean])
    probs = email_model.predict_proba(X_vec)[0]
    
    # Class order: [0=Legitimate, 1=Phishing]
    phishing_prob = float(probs[1]) if len(probs) > 1 else float(probs[0])
    legit_prob = 1.0 - phishing_prob
    
    is_phishing = phishing_prob >= 0.50
    result = "Phishing" if is_phishing else "Legitimate"
    confidence = round(max(phishing_prob, legit_prob) * 100, 2)

    # Risk level determination
    if is_phishing:
        if confidence >= 85:
            risk_level = "Critical"
        elif confidence >= 70:
            risk_level = "High"
        else:
            risk_level = "Medium"
    else:
        if confidence >= 80:
            risk_level = "Low"
        else:
            risk_level = "Medium"

    # Analyze risk factors / triggers
    triggers = []
    text_lower = text_clean.lower()
    
    found_urgency = [w for w in URGENCY_KEYWORDS if w in text_lower]
    if found_urgency:
        triggers.append(f"Urgent/Threatening Language: '{', '.join(found_urgency[:3])}'")

    found_fin = [w for w in FINANCIAL_KEYWORDS if w in text_lower]
    if found_fin:
        triggers.append(f"Sensitive Financial/Credential Requests: '{', '.join(found_fin[:3])}'")

    # Check for embedded links
    urls_found = re.findall(r'https?://[^\s]+', text_clean)
    if urls_found:
        triggers.append(f"Contains {len(urls_found)} embedded URL link(s)")
        for u in urls_found[:2]:
            if any(tld in u for tld in SUSPICIOUS_TLDS):
                triggers.append(f"Embedded URL uses untrusted TLD: {u}")

    if not triggers:
        triggers.append("No alarming textual threat triggers detected.")

    return {
        'result': result,
        'confidence': confidence,
        'risk_level': risk_level,
        'phishing_prob': round(phishing_prob * 100, 2),
        'legit_prob': round(legit_prob * 100, 2),
        'triggers': triggers,
        'scan_type': 'email'
    }

def extract_url_features(url):
    url_str = str(url).strip()
    parsed = urlparse(url_str if '://' in url_str else 'http://' + url_str)
    domain = parsed.netloc or parsed.path.split('/')[0]

    url_length = len(url_str)
    domain_length = len(domain)
    num_dots = url_str.count('.')
    num_hyphens = url_str.count('-')
    num_at = url_str.count('@')
    num_question = url_str.count('?')
    num_equal = url_str.count('=')
    num_slash = url_str.count('/')
    num_digits = sum(c.isdigit() for c in url_str)
    
    has_ip = 1 if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain) else 0
    is_https = 1 if url_str.lower().startswith('https://') else 0
    
    lower_url = url_str.lower()
    keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)
    has_suspicious_tld = 1 if any(domain.lower().endswith(tld) for tld in SUSPICIOUS_TLDS) else 0
    
    domain_parts = domain.split('.')
    num_subdomains = max(0, len(domain_parts) - 2)

    return [
        url_length, domain_length, num_dots, num_hyphens, num_at, 
        num_question, num_equal, num_slash, num_digits, has_ip, 
        is_https, keyword_count, has_suspicious_tld, num_subdomains
    ], {
        'url_length': url_length,
        'domain': domain,
        'is_https': bool(is_https),
        'has_ip': bool(has_ip),
        'has_suspicious_tld': bool(has_suspicious_tld),
        'keyword_count': keyword_count,
        'num_subdomains': num_subdomains
    }

def predict_url(url_text):
    load_models()
    url_clean = str(url_text).strip()
    if not url_clean:
        return {'error': 'URL string cannot be empty.'}

    # Prepend http:// if missing scheme for parsing
    formatted_url = url_clean if re.match(r'^https?://', url_clean, re.I) else 'http://' + url_clean

    feats, summary = extract_url_features(formatted_url)
    X_scaled = url_scaler.transform([feats])
    probs = url_model.predict_proba(X_scaled)[0]

    phishing_prob = float(probs[1]) if len(probs) > 1 else float(probs[0])
    legit_prob = 1.0 - phishing_prob
    
    is_phishing = phishing_prob >= 0.50
    result = "Phishing" if is_phishing else "Legitimate"
    confidence = round(max(phishing_prob, legit_prob) * 100, 2)

    # Risk Level
    if is_phishing:
        if confidence >= 85:
            risk_level = "Critical"
        elif confidence >= 70:
            risk_level = "High"
        else:
            risk_level = "Medium"
    else:
        if confidence >= 80:
            risk_level = "Low"
        else:
            risk_level = "Medium"

    # Triggers
    triggers = []
    if summary['has_ip']:
        triggers.append("Host is a raw IP address (commonly used in phishing bypasses).")
    if not summary['is_https']:
        triggers.append("Insecure HTTP connection (missing SSL certificate).")
    if summary['has_suspicious_tld']:
        triggers.append("Domain uses an untrusted or suspicious top-level domain (TLD).")
    if summary['keyword_count'] > 0:
        triggers.append(f"Contains {summary['keyword_count']} sensitive authentication/banking keyword(s).")
    if summary['num_subdomains'] > 2:
        triggers.append(f"Excessive subdomains detected ({summary['num_subdomains']} levels), possible spoofing attempt.")
    if summary['url_length'] > 75:
        triggers.append(f"Unusually long URL structure ({summary['url_length']} characters).")

    if not triggers:
        triggers.append("Standard domain structure; no anomalous indicators detected.")

    return {
        'result': result,
        'confidence': confidence,
        'risk_level': risk_level,
        'phishing_prob': round(phishing_prob * 100, 2),
        'legit_prob': round(legit_prob * 100, 2),
        'triggers': triggers,
        'features': summary,
        'scan_type': 'url'
    }
