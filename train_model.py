import os
import re
from urllib.parse import urlparse
import numpy as np
import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

MODELS_DIR = os.path.join(os.path.dirname(__file__), 'models')
os.makedirs(MODELS_DIR, exist_ok=True)

def generate_email_dataset():
    phishing_emails = [
        "URGENT: Your account has been suspended! Click here to verify your credentials immediately or your account will be deleted permanently.",
        "URGENT: account suspended verify now",
        "Urgent action required! Confirm your password now at link below.",
        "Dear customer, suspicious login attempt detected on your bank account from unknown IP. Update your security password now at http://secure-bank-verify.com.",
        "Congratulations! You have won $1,000,000 in the International Email Lottery. Reply with your bank account details and SSN to claim prize.",
        "Action Required: Your PayPal account is on hold. Confirm your credit card details immediately to unlock your funds.",
        "SECURITY ALERT: Someone accessed your Netflix account. Click link below to reset password and secure your account immediately.",
        "Your Apple ID was locked due to multiple failed login attempts. Verify identity at http://appleid-security-auth.net before 24 hours.",
        "Invoice payment overdue #9842. Download attached zip file to view transaction details and avoid legal action.",
        "Payroll Update: Direct deposit details need re-confirmation. Login to your employee portal here: http://hr-portal-login.tk.",
        "URGENT WIRE TRANSFER REQUEST: CEO needs urgent payment transferred to supplier today. Do not call, reply to this email immediately.",
        "Your Amazon order #402-9938-1122 has been canceled due to billing error. Re-enter credit card information at http://amazon-billing-check.xyz.",
        "Final Notice: Tax refund of $480 is ready. Click link to submit your debit card info to receive immediate direct deposit.",
        "Crypto Warning: Wallet security compromise! Transfer your ETH/BTC to secure vault address immediately or lose all funds.",
        "Your Microsoft 365 password expires in 1 hour. Keep same password by verifying credentials on fake-msft-portal.com.",
        "Important notification from IRS: Unclaimed refund detected. Provide social security number and bank details to claim online.",
        "Warning: Google Account compromised. Unauthorized device connected from Russia. Click here to secure your account immediately.",
        "Your eBay account access is restricted. Please re-validate your billing information to restore full selling privileges.",
        "DHL Delivery Status: Package delivery failed due to incorrect address. Pay $2.99 redelivery fee at http://dhl-express-tracking.top.",
        "Your Facebook page will be unpublished for copyright violation. Appeal within 12 hours at http://meta-support-appeal.cf.",
        "Emergency: Immediate action required on your Chase Online Banking profile. Verify SSN and PIN to avoid account lock.",
        "URGENT: Shared document from HR - Confidential Salary Review. Sign in with your work email and password to view PDF."
    ]

    legitimate_emails = [
        "Hi team, attached is the meeting agenda for tomorrow's sprint planning at 10 AM. Please review the backlog items.",
        "Your monthly electric bill statement is now available online. Total due: $45.20 by August 15. Log in to your official utility portal to pay.",
        "Thanks for subscribing to Dev Weekly! Here are top articles on Python, machine learning, and web development for this week.",
        "Your GitHub password was successfully changed. If you did not perform this action, please visit github.com/settings/security.",
        "Hi Sarah, thanks for sending over the project proposal. I reviewed the architectural diagram and left a few inline comments.",
        "Order Confirmation #88219: Thank you for shopping with us! Your package has shipped and can be tracked on our official website.",
        "Reminder: Team All-Hands meeting starts in 15 minutes in Conference Room B and via Google Meet link.",
        "Your flight reservation for NYC is confirmed. E-ticket and boarding pass details are attached in your account portal.",
        "Code review requested: PR #142 - Refactor authentication middleware. Please review when you get a chance.",
        "Welcome to Slack! You've been invited to join the Product Engineering workspace. Click below to accept the invitation.",
        "Weekly automated backup completed successfully. Database size: 1.2 GB. All system metrics are nominal.",
        "Hi John, standard quarterly performance review scheduled for next Thursday. Please fill out your self-assessment form.",
        "Your subscription to Cloud Analytics Pro has been renewed for 1 year. Receipt #4412 attached.",
        "Here is the summary of key decisions from yesterday's product design workshop.",
        "Thank you for attending the Web Security Conference 2026. Presentation slides and video recordings are now available.",
        "Hi team, the staging server will undergo scheduled maintenance on Saturday between 2 AM and 4 AM UTC.",
        "Your library books are due in 3 days. Log in to library.org to extend your loan period if needed.",
        "New comment on your Jira issue SEC-104: 'Updated unit test coverage to 95%'.",
        "Your monthly credit score summary from Experian is ready to view in your secure account dashboard.",
        "Hi Alex, standard reminder about submitting your weekly timesheets by Friday 5 PM."
    ]

    emails = []
    labels = []

    for p in phishing_emails:
        emails.append(p)
        labels.append(1)
    for l in legitimate_emails:
        emails.append(l)
        labels.append(0)

    urgent_prefixes = ["ATTENTION REQUIRED: ", "IMMEDIATE ACTION NEEDED: ", "CRITICAL WARNING: ", "ALERT: ", "SECURITY ALERT: "]
    legit_prefixes = ["FYI: ", "Update: ", "Notice: ", "Note: ", "Reminder: "]

    for p in phishing_emails:
        for prefix in urgent_prefixes[:4]:
            emails.append(prefix + p)
            labels.append(1)

    for l in legitimate_emails:
        for prefix in legit_prefixes[:4]:
            emails.append(prefix + l)
            labels.append(0)

    df = pd.DataFrame({'text': emails, 'label': labels})
    return df

def train_email_model():
    print("[+] Training Email Phishing Classifier...")
    df = generate_email_dataset()
    
    vectorizer = TfidfVectorizer(max_features=3000, stop_words='english', ngram_range=(1, 2))
    X = vectorizer.fit_transform(df['text'])
    y = df['label']

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    clf = RandomForestClassifier(n_estimators=150, max_depth=20, random_state=42)
    clf.fit(X_train, y_train)

    preds = clf.predict(X_test)
    acc = accuracy_score(y_test, preds)
    print(f"    [+] Email Model Accuracy: {acc * 100:.2f}%")

    joblib.dump(clf, os.path.join(MODELS_DIR, 'email_model.joblib'))
    joblib.dump(vectorizer, os.path.join(MODELS_DIR, 'email_vectorizer.joblib'))

SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'account', 'update', 'banking', 'secure', 'ebayisapi', 
    'paypal', 'signin', 'confirm', 'free', 'bonus', 'admin', 'wallet', 'service', 
    'support', 'security', 'password', 'credential', 'webscr', 'auth', 'recover'
]

SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.work', '.click', '.link', '.buzz', '.info', '.site']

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
    ]

def generate_url_dataset():
    phishing_urls = [
        "http://192.168.1.1/paypal-login-verify/account-update.php?user=123",
        "http://secure-login-apple-id.verify-account.tk/auth/signin.html",
        "http://bankofamerica.com.account-update-security-alert.xyz/login",
        "http://chase-bank-online-verification.top/confirm-ssn",
        "http://paypal.com.webscr.cmd-login.cf/index.php",
        "http://amazon-prime-billing-issue.gq/card-update?ref=email",
        "http://netflix-password-reset-alert.work/login.aspx",
        "http://login.microsoft365.portal-verify.click/auth",
        "http://10.0.0.45/ebayISAPI.dll?SignIn-account-unlock",
        "http://wellsfargo-banking-alert.xyz/verify-identity",
        "http://instagram-blue-tick-verification.tk/free-badge",
        "http://support-apple-id-locked.com-verify.site/login",
        "http://binance-wallet-security-update.buzz/recover-key",
        "http://google-account-recovery-action.link/auth-check",
        "http://dhl-tracking-package-redelivery.top/pay-fee",
        "http://meta-facebook-copyright-appeal.cf/form.html",
        "http://usps-address-confirm-delivery.xyz/tracking",
        "http://192.168.0.100/admin-login/banking-passcode.html",
        "http://irs-tax-refund-claim-2026.work/submit-ssn",
        "http://metamask-seedphrase-restore.tk/wallet-fix"
    ]

    legitimate_urls = [
        "https://www.google.com",
        "https://github.com/login",
        "https://www.amazon.com/dp/B08N5WRWNW",
        "https://wikipedia.org/wiki/Machine_learning",
        "https://stackoverflow.com/questions/ask",
        "https://www.microsoft.com/en-us/software-download",
        "https://www.apple.com/support/iphone",
        "https://www.netflix.com/browse",
        "https://www.paypal.com/signin",
        "https://www.chase.com/personal/banking",
        "https://www.bankofamerica.com",
        "https://www.python.org/downloads",
        "https://scikit-learn.org/stable/documentation.html",
        "https://flask.palletsprojects.com/en/3.0.x/",
        "https://www.linkedin.com/feed/",
        "https://news.ycombinator.com",
        "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
        "https://www.reddit.com/r/Python/",
        "https://medium.com/@user/machine-learning-guide",
        "https://developer.mozilla.org/en-US/docs/Web/JavaScript"
    ]

    X_list = []
    y_list = []

    for url in phishing_urls:
        feats = extract_url_features(url)
        X_list.append(feats)
        y_list.append(1)

    for url in legitimate_urls:
        feats = extract_url_features(url)
        X_list.append(feats)
        y_list.append(0)

    for url in phishing_urls:
        for suffix in ["?ref=mail", "&auth=true", "?session=99281", "&verify=1"]:
            feats = extract_url_features(url + suffix)
            X_list.append(feats)
            y_list.append(1)

    for url in legitimate_urls:
        for path in ["/home", "/about", "/contact", "/search?q=test"]:
            feats = extract_url_features(url + path)
            X_list.append(feats)
            y_list.append(0)

    X = np.array(X_list)
    y = np.array(y_list)
    return X, y

def train_url_model():
    print("[+] Training URL Phishing Classifier...")
    X, y = generate_url_dataset()

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    clf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42)
    clf.fit(X_train_scaled, y_train)

    preds = clf.predict(X_test_scaled)
    acc = accuracy_score(y_test, preds)
    print(f"    [+] URL Model Accuracy: {acc * 100:.2f}%")

    joblib.dump(clf, os.path.join(MODELS_DIR, 'url_model.joblib'))
    joblib.dump(scaler, os.path.join(MODELS_DIR, 'url_scaler.joblib'))

if __name__ == '__main__':
    print("=== Phishing Detection Model Retraining ===")
    train_email_model()
    train_url_model()
    print("=== Retraining Complete! Artifacts exported to models/ ===")
