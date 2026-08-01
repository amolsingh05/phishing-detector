# AI-Powered Phishing Email & URL Detection System

A high-performance cybersecurity web application powered by **Python Flask**, **Scikit-Learn Machine Learning Classifiers**, **SQLite**, and an interactive cyber-themed glassmorphism dashboard.

---

## 🌟 Key Features

1. **Dual ML Threat Scanners**:
   - **Email Text Classifier**: NLP TF-IDF Vectorizer + Random Forest classifier analyzing urgency indicators, financial harvesting threats, and embedded suspicious links.
   - **URL Security Classifier**: Feature extraction analyzing domain length, IP address presence, SSL/HTTPS usage, top-level domains (TLDs), subdomains, and credential theft keywords.
2. **Confidence Gauge & Risk Explainability**:
   - Displays real-time confidence score percentage (0-100%) with animated SVG gauge.
   - Categorizes risk severity levels (`Low`, `Medium`, `High`, `Critical`).
   - Detailed threat breakdown highlighting specific suspicious words or URL structural anomalies.
3. **User Authentication & Role System**:
   - User Registration, Login, and Session handling via Flask-Login.
   - Role-based authorization (`user` vs `admin`).
4. **Historical Telemetry & CSV Export**:
   - Complete prediction history saved in SQLite database.
   - Searchable, filterable history table (by scan type, result status, or keyword).
   - One-click CSV report export.
5. **Admin Operations & SOC Analytics**:
   - Aggregate metric cards and live Chart.js visualizations (Donut ratio, Risk breakdown bars, Scan vector pie charts).
   - User access control management (toggle admin/analyst privileges).
   - System audit trail logging.

---

## 🚀 Quick Start Guide

### 1. Requirements & Dependencies

Make sure Python 3.9+ is installed. Install required packages using `requirements.txt`:

```bash
pip install -r requirements.txt
```

### 2. Train Models & Export Artifacts

Run the automated dataset generator and model trainer script:

```bash
python train_model.py
```

*This generates `models/email_model.joblib`, `models/email_vectorizer.joblib`, `models/url_model.joblib`, and `models/url_scaler.joblib`.*

### 3. Launch Flask Web Application

Start the Flask server:

```bash
python app.py
```

Open your browser and navigate to: **`http://127.0.0.1:5000`**

---

## 🔑 Default Demo Accounts

The application automatically seeds the database with pre-configured demonstration credentials:

| Role | Username | Password | Access Level |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `admin123` | Full SOC Dashboard, Analytics, User Management |
| **Security Analyst** | `analyst` | `user123` | Detector, Personal Scan History |

---

## 📁 Directory Structure

```text
phishing-detector/
├── app.py                 # Flask server application & routes
├── detector.py            # ML feature extractor & prediction engine
├── models.py              # SQLite database models (User, ScanHistory, SystemLog)
├── train_model.py         # Synthetic dataset generator & model trainer
├── requirements.txt       # Dependencies
├── database.db            # SQLite database file (created on launch)
├── models/                # Serialized model joblib artifacts
│   ├── email_model.joblib
│   ├── email_vectorizer.joblib
│   ├── url_model.joblib
│   └── url_scaler.joblib
├── static/
│   ├── css/
│   │   └── style.css      # Cyber glassmorphism design system
│   └── js/
│       └── main.js        # Client-side AJAX & chart rendering
└── templates/
    ├── base.html          # Layout shell
    ├── dashboard.html     # Detector interface & gauge
    ├── history.html       # Prediction history & CSV export
    ├── admin.html         # SOC Analytics & User Control
    ├── login.html         # User authentication
    └── register.html      # Account creation
```
